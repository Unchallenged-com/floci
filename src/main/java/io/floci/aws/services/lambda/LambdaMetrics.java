package io.floci.aws.services.lambda;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.services.cloudwatch.metrics.CloudWatchMetricsService;
import io.floci.aws.services.cloudwatch.metrics.MinuteMetricsPublisher;
import io.floci.aws.services.cloudwatch.metrics.model.Dimension;
import io.floci.aws.services.cloudwatch.metrics.model.MetricDatum;
import io.floci.aws.services.cloudwatch.metrics.model.VendedResource;
import io.floci.aws.services.lambda.model.EventSourceMapping;
import io.quarkus.runtime.ShutdownEvent;
import io.quarkus.runtime.StartupEvent;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The {@code AWS/Lambda} metrics Floci publishes: {@code Invocations} for each run of a function's code and
 * {@code Errors} for one that ended in a function error, both stamped with the minute the run started;
 * {@code AsyncEventsDropped} when Lambda stops retrying an asynchronous event that never ran successfully;
 * {@code DeadLetterErrors} when an asynchronous invocation's dead-letter queue or topic refuses the event, and
 * {@code DestinationDeliveryFailures} when an asynchronous invocation's destination, or a stream event source
 * mapping's {@code OnFailure} destination, refuses its record. Each counts 1 on the function's
 * {@code FunctionName}, under the function's account and Region, and the shared minute publisher sends a
 * minute's counts once it ends, as Lambda sends its metrics every minute.
 */
@ApplicationScoped
public class LambdaMetrics {

    static final String NAMESPACE = "AWS/Lambda";
    static final String DEAD_LETTER_ERRORS = "DeadLetterErrors";
    static final String DESTINATION_DELIVERY_FAILURES = "DestinationDeliveryFailures";
    static final String INVOCATIONS = "Invocations";
    static final String ERRORS = "Errors";
    static final String ASYNC_EVENTS_DROPPED = "AsyncEventsDropped";
    static final String ON_FAILURE_DESTINATION_DELIVERED_EVENT_COUNT = "OnFailureDestinationDeliveredEventCount";
    static final String DROPPED_EVENT_COUNT = "DroppedEventCount";
    /** The {@code MetricsConfig} group an event source mapping names to get its event counts. */
    static final String EVENT_COUNT_GROUP = "EventCount";

    private record Scope(String accountId, String region) {
    }

    /**
     * A metric of one function or event source mapping, the {@code dimension} names, in the minute starting at
     * {@code minuteSeconds}, in seconds since the epoch.
     */
    private record Counter(String metricName, Dimension dimension, long minuteSeconds) {
    }

    private record Batch(Scope scope, Map<Counter, Long> counts) {
    }

    private final boolean enabled;
    private final Clock clock;
    private final MinuteMetricsPublisher<Batch> publisher;
    /** The counts since the last publication, by account and Region; guarded by this. */
    private Map<Scope, Map<Counter, Long>> counts = new HashMap<>();

    @Inject
    public LambdaMetrics(CloudWatchMetricsService cloudWatch, EmulatorConfig config) {
        this(cloudWatch, config.services().lambda().enabled() && config.services().cloudwatchmetrics().enabled(),
                config.services().cloudwatchmetrics().maxStoredDatapoints());
    }

    LambdaMetrics(CloudWatchMetricsService cloudWatch, boolean enabled, int maxStoredDatapoints) {
        this.enabled = enabled;
        this.clock = Clock.systemUTC();
        this.publisher = new MinuteMetricsPublisher<>(cloudWatch, NAMESPACE, enabled, maxStoredDatapoints) {
            @Override
            protected List<Batch> collectTargets(Instant now) {
                return drain();
            }

            @Override
            protected List<MetricDatum> collectDatums(Batch batch, long timestampSeconds) {
                List<MetricDatum> datums = new ArrayList<>();
                batch.counts().forEach((counter, count) -> {
                    MetricDatum datum = MetricDatum.of(counter.metricName(), "Count", count,
                            List.of(counter.dimension()), counter.minuteSeconds());
                    datum.setSampleCount(count);
                    datum.setSum(count);
                    datum.setMinimum(1);
                    datum.setMaximum(1);
                    datums.add(datum);
                });
                return datums;
            }

            @Override
            protected String accountId(Batch batch) {
                return batch.scope().accountId();
            }

            @Override
            protected String region(Batch batch) {
                return batch.scope().region();
            }

            @Override
            protected String targetName(Batch batch) {
                return "functions";
            }

            // A batch holds the counts of every function of an account and Region, no one resource, so OTel
            // enrichment has none to republish them for.
            @Override
            protected VendedResource resource(Batch batch) {
                return null;
            }
        };
    }

    /** Counts nothing: for a collaborator built without CDI. */
    static LambdaMetrics disabled() {
        return new LambdaMetrics(null, false, 0);
    }

    void onStart(@Observes StartupEvent ignored) {
        publisher.start();
    }

    void onStop(@Observes @Priority(1000) ShutdownEvent ignored) {
        publisher.stop();
    }

    /** Publishes the counts of the minute that ended before {@code now}. */
    void publish(Instant now) {
        publisher.publish(now);
    }

    /**
     * Starts a run of the function's code. Lambda stamps its {@code Invocations} and {@code Errors} with the
     * invocation's start, not its end, so the run reads the time now, from the clock every other count uses.
     */
    Invocation invocationStarted(String functionArn) {
        return new Invocation(functionArn, clock.instant());
    }

    /** A run of a function's code, counted once it ends. */
    final class Invocation {

        private final String functionArn;
        private final Instant startedAt;

        private Invocation(String functionArn, Instant startedAt) {
            this.functionArn = functionArn;
            this.startedAt = startedAt;
        }

        /** Counts the run, and in {@code Errors} too when {@code error} says it ended in a function error. */
        void ended(boolean error) {
            count(INVOCATIONS, functionArn, startedAt);
            if (error) {
                count(ERRORS, functionArn, startedAt);
            }
        }
    }

    /** An asynchronous event Lambda stopped retrying without running the function successfully. */
    void asyncEventDropped(String functionArn) {
        count(ASYNC_EVENTS_DROPPED, functionArn, clock.instant());
    }

    /** A dead-letter queue or topic that did not take an asynchronous invocation's event. */
    void deadLetterError(String functionArn) {
        count(DEAD_LETTER_ERRORS, functionArn, clock.instant());
    }

    /** A destination that did not take an invocation record. */
    void destinationDeliveryFailure(String functionArn) {
        count(DESTINATION_DELIVERY_FAILURES, functionArn, clock.instant());
    }

    /**
     * {@code events} records of a stream batch the event source mapping discarded, which its on-failure
     * destination took when {@code delivered}, and which it dropped otherwise: it had none, or the destination
     * refused them. Counted only for a mapping whose {@code MetricsConfig} names {@code EventCount}.
     */
    void discardedEvents(EventSourceMapping esm, int events, boolean delivered) {
        if (esm.getMetrics() == null || !esm.getMetrics().contains(EVENT_COUNT_GROUP) || esm.getUuid() == null
                || esm.getAccountId() == null || esm.getRegion() == null || events <= 0) {
            return;
        }
        count(delivered ? ON_FAILURE_DESTINATION_DELIVERED_EVENT_COUNT : DROPPED_EVENT_COUNT,
                new Scope(esm.getAccountId(), esm.getRegion()),
                new Dimension("EventSourceMappingUUID", esm.getUuid()), clock.instant(), events);
    }

    /**
     * Counts 1 on the function {@code arn:aws:lambda:<region>:<account>:function:<name>[:<qualifier>]} names, in
     * the minute of {@code at}.
     */
    private void count(String metricName, String functionArn, Instant at) {
        if (!AwsArnUtils.isArnFor(functionArn, "lambda")) {
            return;
        }
        AwsArnUtils.Arn arn = AwsArnUtils.parse(functionArn);
        String[] resource = arn.resource().split(":");
        if (resource.length < 2 || !"function".equals(resource[0]) || resource[1].isBlank()) {
            return;
        }
        count(metricName, new Scope(arn.accountId(), arn.region()), new Dimension("FunctionName", resource[1]), at,
                1);
    }

    private void count(String metricName, Scope scope, Dimension dimension, Instant at, long samples) {
        if (!enabled) {
            return;
        }
        Counter counter = new Counter(metricName, dimension, at.truncatedTo(ChronoUnit.MINUTES).getEpochSecond());
        synchronized (this) {
            counts.computeIfAbsent(scope, ignored -> new HashMap<>()).merge(counter, samples, Long::sum);
        }
    }

    private synchronized List<Batch> drain() {
        List<Batch> batches = new ArrayList<>();
        counts.forEach((scope, scoped) -> batches.add(new Batch(scope, scoped)));
        counts = new HashMap<>();
        return batches;
    }
}
