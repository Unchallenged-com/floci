package io.floci.aws.services.lambda;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.services.cloudwatch.metrics.CloudWatchMetricsService;
import io.floci.aws.services.cloudwatch.metrics.MinuteMetricsPublisher;
import io.floci.aws.services.cloudwatch.metrics.model.Dimension;
import io.floci.aws.services.cloudwatch.metrics.model.MetricDatum;
import io.floci.aws.services.cloudwatch.metrics.model.VendedResource;
import io.quarkus.runtime.ShutdownEvent;
import io.quarkus.runtime.StartupEvent;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The {@code AWS/Lambda} metrics of records Lambda could not deliver: {@code DeadLetterErrors} when an
 * asynchronous invocation's dead-letter queue or topic refuses the event, and
 * {@code DestinationDeliveryFailures} when an asynchronous invocation's destination, or a stream event source
 * mapping's {@code OnFailure} destination, refuses its record. Each failure counts 1 on the function's
 * {@code FunctionName}, under the function's account and Region, and the shared minute publisher sends a
 * minute's counts once it ends, as Lambda sends its metrics every minute.
 */
@ApplicationScoped
public class LambdaDeliveryMetrics {

    static final String NAMESPACE = "AWS/Lambda";
    static final String DEAD_LETTER_ERRORS = "DeadLetterErrors";
    static final String DESTINATION_DELIVERY_FAILURES = "DestinationDeliveryFailures";

    private record Scope(String accountId, String region) {
    }

    private record Counter(String metricName, String functionName) {
    }

    private record Batch(Scope scope, Map<Counter, Long> counts) {
    }

    private final boolean enabled;
    private final MinuteMetricsPublisher<Batch> publisher;
    /** The counts since the last publication, by account and Region; guarded by this. */
    private Map<Scope, Map<Counter, Long>> counts = new HashMap<>();

    @Inject
    public LambdaDeliveryMetrics(CloudWatchMetricsService cloudWatch, EmulatorConfig config) {
        this(cloudWatch, config.services().lambda().enabled() && config.services().cloudwatchmetrics().enabled(),
                config.services().cloudwatchmetrics().maxStoredDatapoints());
    }

    LambdaDeliveryMetrics(CloudWatchMetricsService cloudWatch, boolean enabled, int maxStoredDatapoints) {
        this.enabled = enabled;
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
                            List.of(new Dimension("FunctionName", counter.functionName())), timestampSeconds);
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
    static LambdaDeliveryMetrics disabled() {
        return new LambdaDeliveryMetrics(null, false, 0);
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

    /** A dead-letter queue or topic that did not take an asynchronous invocation's event. */
    void deadLetterError(String functionArn) {
        count(DEAD_LETTER_ERRORS, functionArn);
    }

    /** A destination that did not take an invocation record. */
    void destinationDeliveryFailure(String functionArn) {
        count(DESTINATION_DELIVERY_FAILURES, functionArn);
    }

    /** Counts 1 on the function {@code arn:aws:lambda:<region>:<account>:function:<name>[:<qualifier>]} names. */
    private void count(String metricName, String functionArn) {
        if (!enabled || !AwsArnUtils.isArnFor(functionArn, "lambda")) {
            return;
        }
        AwsArnUtils.Arn arn = AwsArnUtils.parse(functionArn);
        String[] resource = arn.resource().split(":");
        if (resource.length < 2 || !"function".equals(resource[0]) || resource[1].isBlank()) {
            return;
        }
        Counter counter = new Counter(metricName, resource[1]);
        synchronized (this) {
            counts.computeIfAbsent(new Scope(arn.accountId(), arn.region()), ignored -> new HashMap<>())
                    .merge(counter, 1L, Long::sum);
        }
    }

    private synchronized List<Batch> drain() {
        List<Batch> batches = new ArrayList<>();
        counts.forEach((scope, scoped) -> batches.add(new Batch(scope, scoped)));
        counts = new HashMap<>();
        return batches;
    }
}
