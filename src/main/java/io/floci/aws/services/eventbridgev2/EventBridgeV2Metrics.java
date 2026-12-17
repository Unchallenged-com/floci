package io.floci.aws.services.eventbridgev2;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.services.cloudwatch.metrics.CloudWatchMetricsService;
import io.floci.aws.services.cloudwatch.metrics.MinuteMetricsPublisher;
import io.floci.aws.services.cloudwatch.metrics.model.Dimension;
import io.floci.aws.services.cloudwatch.metrics.model.MetricDatum;
import io.floci.aws.services.cloudwatch.metrics.model.VendedResource;
import io.floci.aws.services.eventbridgev2.model.EventBusV2;
import io.floci.aws.services.eventbridgev2.model.SubscriberV2;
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
 * The {@code AWS/EventsV2} subscriber metrics, as the EventBridge User Guide describes them, on the {@code EventBus}
 * and {@code Subscriber} dimensions, each the resource's name and generated ID (the last two segments of its ARN),
 * under the subscriber's account and Region. {@code EventsDelivered} also goes to the bus owner's account on
 * {@code EventBus} and {@code SubscriberAccount}. A bus's publish metrics go to its owner on {@code EventBus}, the
 * bus's name. The shared minute publisher sends a minute's samples once it ends.
 */
@ApplicationScoped
public class EventBridgeV2Metrics {

    static final String NAMESPACE = "AWS/EventsV2";
    private static final String COUNT = "Count";
    private static final String MILLISECONDS = "Milliseconds";

    private record Scope(String accountId, String region) {
    }

    private record Series(String metricName, String unit, List<Dimension> dimensions) {
    }

    /** The samples of one series in a minute: their count, sum, minimum and maximum. */
    private static final class Samples {
        private long count;
        private double sum;
        private double minimum = Double.MAX_VALUE;
        private double maximum = -Double.MAX_VALUE;

        void add(double value) {
            count++;
            sum += value;
            minimum = Math.min(minimum, value);
            maximum = Math.max(maximum, value);
        }
    }

    private record Batch(Scope scope, Map<Series, Samples> samples) {
    }

    private final boolean enabled;
    private final MinuteMetricsPublisher<Batch> publisher;
    /** The samples since the last publication, by account and Region; guarded by this. */
    private Map<Scope, Map<Series, Samples>> samples = new HashMap<>();

    @Inject
    public EventBridgeV2Metrics(CloudWatchMetricsService cloudWatch, EmulatorConfig config) {
        this(cloudWatch, config.services().eventbridgev2().enabled()
                        && config.services().cloudwatchmetrics().enabled(),
                config.services().cloudwatchmetrics().maxStoredDatapoints());
    }

    EventBridgeV2Metrics(CloudWatchMetricsService cloudWatch, boolean enabled, int maxStoredDatapoints) {
        this.enabled = enabled;
        this.publisher = new MinuteMetricsPublisher<>(cloudWatch, NAMESPACE, enabled, maxStoredDatapoints) {
            @Override
            protected List<Batch> collectTargets(Instant now) {
                return drain();
            }

            @Override
            protected List<MetricDatum> collectDatums(Batch batch, long timestampSeconds) {
                List<MetricDatum> datums = new ArrayList<>();
                batch.samples().forEach((series, minute) -> {
                    MetricDatum datum = MetricDatum.of(series.metricName(), series.unit(), minute.sum,
                            series.dimensions(), timestampSeconds);
                    datum.setSampleCount(minute.count);
                    datum.setSum(minute.sum);
                    datum.setMinimum(minute.minimum);
                    datum.setMaximum(minute.maximum);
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
                return "subscribers";
            }

            // A batch holds the samples of every subscriber of an account and Region, no one resource, so OTel
            // enrichment has none to republish them for.
            @Override
            protected VendedResource resource(Batch batch) {
                return null;
            }
        };
    }

    /** Counts nothing: for a service built without CDI. */
    static EventBridgeV2Metrics disabled() {
        return new EventBridgeV2Metrics(null, false, 0);
    }

    void onStart(@Observes StartupEvent ignored) {
        publisher.start();
    }

    void onStop(@Observes @Priority(1000) ShutdownEvent ignored) {
        publisher.stop();
    }

    /** Publishes the samples of the minute that ended before {@code now}. */
    void publish(Instant now) {
        publisher.publish(now);
    }

    /** An event evaluated against the subscriber's filters, which matched every filter or not. */
    void filterEvaluated(SubscriberV2 subscriber, boolean matched) {
        count(subscriber, "FilterEvaluatedCount", 1);
        if (matched) {
            count(subscriber, "FilterMatchedCount", 1);
        }
    }

    /** One delivery attempt of {@code events} events; {@code retry} is 0 for the first attempt, 1 for the second. */
    void attempted(SubscriberV2 subscriber, int events, int retry) {
        count(subscriber, "EventDeliveryAttempts", events);
        if (retry > 0) {
            sample(subscriber, "RetryInvocationAttempts", COUNT, retry);
        }
    }

    /**
     * One call made to the target for events that arrived on the bus at {@code ingested} (epoch milliseconds, null
     * when not known), from {@code started} to {@code ended}.
     */
    void targetInvoked(SubscriberV2 subscriber, List<Instant> ingested, Instant started, Instant ended) {
        count(subscriber, "TargetInvocations", 1);
        for (Instant arrival : ingested) {
            if (arrival != null) {
                sample(subscriber, "IngestionToInvocationStartTime", MILLISECONDS,
                        Math.max(0, started.toEpochMilli() - arrival.toEpochMilli()));
                sample(subscriber, "IngestionToInvocationEndTime", MILLISECONDS,
                        Math.max(0, ended.toEpochMilli() - arrival.toEpochMilli()));
            }
        }
    }

    /** Events the target accepted, counted for the subscriber and, per subscriber account, for the bus owner. */
    void delivered(SubscriberV2 subscriber, int events) {
        count(subscriber, "EventsDelivered", events);
        if (!enabled || events == 0) {
            return;
        }
        AwsArnUtils.Arn bus = AwsArnUtils.parse(subscriber.getEventBusArn());
        String subscriberAccount = AwsArnUtils.parse(subscriber.getArn()).accountId();
        Series series = new Series("EventsDelivered", COUNT, List.of(
                new Dimension("EventBus", nameAndId(subscriber.getEventBusArn())),
                new Dimension("SubscriberAccount", subscriberAccount)));
        addOnes(new Scope(bus.accountId(), bus.region()), series, events);
    }

    /** An event whose transformer or universal-target {@code Input} expression failed. */
    void transformationFailed(SubscriberV2 subscriber, int events) {
        count(subscriber, "EventTransformationFailures", events);
    }

    /** A record written to the dead-letter queue, or one that could not be written. */
    void onFailureDestination(SubscriberV2 subscriber, boolean delivered) {
        count(subscriber, delivered ? "OnFailureDestinationDelivered" : "OnFailureDestinationFailed", 1);
    }

    /** Events that exhausted their retries with no dead-letter queue to record them. */
    void dropped(SubscriberV2 subscriber, int events) {
        count(subscriber, "EventsDropped", events);
    }

    /**
     * A {@code PutEvents} or {@code PutRawEvents} call to the bus, with its {@code entries}; {@code failedEntries} is
     * the number of entries refused in the response of a call that returned 200, null for a call that returned an
     * error. Every call puts a sample, 0 or not, in each metric but {@code PublishEventsFailedEntriesCount}, which
     * only an accepted call has. Floci does not throttle, so no call is counted as throttled.
     */
    void publishCall(EventBusV2 bus, int entries, Integer failedEntries) {
        if (!enabled) {
            return;
        }
        AwsArnUtils.Arn arn = AwsArnUtils.parse(bus.getArn());
        Scope scope = new Scope(arn.accountId(), arn.region());
        List<Dimension> dimensions = List.of(new Dimension("EventBus", bus.getName()));
        boolean accepted = failedEntries != null;
        add(scope, new Series("PublishEventsApproximateCallCount", COUNT, dimensions), 1);
        add(scope, new Series("PublishEventsApproximateSuccessCallCount", COUNT, dimensions), accepted ? 1 : 0);
        add(scope, new Series("PublishEventsApproximateFailedCallCount", COUNT, dimensions), accepted ? 0 : 1);
        add(scope, new Series("PublishEventsApproximateThrottledCallCount", COUNT, dimensions), 0);
        add(scope, new Series("PublishEventsEntryCount", COUNT, dimensions), entries);
        if (accepted) {
            add(scope, new Series("PublishEventsFailedEntriesCount", COUNT, dimensions), failedEntries);
        }
    }

    /** {@code events} samples of 1. */
    private void count(SubscriberV2 subscriber, String metricName, int events) {
        if (!enabled || events <= 0) {
            return;
        }
        Series series = new Series(metricName, COUNT, subscriberDimensions(subscriber));
        addOnes(scope(subscriber), series, events);
    }

    private void sample(SubscriberV2 subscriber, String metricName, String unit, double value) {
        if (!enabled) {
            return;
        }
        add(scope(subscriber), new Series(metricName, unit, subscriberDimensions(subscriber)), value);
    }

    /** One sample of {@code value}. */
    private synchronized void add(Scope scope, Series series, double value) {
        samples.computeIfAbsent(scope, ignored -> new HashMap<>())
                .computeIfAbsent(series, ignored -> new Samples()).add(value);
    }

    private synchronized void addOnes(Scope scope, Series series, int ones) {
        Samples minute = samples.computeIfAbsent(scope, ignored -> new HashMap<>())
                .computeIfAbsent(series, ignored -> new Samples());
        for (int i = 0; i < ones; i++) {
            minute.add(1);
        }
    }

    private static Scope scope(SubscriberV2 subscriber) {
        AwsArnUtils.Arn arn = AwsArnUtils.parse(subscriber.getArn());
        return new Scope(arn.accountId(), arn.region());
    }

    private static List<Dimension> subscriberDimensions(SubscriberV2 subscriber) {
        return List.of(new Dimension("EventBus", nameAndId(subscriber.getEventBusArn())),
                new Dimension("Subscriber", nameAndId(subscriber.getArn())));
    }

    /** The last two segments of the resource's ARN: its name and generated ID. */
    static String nameAndId(String arn) {
        String resource = AwsArnUtils.parse(arn).resource();
        int last = resource.lastIndexOf('/');
        int beforeLast = resource.lastIndexOf('/', last - 1);
        return resource.substring(beforeLast + 1);
    }

    private synchronized List<Batch> drain() {
        List<Batch> batches = new ArrayList<>();
        samples.forEach((scope, scoped) -> batches.add(new Batch(scope, scoped)));
        samples = new HashMap<>();
        return batches;
    }
}
