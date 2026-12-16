package io.floci.aws.services.sns;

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
 * The {@code AWS/SNS} metrics Floci publishes: {@code NumberOfNotificationsDelivered} for a message a subscription
 * took, {@code NumberOfNotificationsFailed} for one SNS failed to deliver, {@code NumberOfNotificationsRedrivenToDlq}
 * for a message SNS moved to a subscription's dead-letter queue, {@code NumberOfNotificationsFailedToRedriveToDlq}
 * for one the queue refused. Each counts 1 on the topic's {@code TopicName}, under the topic's account and Region,
 * and the shared minute publisher sends a minute's counts once it ends, as SNS pushes its metrics every minute.
 */
@ApplicationScoped
public class SnsMetrics {

    static final String NAMESPACE = "AWS/SNS";
    static final String REDRIVEN = "NumberOfNotificationsRedrivenToDlq";
    static final String FAILED_TO_REDRIVE = "NumberOfNotificationsFailedToRedriveToDlq";
    static final String DELIVERED = "NumberOfNotificationsDelivered";
    static final String FAILED = "NumberOfNotificationsFailed";

    private record Scope(String accountId, String region) {
    }

    private record Counter(String metricName, String topicName) {
    }

    private record Batch(Scope scope, Map<Counter, Long> counts) {
    }

    private final boolean enabled;
    private final MinuteMetricsPublisher<Batch> publisher;
    /** The counts since the last publication, by account and Region; guarded by this. */
    private Map<Scope, Map<Counter, Long>> counts = new HashMap<>();

    @Inject
    public SnsMetrics(CloudWatchMetricsService cloudWatch, EmulatorConfig config) {
        this(cloudWatch, config.services().sns().enabled() && config.services().cloudwatchmetrics().enabled(),
                config.services().cloudwatchmetrics().maxStoredDatapoints());
    }

    SnsMetrics(CloudWatchMetricsService cloudWatch, boolean enabled, int maxStoredDatapoints) {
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
                            List.of(new Dimension("TopicName", counter.topicName())), timestampSeconds);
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
                return "topics";
            }

            // A batch holds the counts of every topic of an account and Region, no one resource, so OTel
            // enrichment has none to republish them for.
            @Override
            protected VendedResource resource(Batch batch) {
                return null;
            }
        };
    }

    /** Counts nothing: for a service built without CDI. */
    public static SnsMetrics disabled() {
        return new SnsMetrics(null, false, 0);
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

    /** A message of the topic {@code topicArn} that a subscription took. */
    void delivered(String topicArn) {
        count(DELIVERED, topicArn);
    }

    /**
     * A message of the topic {@code topicArn} that SNS failed to deliver to a subscription: for an HTTP or HTTPS
     * subscription each failed attempt, for any other once SNS stops trying.
     */
    void failed(String topicArn) {
        count(FAILED, topicArn);
    }

    /** A message of the topic {@code topicArn} moved to a subscription's dead-letter queue. */
    void redriven(String topicArn) {
        count(REDRIVEN, topicArn);
    }

    /** A message of the topic {@code topicArn} that a subscription's dead-letter queue refused. */
    void failedToRedrive(String topicArn) {
        count(FAILED_TO_REDRIVE, topicArn);
    }

    private void count(String metricName, String topicArn) {
        if (!enabled || !AwsArnUtils.isArnFor(topicArn, "sns")) {
            return;
        }
        AwsArnUtils.Arn arn = AwsArnUtils.parse(topicArn);
        Counter counter = new Counter(metricName, arn.resource());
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
