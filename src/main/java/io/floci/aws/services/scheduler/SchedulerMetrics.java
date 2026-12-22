package io.floci.aws.services.scheduler;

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
 * The {@code AWS/Scheduler} metrics Floci publishes: {@code InvocationAttemptCount} for every call to a schedule's
 * target, retries included, {@code TargetErrorCount} for one that returned an error and
 * {@code TargetErrorThrottledCount} beside it when the target refused it for throttling,
 * {@code InvocationDroppedCount} for an invocation Scheduler stopped attempting once the
 * schedule's retry policy was exhausted, and, for schedules with a dead-letter queue,
 * {@code InvocationsSentToDeadLetterCount}
 * for an invocation sent to the queue, {@code InvocationsFailedToBeSentToDeadLetterCount} for one the queue did not
 * take, and {@code InvocationsFailedToBeSentToDeadLetterCount_<error code>} beside it when the queue refused it with
 * an error code. Each counts 1 on the schedule's {@code ScheduleGroup} and on no dimension, the account's metrics,
 * under the schedule's account and Region; the shared minute publisher sends a minute's counts once it ends.
 */
@ApplicationScoped
public class SchedulerMetrics {

    static final String NAMESPACE = "AWS/Scheduler";
    static final String SENT = "InvocationsSentToDeadLetterCount";
    static final String FAILED = "InvocationsFailedToBeSentToDeadLetterCount";
    static final String ATTEMPT = "InvocationAttemptCount";
    static final String TARGET_ERROR = "TargetErrorCount";
    static final String TARGET_ERROR_THROTTLED = "TargetErrorThrottledCount";
    static final String DROPPED = "InvocationDroppedCount";
    private static final String DEFAULT_GROUP = "default";

    private record Scope(String accountId, String region) {
    }

    private record Counter(String metricName, List<Dimension> dimensions) {
    }

    private record Batch(Scope scope, Map<Counter, Long> counts) {
    }

    private final boolean enabled;
    private final MinuteMetricsPublisher<Batch> publisher;
    /** The counts since the last publication, by account and Region; guarded by this. */
    private Map<Scope, Map<Counter, Long>> counts = new HashMap<>();

    @Inject
    public SchedulerMetrics(CloudWatchMetricsService cloudWatch, EmulatorConfig config) {
        this(cloudWatch, config.services().scheduler().enabled() && config.services().cloudwatchmetrics().enabled(),
                config.services().cloudwatchmetrics().maxStoredDatapoints());
    }

    SchedulerMetrics(CloudWatchMetricsService cloudWatch, boolean enabled, int maxStoredDatapoints) {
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
                    MetricDatum datum = MetricDatum.of(counter.metricName(), "Count", count, counter.dimensions(),
                            timestampSeconds);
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
                return "schedules";
            }

            // A batch holds the counts of every schedule group of an account and Region, no one resource, so OTel
            // enrichment has none to republish them for.
            @Override
            protected VendedResource resource(Batch batch) {
                return null;
            }
        };
    }

    /** Counts nothing: for a dispatcher built without CDI. */
    static SchedulerMetrics disabled() {
        return new SchedulerMetrics(null, false, 0);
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

    /** A call to the target of the schedule {@code scheduleArn}, the first or a retry. */
    void attempted(String scheduleArn, String groupName) {
        count(scheduleArn, groupName, ATTEMPT);
    }

    /**
     * A call to the target of the schedule {@code scheduleArn} that returned an error, which the target refused
     * for throttling when {@code throttled}.
     */
    void targetError(String scheduleArn, String groupName, boolean throttled) {
        if (throttled) {
            count(scheduleArn, groupName, TARGET_ERROR, TARGET_ERROR_THROTTLED);
        } else {
            count(scheduleArn, groupName, TARGET_ERROR);
        }
    }

    /** An invocation of the schedule {@code scheduleArn} no longer attempted: its retry policy is exhausted. */
    void dropped(String scheduleArn, String groupName) {
        count(scheduleArn, groupName, DROPPED);
    }

    /** An invocation of the schedule {@code scheduleArn} sent to its dead-letter queue. */
    void sent(String scheduleArn, String groupName) {
        count(scheduleArn, groupName, SENT);
    }

    /**
     * An invocation of the schedule {@code scheduleArn} its dead-letter queue did not take; {@code errorCode}, the
     * queue's refusal, or null when it gave none.
     */
    void failed(String scheduleArn, String groupName, String errorCode) {
        if (errorCode == null || errorCode.isBlank()) {
            count(scheduleArn, groupName, FAILED);
        } else {
            count(scheduleArn, groupName, FAILED, FAILED + "_" + errorCode);
        }
    }

    private void count(String scheduleArn, String groupName, String... metricNames) {
        if (!enabled || !AwsArnUtils.isArnFor(scheduleArn, "scheduler")) {
            return;
        }
        AwsArnUtils.Arn arn = AwsArnUtils.parse(scheduleArn);
        String group = groupName == null || groupName.isBlank() ? DEFAULT_GROUP : groupName;
        synchronized (this) {
            Map<Counter, Long> scoped = counts.computeIfAbsent(new Scope(arn.accountId(), arn.region()),
                    ignored -> new HashMap<>());
            for (String metricName : metricNames) {
                scoped.merge(new Counter(metricName, List.of(new Dimension("ScheduleGroup", group))), 1L, Long::sum);
                scoped.merge(new Counter(metricName, List.of()), 1L, Long::sum);
            }
        }
    }

    private synchronized List<Batch> drain() {
        List<Batch> batches = new ArrayList<>();
        counts.forEach((scope, scoped) -> batches.add(new Batch(scope, scoped)));
        counts = new HashMap<>();
        return batches;
    }
}
