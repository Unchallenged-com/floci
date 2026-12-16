package io.floci.aws.services.pipes;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.services.cloudwatch.metrics.CloudWatchMetricsService;
import io.floci.aws.services.cloudwatch.metrics.MinuteMetricsPublisher;
import io.floci.aws.services.cloudwatch.metrics.model.Dimension;
import io.floci.aws.services.cloudwatch.metrics.model.MetricDatum;
import io.floci.aws.services.cloudwatch.metrics.model.VendedResource;
import io.floci.aws.services.pipes.model.Pipe;
import io.quarkus.runtime.ShutdownEvent;
import io.quarkus.runtime.StartupEvent;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * The {@code AWS/EventBridge/Pipes} metrics of pipe executions, as the EventBridge User Guide's "Logging and
 * monitoring" page lists them, on the {@code PipeName} dimension, under the pipe's account and Region. An execution
 * is a batch of events a pipe sends on to its enrichment or target; each counts one sample of {@code EventCount},
 * {@code Duration}, {@code ExecutionFailed} and {@code ExecutionPartiallyFailed}, and of the stage metrics of the
 * stages it reached, 1 for what happened and 0 otherwise, as AWS reports 0 when no execution failed. The shared
 * minute publisher sends a minute's samples once it ends.
 */
@ApplicationScoped
public class PipesMetrics {

    static final String NAMESPACE = "AWS/EventBridge/Pipes";
    /** A pipe, as the user guide's "Supported resources and metrics" page for OTel enrichment names it. */
    static final String RESOURCE_TYPE = "AWS::Pipes::Pipe";
    static final String EVENT_COUNT = "EventCount";
    static final String DURATION = "Duration";
    static final String EXECUTION_FAILED = "ExecutionFailed";
    static final String EXECUTION_PARTIALLY_FAILED = "ExecutionPartiallyFailed";
    static final String ENRICHMENT_STAGE_DURATION = "EnrichmentStageDuration";
    static final String ENRICHMENT_STAGE_FAILED = "EnrichmentStageFailed";
    static final String TARGET_STAGE_DURATION = "TargetStageDuration";
    static final String TARGET_STAGE_FAILED = "TargetStageFailed";
    static final String TARGET_STAGE_PARTIALLY_FAILED = "TargetStagePartiallyFailed";
    static final String TARGET_STAGE_SKIPPED = "TargetStageSkipped";
    private static final String NONE = "None";
    private static final String COUNT = "Count";
    private static final String MILLISECONDS = "Milliseconds";

    /** One metric's samples in the minute: a statistic set, in the unit the user guide gives the metric. */
    private static final class Statistic {
        private final String unit;
        private long sampleCount;
        private double sum;
        private double minimum = Double.MAX_VALUE;
        private double maximum = -Double.MAX_VALUE;

        private Statistic(String unit) {
            this.unit = unit;
        }

        private void add(double value) {
            sampleCount++;
            sum += value;
            minimum = Math.min(minimum, value);
            maximum = Math.max(maximum, value);
        }
    }

    /** A pipe's samples since the last publication, by metric, with the account and Region of its ARN. */
    private record Samples(Pipe pipe, AwsArnUtils.Arn arn, Map<String, Statistic> metrics) {
    }

    private final boolean enabled;
    private final LongSupplier nanoClock;
    private final MinuteMetricsPublisher<Samples> publisher;
    /** The samples since the last publication, by pipe ARN; guarded by this. */
    private Map<String, Samples> samples = new LinkedHashMap<>();

    @Inject
    public PipesMetrics(CloudWatchMetricsService cloudWatch, EmulatorConfig config) {
        this(cloudWatch, config.services().pipes().enabled() && config.services().cloudwatchmetrics().enabled(),
                config.services().cloudwatchmetrics().maxStoredDatapoints(), System::nanoTime);
    }

    PipesMetrics(CloudWatchMetricsService cloudWatch, boolean enabled, int maxStoredDatapoints,
                 LongSupplier nanoClock) {
        this.enabled = enabled;
        this.nanoClock = nanoClock;
        this.publisher = new MinuteMetricsPublisher<>(cloudWatch, NAMESPACE, enabled, maxStoredDatapoints) {
            @Override
            protected List<Samples> collectTargets(Instant now) {
                return drain();
            }

            @Override
            protected List<MetricDatum> collectDatums(Samples target, long timestampSeconds) {
                List<Dimension> dimensions = List.of(new Dimension("PipeName", target.pipe().getName()));
                List<MetricDatum> datums = new ArrayList<>();
                target.metrics().forEach((metricName, statistic) -> {
                    MetricDatum datum = MetricDatum.of(metricName, statistic.unit, statistic.sum, dimensions,
                            timestampSeconds);
                    datum.setSampleCount(statistic.sampleCount);
                    datum.setSum(statistic.sum);
                    datum.setMinimum(statistic.minimum);
                    datum.setMaximum(statistic.maximum);
                    datums.add(datum);
                });
                return datums;
            }

            @Override
            protected String accountId(Samples target) {
                return target.arn().accountId();
            }

            @Override
            protected String region(Samples target) {
                return target.arn().region();
            }

            @Override
            protected String targetName(Samples target) {
                return target.pipe().getName();
            }

            @Override
            protected VendedResource resource(Samples target) {
                return new VendedResource(RESOURCE_TYPE, target.pipe().getArn(), target.pipe().getTags());
            }
        };
    }

    /** Counts nothing: for a poller built without CDI. */
    static PipesMetrics disabled() {
        return new PipesMetrics(null, false, 0, System::nanoTime);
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

    /** An execution of {@code pipe} starting now with {@code events} events; its samples count once it ends. */
    Execution start(Pipe pipe, int events) {
        return new Execution(pipe, events);
    }

    private synchronized void record(Pipe pipe, Map<String, Statistic> metrics) {
        if (!AwsArnUtils.isArnFor(pipe.getArn(), "pipes")) {
            return;
        }
        Map<String, Statistic> pipeMetrics = samples.computeIfAbsent(pipe.getArn(),
                arn -> new Samples(pipe, AwsArnUtils.parse(arn), new LinkedHashMap<>())).metrics();
        metrics.forEach((metricName, statistic) -> {
            Statistic total = pipeMetrics.computeIfAbsent(metricName, name -> new Statistic(statistic.unit));
            total.sampleCount += statistic.sampleCount;
            total.sum += statistic.sum;
            total.minimum = Math.min(total.minimum, statistic.minimum);
            total.maximum = Math.max(total.maximum, statistic.maximum);
        });
    }

    private synchronized List<Samples> drain() {
        List<Samples> drained = new ArrayList<>(samples.values());
        samples = new LinkedHashMap<>();
        return drained;
    }

    /**
     * One execution, run by one thread: its enrichment stage, if the pipe has an enrichment, then its target stage,
     * made of one or more target invocations, or skipped when the enrichment answered nothing.
     */
    final class Execution {

        private final Pipe pipe;
        private final int events;
        private final long started;
        private long enrichmentNanos = -1;
        private boolean enrichmentFailed;
        private long targetNanos;
        private int targetInvocations;
        private int targetFailures;
        private boolean targetSkipped;
        private boolean ended;

        private Execution(Pipe pipe, int events) {
            this.pipe = pipe;
            this.events = events;
            this.started = nanoClock.getAsLong();
        }

        /** Runs the enrichment stage; a call that throws fails it. */
        String enrich(Supplier<String> enrichment) {
            long start = nanoClock.getAsLong();
            try {
                return enrichment.get();
            } catch (RuntimeException e) {
                enrichmentFailed = true;
                throw e;
            } finally {
                enrichmentNanos = nanoClock.getAsLong() - start;
            }
        }

        /** Runs one invocation of the target stage; an invocation that throws failed. */
        void target(Runnable invocation) {
            long start = nanoClock.getAsLong();
            targetInvocations++;
            try {
                invocation.run();
            } catch (RuntimeException e) {
                targetFailures++;
                throw e;
            } finally {
                targetNanos += nanoClock.getAsLong() - start;
            }
        }

        /** The enrichment answered nothing, so the target stage is skipped. */
        void skipTarget() {
            targetSkipped = true;
        }

        /** Counts the execution's samples, once. */
        void end() {
            if (ended || !enabled) {
                return;
            }
            ended = true;
            boolean targetFailed = targetInvocations > 0 && targetFailures == targetInvocations;
            boolean targetPartiallyFailed = targetFailures > 0 && targetFailures < targetInvocations;
            Map<String, Statistic> metrics = new LinkedHashMap<>();
            sample(metrics, EVENT_COUNT, NONE, events);
            sample(metrics, DURATION, MILLISECONDS, millis(nanoClock.getAsLong() - started));
            sample(metrics, EXECUTION_FAILED, NONE, enrichmentFailed || targetFailed ? 1 : 0);
            sample(metrics, EXECUTION_PARTIALLY_FAILED, NONE, targetPartiallyFailed ? 1 : 0);
            if (enrichmentNanos >= 0) {
                sample(metrics, ENRICHMENT_STAGE_DURATION, MILLISECONDS, millis(enrichmentNanos));
                sample(metrics, ENRICHMENT_STAGE_FAILED, NONE, enrichmentFailed ? 1 : 0);
            }
            if (!enrichmentFailed) {
                sample(metrics, TARGET_STAGE_SKIPPED, COUNT, targetSkipped ? 1 : 0);
            }
            if (targetInvocations > 0) {
                sample(metrics, TARGET_STAGE_DURATION, MILLISECONDS, millis(targetNanos));
                sample(metrics, TARGET_STAGE_FAILED, NONE, targetFailed ? 1 : 0);
                sample(metrics, TARGET_STAGE_PARTIALLY_FAILED, NONE, targetPartiallyFailed ? 1 : 0);
            }
            record(pipe, metrics);
        }

        private static void sample(Map<String, Statistic> metrics, String metricName, String unit, double value) {
            metrics.computeIfAbsent(metricName, name -> new Statistic(unit)).add(value);
        }

        private static double millis(long nanos) {
            return nanos / 1_000_000.0;
        }
    }
}
