package io.floci.aws.services.scheduler;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.services.cloudwatch.metrics.EndedMinuteTicks;
import io.floci.aws.services.scheduler.model.DeadLetterConfig;
import io.floci.aws.services.scheduler.model.RetryPolicy;
import io.floci.aws.services.scheduler.model.Schedule;
import io.floci.aws.services.sqs.SqsService;
import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudwatch.CloudWatchClient;
import software.amazon.awssdk.services.cloudwatch.model.Datapoint;
import software.amazon.awssdk.services.cloudwatch.model.Dimension;
import software.amazon.awssdk.services.cloudwatch.model.Statistic;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static io.floci.aws.services.scheduler.SchedulerTestHarness.REGION;
import static io.floci.aws.services.scheduler.SchedulerTestHarness.atExpression;
import static io.floci.aws.services.scheduler.SchedulerTestHarness.uniqueName;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * A schedule's invocation that ran out of retries is counted in {@code InvocationsSentToDeadLetterCount} when its
 * dead-letter queue takes it, and in {@code InvocationsFailedToBeSentToDeadLetterCount} and its
 * {@code _<error code>} variant when the queue refuses it, as the EventBridge Scheduler User Guide describes, on the
 * schedule group and on the account.
 */
@QuarkusTest
class SchedulerDeadLetterMetricsIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String NAMESPACE = "AWS/Scheduler";
    private static final String NON_EXISTENT_QUEUE =
            "InvocationsFailedToBeSentToDeadLetterCount_AWS.SimpleQueueService.NonExistentQueue";

    @Inject
    ScheduleInvoker scheduleInvoker;

    @Inject
    SchedulerService schedulerService;

    @Inject
    SqsService sqsService;

    @Inject
    SchedulerMetrics metrics;

    @Inject
    EmulatorConfig config;

    private SchedulerTestHarness harness;

    @BeforeEach
    void createHarness() {
        harness = new SchedulerTestHarness(schedulerService, scheduleInvoker, sqsService, metrics, config);
    }

    @AfterEach
    void cleanUp() {
        harness.cleanUp();
    }

    @Test
    void deadLetterOutcomesAreCountedOnTheGroupAndTheAccount() {
        String dlqName = uniqueName("metrics-dlq");
        harness.createQueue(dlqName);
        exhaust(queueArn(dlqName));
        exhaust(queueArn(uniqueName("metrics-missing-dlq")));

        publishTheEndedMinute();

        try (CloudWatchClient cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT,
                Region.US_EAST_1)) {
            List<Dimension> group = List.of(Dimension.builder().name("ScheduleGroup").value("default").build());
            for (List<Dimension> dimensions : List.of(group, List.<Dimension>of())) {
                assertEquals(1.0, sum(cloudWatch, "InvocationsSentToDeadLetterCount", dimensions));
                assertEquals(1.0, sum(cloudWatch, "InvocationsFailedToBeSentToDeadLetterCount", dimensions));
                assertEquals(1.0, sum(cloudWatch, NON_EXISTENT_QUEUE, dimensions));
            }
        }
    }

    /** Fires a one-time schedule whose target queue does not exist, once, with no retry left after it. */
    private void exhaust(String deadLetterArn) {
        String scheduleName = uniqueName("metrics-dlq-schedule");
        Instant fireAt = Instant.now().plus(1, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);
        harness.createSchedule(scheduleName, atExpression(fireAt), "ENABLED",
                queueArn(uniqueName("metrics-missing-target")), "{}");
        Schedule schedule = schedulerService.getSchedule(scheduleName, null, REGION);
        schedule.getTarget().setDeadLetterConfig(new DeadLetterConfig(deadLetterArn));
        schedule.getTarget().setRetryPolicy(new RetryPolicy(3600, 0));
        harness.dispatcherFor(scheduleName, Integer.MAX_VALUE).tick(fireAt.plusSeconds(1));
    }

    private static String queueArn(String queueName) {
        return "arn:aws:sqs:" + REGION + ":" + ACCOUNT + ":" + queueName;
    }

    /**
     * Runs the minute publisher's tick now, as if the minute had ended, instead of waiting for it. A tick the
     * scheduler ran meanwhile has published its share already; the sums cover both.
     */
    private void publishTheEndedMinute() {
        metrics.publish(EndedMinuteTicks.next());
    }

    private static double sum(CloudWatchClient cloudWatch, String metricName, List<Dimension> dimensions) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MINUTES);
        return cloudWatch.getMetricStatistics(request -> request
                        .namespace(NAMESPACE)
                        .metricName(metricName)
                        .dimensions(dimensions)
                        .startTime(now.minus(1, ChronoUnit.HOURS))
                        .endTime(now.plus(2, ChronoUnit.MINUTES))
                        .period(3600)
                        .statistics(Statistic.SUM))
                .datapoints().stream()
                .mapToDouble(Datapoint::sum)
                .sum();
    }
}
