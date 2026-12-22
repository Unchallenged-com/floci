package io.floci.aws.services.scheduler;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.services.cloudwatch.metrics.EndedMinuteTicks;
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
import java.util.ArrayList;
import java.util.List;

import static io.floci.aws.services.scheduler.SchedulerTestHarness.REGION;
import static io.floci.aws.services.scheduler.SchedulerTestHarness.ROLE_ARN;
import static io.floci.aws.services.scheduler.SchedulerTestHarness.atExpression;
import static io.floci.aws.services.scheduler.SchedulerTestHarness.queueArn;
import static io.floci.aws.services.scheduler.SchedulerTestHarness.uniqueName;
import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Each call to a schedule's target counts in {@code InvocationAttemptCount}, one that returns an error in
 * {@code TargetErrorCount}, one the target refuses for throttling in {@code TargetErrorThrottledCount} too, and an
 * occurrence that exhausted its retry policy in {@code InvocationDroppedCount}, as the EventBridge Scheduler User
 * Guide describes, on the schedule group; a delivered occurrence counts only its attempt.
 */
@QuarkusTest
class SchedulerInvocationMetricsIntegrationTest {

    private static final String ACCOUNT = "000000000000";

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
    private final List<String[]> groupedSchedules = new ArrayList<>();

    @BeforeEach
    void createHarness() {
        harness = new SchedulerTestHarness(schedulerService, scheduleInvoker, sqsService, metrics, config);
    }

    @AfterEach
    void cleanUp() {
        for (String[] groupAndName : groupedSchedules) {
            schedulerService.deleteSchedule(groupAndName[1], groupAndName[0], REGION);
            schedulerService.deleteScheduleGroup(groupAndName[0], REGION);
        }
        harness.cleanUp();
    }

    @Test
    void targetErrorsAndDroppedInvocationsAreCountedOnTheGroup() {
        String failingGroup = uniqueName("metrics-failing");
        String targetQueue = uniqueName("metrics-target");
        harness.createQueue(targetQueue);
        fire(failingGroup, queueArn(targetQueue), 2, Integer.MAX_VALUE);

        String deliveredGroup = uniqueName("metrics-delivered");
        fire(deliveredGroup, queueArn(targetQueue), 0, 0);

        publishTheEndedMinute();

        try (CloudWatchClient cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT,
                Region.US_EAST_1)) {
            assertEquals(3.0, sum(cloudWatch, "TargetErrorCount", failingGroup));
            assertEquals(1.0, sum(cloudWatch, "InvocationDroppedCount", failingGroup));
            assertEquals(0.0, sum(cloudWatch, "TargetErrorCount", deliveredGroup));
            assertEquals(0.0, sum(cloudWatch, "InvocationDroppedCount", deliveredGroup));
        }
    }

    @Test
    void everyAttemptAndEachThrottledCallAreCountedOnTheGroup() {
        String targetQueue = uniqueName("metrics-attempts-target");
        harness.createQueue(targetQueue);
        String failingGroup = uniqueName("metrics-attempts-failing");
        fire(failingGroup, queueArn(targetQueue), 2, Integer.MAX_VALUE);
        String throttledGroup = uniqueName("metrics-attempts-throttled");
        fire(throttledGroup, queueArn(targetQueue), 1, 1,
                new AwsException("ThrottlingException", "Rate exceeded", 400));
        String deliveredGroup = uniqueName("metrics-attempts-delivered");
        fire(deliveredGroup, queueArn(targetQueue), 0, 0);

        publishTheEndedMinute();

        try (CloudWatchClient cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT,
                Region.US_EAST_1)) {
            assertEquals(3.0, sum(cloudWatch, "InvocationAttemptCount", failingGroup));
            assertEquals(0.0, sum(cloudWatch, "TargetErrorThrottledCount", failingGroup));
            assertEquals(2.0, sum(cloudWatch, "InvocationAttemptCount", throttledGroup));
            assertEquals(1.0, sum(cloudWatch, "TargetErrorCount", throttledGroup));
            assertEquals(1.0, sum(cloudWatch, "TargetErrorThrottledCount", throttledGroup));
            assertEquals(0.0, sum(cloudWatch, "InvocationDroppedCount", throttledGroup));
            assertEquals(1.0, sum(cloudWatch, "InvocationAttemptCount", deliveredGroup));
            assertEquals(0.0, sum(cloudWatch, "TargetErrorThrottledCount", deliveredGroup));
        }
    }

    /**
     * Fires a one-time schedule of a new group with {@code retries} retries, each of the first {@code failures}
     * calls to its target failing with a server error, and runs its retries until it is resolved.
     */
    private void fire(String group, String targetArn, int retries, int failures) {
        fire(group, targetArn, retries, failures,
                new AwsException("InternalFailure", "The target is unavailable.", 500));
    }

    /** As {@link #fire(String, String, int, int)}, each failing call refused with {@code failure}. */
    private void fire(String group, String targetArn, int retries, int failures, AwsException failure) {
        given().contentType("application/json").body("{}")
                .when().post("/schedule-groups/" + group)
                .then().statusCode(200);
        String scheduleName = uniqueName("metrics-schedule");
        Instant fireAt = Instant.now().plus(1, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);
        given().contentType("application/json")
                .body("""
                        {"GroupName":"%s","ScheduleExpression":"%s","FlexibleTimeWindow":{"Mode":"OFF"},
                         "Target":{"Arn":"%s","RoleArn":"%s","Input":"{}",
                                   "RetryPolicy":{"MaximumEventAgeInSeconds":3600,"MaximumRetryAttempts":%d}}}
                        """.formatted(group, atExpression(fireAt), targetArn, ROLE_ARN, retries))
                .when().post("/schedules/" + scheduleName)
                .then().statusCode(200);
        groupedSchedules.add(new String[] {group, scheduleName});
        Schedule schedule = schedulerService.getSchedule(scheduleName, group, REGION);
        ScheduleDispatcher dispatcher = harness.dispatcherFor(schedule, failures, failure);
        // The first retry waits a minute and each later one twice as long, well within the event's hour.
        Instant now = fireAt.plusSeconds(1);
        for (int attempt = 0; attempt <= retries; attempt++) {
            dispatcher.tick(now);
            now = now.plusSeconds(60L << attempt).plusSeconds(1);
        }
    }

    /**
     * Runs the minute publisher's tick now, as if the minute had ended, instead of waiting for it. A tick the
     * scheduler ran meanwhile has published its share already; the sums cover both.
     */
    private void publishTheEndedMinute() {
        metrics.publish(EndedMinuteTicks.next());
    }

    private static double sum(CloudWatchClient cloudWatch, String metricName, String group) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MINUTES);
        return cloudWatch.getMetricStatistics(request -> request
                        .namespace("AWS/Scheduler")
                        .metricName(metricName)
                        .dimensions(Dimension.builder().name("ScheduleGroup").value(group).build())
                        .startTime(now.minus(1, ChronoUnit.HOURS))
                        .endTime(now.plus(5, ChronoUnit.MINUTES))
                        .period(60)
                        .statistics(Statistic.SUM))
                .datapoints().stream()
                .mapToDouble(Datapoint::sum)
                .sum();
    }
}
