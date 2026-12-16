package io.floci.aws.services.pipes;

import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudwatch.CloudWatchClient;
import software.amazon.awssdk.services.cloudwatch.model.Datapoint;
import software.amazon.awssdk.services.cloudwatch.model.Dimension;
import software.amazon.awssdk.services.cloudwatch.model.Metric;
import software.amazon.awssdk.services.cloudwatch.model.Statistic;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static io.restassured.RestAssured.given;
import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A pipe's executions are counted in the {@code AWS/EventBridge/Pipes} metrics the EventBridge User Guide lists, on
 * the {@code PipeName} dimension alone: its events, its failed and partially failed executions, and the stage that
 * failed, with 0 for an execution that did not fail.
 */
@QuarkusTest
class PipesCloudWatchMetricsIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String REGION = "us-east-1";
    private static final String NAMESPACE = "AWS/EventBridge/Pipes";
    private static final String SQS_CONTENT_TYPE = "application/x-www-form-urlencoded";
    private static final AtomicInteger PUBLICATIONS = new AtomicInteger();

    @Inject
    PipesMetrics metrics;

    private final List<String> pipes = new ArrayList<>();
    private final List<String> queues = new ArrayList<>();

    @AfterEach
    void cleanUp() {
        pipes.forEach(pipe -> given().when().delete("/v1/pipes/" + pipe));
        queues.forEach(queue -> given().contentType(SQS_CONTENT_TYPE)
                .formParam("Action", "DeleteQueue").formParam("QueueUrl", queueUrl(queue))
                .when().post("/"));
    }

    @Test
    void aDeliveredExecutionCountsItsEventsAndZeroFailures() {
        String source = createQueue("metrics-ok-source");
        String target = createQueue("metrics-ok-target");
        String pipe = createPipe("metrics-ok", source, queueArn(target), null, null, "RUNNING");

        sendMessage(source, "{\"n\":1}");
        await().atMost(Duration.ofSeconds(15)).until(() -> queueAttribute(target, "ApproximateNumberOfMessages") == 1);
        publishTheEndedMinute();

        try (CloudWatchClient cloudWatch = cloudWatch()) {
            assertStatistic(cloudWatch, pipe, "EventCount", "None", 1, 1);
            assertStatistic(cloudWatch, pipe, "ExecutionFailed", "None", 1, 0);
            assertStatistic(cloudWatch, pipe, "ExecutionPartiallyFailed", "None", 1, 0);
            assertStatistic(cloudWatch, pipe, "TargetStageFailed", "None", 1, 0);
            assertStatistic(cloudWatch, pipe, "TargetStagePartiallyFailed", "None", 1, 0);
            assertStatistic(cloudWatch, pipe, "TargetStageSkipped", "Count", 1, 0);
            assertEquals(1.0, statistic(cloudWatch, pipe, "Duration").sampleCount());
            assertEquals("Milliseconds", statistic(cloudWatch, pipe, "Duration").unit());
            assertEquals(1.0, statistic(cloudWatch, pipe, "TargetStageDuration").sampleCount());
            assertEquals(0.0, statistic(cloudWatch, pipe, "EnrichmentStageFailed").sampleCount(),
                    "a pipe without an enrichment has no enrichment stage");

            List<Metric> listed = cloudWatch.listMetrics(request -> request.namespace(NAMESPACE)
                    .dimensions(filter -> filter.name("PipeName").value(pipe))).metrics();
            assertEquals(Set.of("EventCount", "Duration", "ExecutionFailed", "ExecutionPartiallyFailed",
                            "TargetStageDuration", "TargetStageFailed", "TargetStagePartiallyFailed",
                            "TargetStageSkipped"),
                    listed.stream().map(Metric::metricName).collect(Collectors.toSet()));
            for (Metric metric : listed) {
                assertEquals(List.of(pipeName(pipe)), metric.dimensions(), metric.metricName());
            }
        }
    }

    @Test
    void aTargetThatFailsFailsTheExecutionAtItsTargetStage() {
        String source = createQueue("metrics-failing-source");
        String pipe = createPipe("metrics-failing", source,
                "arn:aws:lambda:" + REGION + ":" + ACCOUNT + ":function:metrics-missing-target", null, null, "RUNNING");

        sendMessage(source, "{\"n\":1}");
        await().atMost(Duration.ofSeconds(15))
                .until(() -> queueAttribute(source, "ApproximateNumberOfMessagesNotVisible") == 1);
        await().atMost(Duration.ofSeconds(15)).until(() -> {
            publishTheEndedMinute();
            try (CloudWatchClient cloudWatch = cloudWatch()) {
                return statistic(cloudWatch, pipe, "ExecutionFailed").sum() >= 1;
            }
        });

        try (CloudWatchClient cloudWatch = cloudWatch()) {
            Totals failed = statistic(cloudWatch, pipe, "ExecutionFailed");
            assertEquals(failed.sampleCount(), failed.sum(), "every execution failed");
            Totals targetFailed = statistic(cloudWatch, pipe, "TargetStageFailed");
            assertEquals(failed.sum(), targetFailed.sum());
            assertEquals(0.0, statistic(cloudWatch, pipe, "ExecutionPartiallyFailed").sum());
        }
    }

    @Test
    void aTargetThatTakesPartOfTheBatchPartiallyFailsTheExecution() {
        String source = createQueue("metrics-partial-source");
        String pipe = createPipe("metrics-partial", source,
                "arn:aws:events:" + REGION + ":" + ACCOUNT + ":event-bus/default", null,
                "{\"EventBridgeEventBusParameters\":{\"Source\":\"metrics.test\",\"DetailType\":\"$.body.type\"}}",
                "STOPPED");
        sendMessage(source, "{\"type\":\"order\"}");
        sendMessage(source, "{\"untyped\":true}");

        given().contentType("application/json").when().post("/v1/pipes/" + pipe + "/start").then().statusCode(200);
        await().atMost(Duration.ofSeconds(15)).until(() -> queueAttribute(source, "ApproximateNumberOfMessages") == 0
                && queueAttribute(source, "ApproximateNumberOfMessagesNotVisible") == 1);
        publishTheEndedMinute();

        try (CloudWatchClient cloudWatch = cloudWatch()) {
            assertStatistic(cloudWatch, pipe, "EventCount", "None", 1, 2);
            assertStatistic(cloudWatch, pipe, "ExecutionPartiallyFailed", "None", 1, 1);
            assertStatistic(cloudWatch, pipe, "TargetStagePartiallyFailed", "None", 1, 1);
            assertStatistic(cloudWatch, pipe, "ExecutionFailed", "None", 1, 0);
            assertStatistic(cloudWatch, pipe, "TargetStageFailed", "None", 1, 0);
        }
    }

    @Test
    void anEnrichmentThatFailsFailsTheExecutionBeforeItsTargetStage() {
        String source = createQueue("metrics-enrichment-source");
        String target = createQueue("metrics-enrichment-target");
        String pipe = createPipe("metrics-enrichment", source, queueArn(target),
                "arn:aws:lambda:" + REGION + ":" + ACCOUNT + ":function:metrics-missing-enrichment", null, "RUNNING");

        sendMessage(source, "{\"n\":1}");
        await().atMost(Duration.ofSeconds(15))
                .until(() -> queueAttribute(source, "ApproximateNumberOfMessagesNotVisible") == 1);
        await().atMost(Duration.ofSeconds(15)).until(() -> {
            publishTheEndedMinute();
            try (CloudWatchClient cloudWatch = cloudWatch()) {
                return statistic(cloudWatch, pipe, "EnrichmentStageFailed").sum() >= 1;
            }
        });

        try (CloudWatchClient cloudWatch = cloudWatch()) {
            Totals enrichmentFailed = statistic(cloudWatch, pipe, "EnrichmentStageFailed");
            assertEquals(enrichmentFailed.sampleCount(), enrichmentFailed.sum());
            assertEquals(enrichmentFailed.sum(), statistic(cloudWatch, pipe, "ExecutionFailed").sum());
            assertEquals(enrichmentFailed.sampleCount(),
                    statistic(cloudWatch, pipe, "EnrichmentStageDuration").sampleCount());
            assertEquals(0.0, statistic(cloudWatch, pipe, "TargetStageFailed").sampleCount(),
                    "the execution never reached its target stage");
            assertEquals(0.0, statistic(cloudWatch, pipe, "TargetStageSkipped").sampleCount());
        }
    }

    /** The sum of a pipe's datapoints of {@code metricName} from an hour ago on, and the unit they carry. */
    private record Totals(double sampleCount, double sum, String unit) {
    }

    private static Totals statistic(CloudWatchClient cloudWatch, String pipe, String metricName) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MINUTES);
        List<Datapoint> datapoints = cloudWatch.getMetricStatistics(request -> request
                        .namespace(NAMESPACE)
                        .metricName(metricName)
                        .dimensions(pipeName(pipe))
                        .startTime(now.minus(1, ChronoUnit.HOURS))
                        .endTime(now.plus(1, ChronoUnit.DAYS))
                        .period(60)
                        .statistics(Statistic.SAMPLE_COUNT, Statistic.SUM))
                .datapoints();
        String unit = datapoints.isEmpty() ? null : datapoints.getFirst().unitAsString();
        return new Totals(datapoints.stream().mapToDouble(Datapoint::sampleCount).sum(),
                datapoints.stream().mapToDouble(Datapoint::sum).sum(), unit);
    }

    private static void assertStatistic(CloudWatchClient cloudWatch, String pipe, String metricName, String unit,
                                        double sampleCount, double sum) {
        Totals totals = statistic(cloudWatch, pipe, metricName);
        assertEquals(sampleCount, totals.sampleCount(), metricName + " SampleCount");
        assertEquals(sum, totals.sum(), metricName + " Sum");
        assertEquals(unit, totals.unit(), metricName + " unit");
    }

    private static Dimension pipeName(String pipe) {
        return Dimension.builder().name("PipeName").value(pipe).build();
    }

    private static CloudWatchClient cloudWatch() {
        return AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT, Region.US_EAST_1);
    }

    /**
     * Runs the minute publisher's tick now instead of waiting for the minute to end. The publisher publishes a minute
     * once, so each call publishes as a minute later than the last, which the reads' window covers. A tick the
     * scheduler ran meanwhile has published its share already; the sums cover both.
     */
    private void publishTheEndedMinute() {
        metrics.publish(Instant.now().plusSeconds(30 + 60L * PUBLICATIONS.incrementAndGet()));
    }

    private String createPipe(String prefix, String sourceQueue, String target, String enrichment,
                              String targetParameters, String desiredState) {
        String name = prefix + "-" + UUID.randomUUID().toString().substring(0, 8);
        given()
            .contentType("application/json")
            .body("""
                {"Source": "%s", "Target": "%s", "RoleArn": "arn:aws:iam::%s:role/pipe-role",
                 "DesiredState": "%s"%s%s}
                """.formatted(queueArn(sourceQueue), target, ACCOUNT, desiredState,
                    enrichment == null ? "" : ", \"Enrichment\": \"" + enrichment + "\"",
                    targetParameters == null ? "" : ", \"TargetParameters\": " + targetParameters))
        .when()
            .post("/v1/pipes/" + name)
        .then()
            .statusCode(200);
        pipes.add(name);
        return name;
    }

    private String createQueue(String prefix) {
        String name = prefix + "-" + UUID.randomUUID().toString().substring(0, 8);
        given().contentType(SQS_CONTENT_TYPE).formParam("Action", "CreateQueue").formParam("QueueName", name)
                .when().post("/").then().statusCode(200);
        queues.add(name);
        return name;
    }

    private static void sendMessage(String queue, String body) {
        given().contentType(SQS_CONTENT_TYPE).formParam("Action", "SendMessage")
                .formParam("QueueUrl", queueUrl(queue)).formParam("MessageBody", body)
                .when().post("/").then().statusCode(200);
    }

    private static int queueAttribute(String queue, String attributeName) {
        String body = given().contentType(SQS_CONTENT_TYPE).formParam("Action", "GetQueueAttributes")
                .formParam("QueueUrl", queueUrl(queue)).formParam("AttributeName.1", attributeName)
                .when().post("/").then().statusCode(200).extract().body().asString();
        Matcher value = Pattern.compile("<Value>(\\d+)</Value>").matcher(body);
        assertTrue(value.find(), attributeName + " missing from " + body);
        return Integer.parseInt(value.group(1));
    }

    private static String queueUrl(String queue) {
        return "http://localhost:4566/" + ACCOUNT + "/" + queue;
    }

    private static String queueArn(String queue) {
        return "arn:aws:sqs:" + REGION + ":" + ACCOUNT + ":" + queue;
    }
}
