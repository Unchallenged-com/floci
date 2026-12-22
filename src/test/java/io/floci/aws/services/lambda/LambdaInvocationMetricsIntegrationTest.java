package io.floci.aws.services.lambda;

import io.floci.aws.services.cloudwatch.metrics.EndedMinuteTicks;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.LambdaCodeFixtures;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.retry.AwsRetryStrategy;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudwatch.CloudWatchClient;
import software.amazon.awssdk.services.cloudwatch.model.Datapoint;
import software.amazon.awssdk.services.cloudwatch.model.StandardUnit;
import software.amazon.awssdk.services.cloudwatch.model.Statistic;
import software.amazon.awssdk.services.lambda.LambdaClient;
import software.amazon.awssdk.services.lambda.model.InvocationType;
import software.amazon.awssdk.services.lambda.model.InvokeResponse;
import software.amazon.awssdk.services.lambda.model.Runtime;
import software.amazon.awssdk.services.lambda.model.TooManyRequestsException;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.Message;
import software.amazon.awssdk.services.sqs.model.QueueAttributeName;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Each run of a function's code counts in its {@code Invocations} metric, a run that ends in a function error also
 * in {@code Errors}, and an asynchronous event Lambda stops retrying without a successful run in
 * {@code AsyncEventsDropped}, an invocation request refused for want of concurrency in {@code Throttles}, and each execution's time in
 * {@code Duration}, on the function and across all functions, as the
 * Lambda Developer Guide describes.
 */
@QuarkusTest
class LambdaInvocationMetricsIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String HANDLER = """
            exports.handler = async (event) => {
              if (event.sleepMs) {
                await new Promise((resolve) => setTimeout(resolve, event.sleepMs));
              }
              if (event.fail) {
                throw new Error("asked to fail");
              }
              return { ok: true };
            };
            """;

    @Inject
    LambdaMetrics metrics;

    @Test
    void invocationsErrorsAndDroppedEventsAreCountedOnTheFunction() {
        try (LambdaClient lambda = AwsTestClients.create(LambdaClient.builder(), ACCOUNT, Region.US_EAST_1);
             SqsClient sqs = AwsTestClients.create(SqsClient.builder(), ACCOUNT, Region.US_EAST_1);
             CloudWatchClient cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT,
                     Region.US_EAST_1)) {
            createFunction(lambda, "lambda-metrics-sync");
            InvokeResponse succeeded = lambda.invoke(request -> request.functionName("lambda-metrics-sync")
                    .payload(SdkBytes.fromUtf8String("{}")));
            assertNull(succeeded.functionError());
            InvokeResponse failed = lambda.invoke(request -> request.functionName("lambda-metrics-sync")
                    .payload(SdkBytes.fromUtf8String("{\"fail\":true}")));
            assertEquals("Unhandled", failed.functionError());

            String queueUrl = sqs.createQueue(request -> request.queueName("lambda-metrics-on-failure")).queueUrl();
            String queueArn = sqs.getQueueAttributes(request -> request.queueUrl(queueUrl)
                    .attributeNames(QueueAttributeName.QUEUE_ARN)).attributes().get(QueueAttributeName.QUEUE_ARN);
            createFunction(lambda, "lambda-metrics-async");
            lambda.putFunctionEventInvokeConfig(request -> request.functionName("lambda-metrics-async")
                    .maximumRetryAttempts(0)
                    .destinationConfig(destinations -> destinations.onFailure(onFailure ->
                            onFailure.destination(queueArn))));
            lambda.invoke(request -> request.functionName("lambda-metrics-async")
                    .invocationType(InvocationType.EVENT)
                    .payload(SdkBytes.fromUtf8String("{\"fail\":true}")));
            awaitOnFailureRecord(sqs, queueUrl);

            publishTheEndedMinute();

            assertEquals(2.0, sum(cloudWatch, "Invocations", "lambda-metrics-sync"));
            assertEquals(1.0, sum(cloudWatch, "Errors", "lambda-metrics-sync"));
            assertEquals(0.0, sum(cloudWatch, "AsyncEventsDropped", "lambda-metrics-sync"));
            assertEquals(1.0, sum(cloudWatch, "Invocations", "lambda-metrics-async"));
            assertEquals(1.0, sum(cloudWatch, "Errors", "lambda-metrics-async"));
            assertEquals(1.0, sum(cloudWatch, "AsyncEventsDropped", "lambda-metrics-async"));
            assertTrue(acrossAllFunctions(cloudWatch, "Invocations") >= 3.0);
            assertTrue(acrossAllFunctions(cloudWatch, "Errors") >= 2.0);
        }
    }

    @Test
    void throttledInvocationRequestsAreCountedOnTheFunction() {
        // Each retry of a throttled request is one more throttled request, so the client sends it once.
        try (LambdaClient lambda = AwsTestClients.create(LambdaClient.builder()
                .overrideConfiguration(override -> override.retryStrategy(AwsRetryStrategy.doNotRetry())),
                ACCOUNT, Region.US_EAST_1);
             CloudWatchClient cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT,
                     Region.US_EAST_1)) {
            createFunction(lambda, "lambda-metrics-throttled");
            lambda.putFunctionConcurrency(request -> request.functionName("lambda-metrics-throttled")
                    .reservedConcurrentExecutions(0));

            TooManyRequestsException throttled = assertThrows(TooManyRequestsException.class,
                    () -> lambda.invoke(request -> request.functionName("lambda-metrics-throttled")
                            .payload(SdkBytes.fromUtf8String("{}"))));
            assertEquals(429, throttled.statusCode());
            lambda.invoke(request -> request.functionName("lambda-metrics-throttled")
                    .invocationType(InvocationType.EVENT)
                    .payload(SdkBytes.fromUtf8String("{}")));

            await().atMost(Duration.ofSeconds(30)).pollInterval(Duration.ofSeconds(1)).untilAsserted(() -> {
                publishTheEndedMinute();
                assertEquals(1.0, sum(cloudWatch, "AsyncEventsDropped", "lambda-metrics-throttled"));
            });
            assertEquals(2.0, sum(cloudWatch, "Throttles", "lambda-metrics-throttled"));
            assertEquals(0.0, sum(cloudWatch, "Invocations", "lambda-metrics-throttled"));
            assertEquals(0.0, sum(cloudWatch, "Errors", "lambda-metrics-throttled"));
            assertEquals(List.of(), datapoints(cloudWatch, "Duration", "lambda-metrics-throttled"));
            assertTrue(acrossAllFunctions(cloudWatch, "Throttles") >= 2.0);
        }
    }

    @Test
    void eachExecutionCountsItsDurationInMilliseconds() {
        try (LambdaClient lambda = AwsTestClients.create(LambdaClient.builder(), ACCOUNT, Region.US_EAST_1);
             CloudWatchClient cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT,
                     Region.US_EAST_1)) {
            createFunction(lambda, "lambda-metrics-duration");
            lambda.invoke(request -> request.functionName("lambda-metrics-duration")
                    .payload(SdkBytes.fromUtf8String("{\"sleepMs\":300}")));
            lambda.invoke(request -> request.functionName("lambda-metrics-duration")
                    .payload(SdkBytes.fromUtf8String("{\"sleepMs\":300,\"fail\":true}")));

            publishTheEndedMinute();

            List<Datapoint> durations = datapoints(cloudWatch, "Duration", "lambda-metrics-duration");
            assertEquals(2.0, durations.stream().mapToDouble(Datapoint::sampleCount).sum());
            assertTrue(durations.stream().allMatch(datapoint -> datapoint.minimum() >= 300.0), durations.toString());
            assertTrue(durations.stream().allMatch(datapoint -> datapoint.unit() == StandardUnit.MILLISECONDS),
                    durations.toString());
        }
    }

    private static void createFunction(LambdaClient lambda, String name) {
        lambda.createFunction(request -> request.functionName(name)
                .runtime(Runtime.NODEJS20_X)
                .role("arn:aws:iam::" + ACCOUNT + ":role/lambda-role")
                .handler("index.handler")
                .timeout(30)
                .code(code -> code.zipFile(SdkBytes.fromByteArray(LambdaCodeFixtures.nodeJsZip(HANDLER)))));
    }

    /** The OnFailure record is sent once Lambda has given up on the event, so its arrival ends the event. */
    private static void awaitOnFailureRecord(SqsClient sqs, String queueUrl) {
        long deadline = System.currentTimeMillis() + 120_000;
        while (System.currentTimeMillis() < deadline) {
            List<Message> messages = sqs.receiveMessage(request -> request.queueUrl(queueUrl)
                    .waitTimeSeconds(5)).messages();
            if (!messages.isEmpty()) {
                return;
            }
        }
        throw new AssertionError("Lambda never sent the failed event's OnFailure record");
    }

    /**
     * Runs the minute publisher's tick now, as if the minute had ended, instead of waiting for it. A tick the
     * scheduler ran meanwhile has published its share already; the sums cover both.
     */
    private void publishTheEndedMinute() {
        metrics.publish(EndedMinuteTicks.next());
    }

    /** The metric's sum on no dimension, the aggregate of every function of the account and Region. */
    private static double acrossAllFunctions(CloudWatchClient cloudWatch, String metricName) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MINUTES);
        return cloudWatch.getMetricStatistics(request -> request
                        .namespace("AWS/Lambda")
                        .metricName(metricName)
                        .startTime(now.minus(1, ChronoUnit.HOURS))
                        .endTime(now.plus(2, ChronoUnit.MINUTES))
                        .period(3600)
                        .statistics(Statistic.SUM))
                .datapoints().stream()
                .mapToDouble(Datapoint::sum)
                .sum();
    }

    private static List<Datapoint> datapoints(CloudWatchClient cloudWatch, String metricName, String functionName) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MINUTES);
        return cloudWatch.getMetricStatistics(request -> request
                        .namespace("AWS/Lambda")
                        .metricName(metricName)
                        .dimensions(dimension -> dimension.name("FunctionName").value(functionName))
                        .startTime(now.minus(1, ChronoUnit.HOURS))
                        .endTime(now.plus(2, ChronoUnit.MINUTES))
                        .period(3600)
                        .statistics(Statistic.SAMPLE_COUNT, Statistic.MINIMUM))
                .datapoints();
    }

    private static double sum(CloudWatchClient cloudWatch, String metricName, String functionName) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MINUTES);
        return cloudWatch.getMetricStatistics(request -> request
                        .namespace("AWS/Lambda")
                        .metricName(metricName)
                        .dimensions(dimension -> dimension.name("FunctionName").value(functionName))
                        .startTime(now.minus(1, ChronoUnit.HOURS))
                        .endTime(now.plus(2, ChronoUnit.MINUTES))
                        .period(3600)
                        .statistics(Statistic.SUM))
                .datapoints().stream()
                .mapToDouble(Datapoint::sum)
                .sum();
    }
}
