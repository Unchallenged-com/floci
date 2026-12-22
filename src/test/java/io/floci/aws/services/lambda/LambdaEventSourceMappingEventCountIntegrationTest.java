package io.floci.aws.services.lambda;

import io.floci.aws.services.cloudwatch.metrics.EndedMinuteTicks;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.LambdaCodeFixtures;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudwatch.CloudWatchClient;
import software.amazon.awssdk.services.cloudwatch.model.Datapoint;
import software.amazon.awssdk.services.cloudwatch.model.Statistic;
import software.amazon.awssdk.services.kinesis.KinesisClient;
import software.amazon.awssdk.services.lambda.LambdaClient;
import software.amazon.awssdk.services.lambda.model.EventSourceMappingMetric;
import software.amazon.awssdk.services.lambda.model.EventSourcePosition;
import software.amazon.awssdk.services.lambda.model.Runtime;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.QueueAttributeName;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * An event source mapping whose {@code MetricsConfig} names {@code EventCount} counts, on its
 * {@code EventSourceMappingUUID}, the events it read ({@code PolledEventCount}), those its filter criteria left out
 * ({@code FilteredOutEventCount}), those it invoked the function with ({@code InvokedEventCount}), those whose
 * invocation failed ({@code FailedInvokeEventCount}) and, for an SQS queue, those it deleted after processing
 * ({@code DeletedEventCount}), as the Lambda Developer Guide describes; a mapping without it counts nothing.
 */
@QuarkusTest
class LambdaEventSourceMappingEventCountIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String HANDLER = """
            exports.handler = async (event) => {
              if (JSON.stringify(event).includes("fail")) {
                throw new Error("asked to fail");
              }
              return {};
            };
            """;

    @Inject
    LambdaMetrics metrics;

    @Test
    void anSqsMappingCountsWhatItPolledFilteredInvokedAndDeleted() {
        try (LambdaClient lambda = AwsTestClients.create(LambdaClient.builder(), ACCOUNT, Region.US_EAST_1);
             SqsClient sqs = AwsTestClients.create(SqsClient.builder(), ACCOUNT, Region.US_EAST_1);
             CloudWatchClient cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT,
                     Region.US_EAST_1)) {
            createFunction(lambda, "esm-event-count-sqs");
            String counted = sqsMapping(lambda, sqs, "esm-event-count-counted", true);
            String uncounted = sqsMapping(lambda, sqs, "esm-event-count-uncounted", false);
            for (String queue : new String[] {"esm-event-count-counted", "esm-event-count-uncounted"}) {
                String queueUrl = sqs.getQueueUrl(request -> request.queueName(queue)).queueUrl();
                sqs.sendMessage(request -> request.queueUrl(queueUrl).messageBody("{\"keep\":true}"));
                sqs.sendMessage(request -> request.queueUrl(queueUrl).messageBody("{\"keep\":true}"));
                sqs.sendMessage(request -> request.queueUrl(queueUrl).messageBody("{\"keep\":false}"));
            }

            await().atMost(Duration.ofSeconds(90)).pollInterval(Duration.ofSeconds(1)).untilAsserted(() -> {
                publishTheEndedMinute();
                assertEquals(2.0, sum(cloudWatch, "DeletedEventCount", counted));
            });
            assertTrue(sum(cloudWatch, "PolledEventCount", counted) >= 3.0);
            assertEquals(1.0, sum(cloudWatch, "FilteredOutEventCount", counted));
            assertEquals(2.0, sum(cloudWatch, "InvokedEventCount", counted));
            assertEquals(0.0, sum(cloudWatch, "FailedInvokeEventCount", counted));
            assertEquals(0.0, sum(cloudWatch, "PolledEventCount", uncounted));
            assertEquals(0.0, sum(cloudWatch, "InvokedEventCount", uncounted));
            lambda.deleteEventSourceMapping(request -> request.uuid(counted));
            lambda.deleteEventSourceMapping(request -> request.uuid(uncounted));
        }
    }

    @Test
    void aKinesisMappingCountsTheEventsOfAFailedInvocation() {
        try (LambdaClient lambda = AwsTestClients.create(LambdaClient.builder(), ACCOUNT, Region.US_EAST_1);
             KinesisClient kinesis = AwsTestClients.create(KinesisClient.builder(), ACCOUNT, Region.US_EAST_1);
             CloudWatchClient cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT,
                     Region.US_EAST_1)) {
            createFunction(lambda, "esm-event-count-kinesis");
            kinesis.createStream(request -> request.streamName("esm-event-count-stream").shardCount(1));
            String streamArn = kinesis.describeStreamSummary(request -> request.streamName("esm-event-count-stream"))
                    .streamDescriptionSummary().streamARN();
            String uuid = lambda.createEventSourceMapping(request -> request.functionName("esm-event-count-kinesis")
                    .eventSourceArn(streamArn)
                    .startingPosition(EventSourcePosition.TRIM_HORIZON)
                    .maximumRetryAttempts(0)
                    .metricsConfig(config -> config.metrics(EventSourceMappingMetric.EVENT_COUNT))).uuid();
            // The record data reaches the function base64-encoded; the partition key as it is.
            for (int i = 0; i < 2; i++) {
                kinesis.putRecord(request -> request.streamName("esm-event-count-stream").partitionKey("fail")
                        .data(SdkBytes.fromUtf8String("{}")));
            }

            await().atMost(Duration.ofSeconds(90)).pollInterval(Duration.ofSeconds(1)).untilAsserted(() -> {
                publishTheEndedMinute();
                assertEquals(2.0, sum(cloudWatch, "DroppedEventCount", uuid));
            });
            assertTrue(sum(cloudWatch, "PolledEventCount", uuid) >= 2.0);
            assertEquals(0.0, sum(cloudWatch, "FilteredOutEventCount", uuid));
            assertEquals(2.0, sum(cloudWatch, "InvokedEventCount", uuid));
            assertEquals(2.0, sum(cloudWatch, "FailedInvokeEventCount", uuid));
            assertEquals(0.0, sum(cloudWatch, "DeletedEventCount", uuid));
            lambda.deleteEventSourceMapping(request -> request.uuid(uuid));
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

    /** A queue and a mapping from it that passes on only the messages whose body says {@code keep}. */
    private static String sqsMapping(LambdaClient lambda, SqsClient sqs, String queueName, boolean eventCount) {
        String queueUrl = sqs.createQueue(request -> request.queueName(queueName)).queueUrl();
        String queueArn = sqs.getQueueAttributes(request -> request.queueUrl(queueUrl)
                .attributeNames(QueueAttributeName.QUEUE_ARN)).attributes().get(QueueAttributeName.QUEUE_ARN);
        return lambda.createEventSourceMapping(request -> {
            request.functionName("esm-event-count-sqs")
                    .eventSourceArn(queueArn)
                    .batchSize(10)
                    .filterCriteria(criteria -> criteria.filters(filter ->
                            filter.pattern("{\"body\":{\"keep\":[true]}}")));
            if (eventCount) {
                request.metricsConfig(config -> config.metrics(EventSourceMappingMetric.EVENT_COUNT));
            }
        }).uuid();
    }

    /**
     * Runs the minute publisher's tick now, as if the minute had ended, instead of waiting for it. A tick the
     * scheduler ran meanwhile has published its share already; the sums cover both.
     */
    private void publishTheEndedMinute() {
        metrics.publish(EndedMinuteTicks.next());
    }

    private static double sum(CloudWatchClient cloudWatch, String metricName, String uuid) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MINUTES);
        return cloudWatch.getMetricStatistics(request -> request
                        .namespace("AWS/Lambda")
                        .metricName(metricName)
                        .dimensions(dimension -> dimension.name("EventSourceMappingUUID").value(uuid))
                        .startTime(now.minus(1, ChronoUnit.HOURS))
                        .endTime(now.plus(2, ChronoUnit.MINUTES))
                        .period(3600)
                        .statistics(Statistic.SUM))
                .datapoints().stream()
                .mapToDouble(Datapoint::sum)
                .sum();
    }
}
