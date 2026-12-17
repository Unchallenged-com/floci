package io.floci.aws.services.lambda;

import io.floci.aws.core.common.RequestScopes;
import io.floci.aws.services.cloudwatch.metrics.EndedMinuteTicks;
import io.floci.aws.services.lambda.model.InvokeResult;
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
import software.amazon.awssdk.services.lambda.model.CreateEventSourceMappingResponse;
import software.amazon.awssdk.services.lambda.model.EventSourceMappingMetric;
import software.amazon.awssdk.services.lambda.model.EventSourcePosition;
import software.amazon.awssdk.services.lambda.model.Runtime;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.QueueAttributeName;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * A stream event source mapping whose {@code MetricsConfig} names {@code EventCount} counts the records of a
 * discarded batch in {@code OnFailureDestinationDeliveredEventCount} when its on-failure destination takes them,
 * and in {@code DroppedEventCount} when it has no destination or the destination refuses them, as the Lambda
 * Developer Guide describes; a mapping without it counts nothing.
 */
@QuarkusTest
class LambdaEventSourceMappingMetricsIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String MISSING_QUEUE_ARN = "arn:aws:sqs:us-east-1:000000000000:esm-metrics-missing";
    private static final InvokeResult FAILURE = new InvokeResult(200, "Unhandled",
            "{\"errorMessage\":\"always fails\"}".getBytes(), null, "esm-metrics-req");

    @Inject
    LambdaService lambdaService;

    @Inject
    StreamBatchFailures streamBatchFailures;

    @Inject
    LambdaMetrics metrics;

    @Test
    void discardedRecordsAreCountedOnTheMappingThatAskedForEventCount() {
        try (LambdaClient lambda = AwsTestClients.create(LambdaClient.builder(), ACCOUNT, Region.US_EAST_1);
             KinesisClient kinesis = AwsTestClients.create(KinesisClient.builder(), ACCOUNT, Region.US_EAST_1);
             SqsClient sqs = AwsTestClients.create(SqsClient.builder(), ACCOUNT, Region.US_EAST_1);
             CloudWatchClient cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT,
                     Region.US_EAST_1)) {
            lambda.createFunction(request -> request.functionName("esm-metrics-fn")
                    .runtime(Runtime.NODEJS20_X)
                    .role("arn:aws:iam::" + ACCOUNT + ":role/lambda-role")
                    .handler("index.handler")
                    .code(code -> code.zipFile(SdkBytes.fromByteArray(
                            LambdaCodeFixtures.nodeJsZip("exports.handler = async () => ({});")))));
            kinesis.createStream(request -> request.streamName("esm-metrics-stream").shardCount(1));
            String streamArn = kinesis.describeStreamSummary(request -> request.streamName("esm-metrics-stream"))
                    .streamDescriptionSummary().streamARN();
            String queueUrl = sqs.createQueue(request -> request.queueName("esm-metrics-on-failure")).queueUrl();
            String queueArn = sqs.getQueueAttributes(request -> request.queueUrl(queueUrl)
                    .attributeNames(QueueAttributeName.QUEUE_ARN)).attributes().get(QueueAttributeName.QUEUE_ARN);

            String delivered = mapping(lambda, streamArn, queueArn, true);
            String refused = mapping(lambda, streamArn, MISSING_QUEUE_ARN, true);
            String withoutDestination = mapping(lambda, streamArn, null, true);
            String withoutMetrics = mapping(lambda, streamArn, null, false);

            assertEquals(List.of(EventSourceMappingMetric.EVENT_COUNT),
                    lambda.getEventSourceMapping(request -> request.uuid(delivered)).metricsConfig().metrics());
            assertNull(lambda.getEventSourceMapping(request -> request.uuid(withoutMetrics)).metricsConfig());

            for (String uuid : List.of(delivered, refused, withoutDestination, withoutMetrics)) {
                discardThreeRecords(uuid, streamArn);
            }

            publishTheEndedMinute();

            assertEquals(3.0, sum(cloudWatch, "OnFailureDestinationDeliveredEventCount", delivered));
            assertEquals(0.0, sum(cloudWatch, "DroppedEventCount", delivered));
            assertEquals(0.0, sum(cloudWatch, "OnFailureDestinationDeliveredEventCount", refused));
            assertEquals(3.0, sum(cloudWatch, "DroppedEventCount", refused));
            assertEquals(3.0, sum(cloudWatch, "DroppedEventCount", withoutDestination));
            assertEquals(0.0, sum(cloudWatch, "DroppedEventCount", withoutMetrics));

            lambda.updateEventSourceMapping(request -> request.uuid(delivered)
                    .metricsConfig(config -> config.metrics(List.<EventSourceMappingMetric>of())));
            assertEquals(List.of(),
                    lambda.getEventSourceMapping(request -> request.uuid(delivered)).metricsConfig().metrics());
        }
    }

    /** A disabled mapping, so no poller reads the stream meanwhile. */
    private static String mapping(LambdaClient lambda, String streamArn, String destinationArn, boolean eventCount) {
        CreateEventSourceMappingResponse created = lambda.createEventSourceMapping(request -> {
            request.functionName("esm-metrics-fn")
                    .eventSourceArn(streamArn)
                    .startingPosition(EventSourcePosition.TRIM_HORIZON)
                    .enabled(false);
            if (destinationArn != null) {
                request.destinationConfig(destinations -> destinations.onFailure(onFailure ->
                        onFailure.destination(destinationArn)));
            }
            if (eventCount) {
                request.metricsConfig(config -> config.metrics(EventSourceMappingMetric.EVENT_COUNT));
            }
        });
        return created.uuid();
    }

    /** What a stream poller does with a batch of three records whose retries ran out. */
    private void discardThreeRecords(String uuid, String streamArn) {
        streamBatchFailures.sendToOnFailureDestination(
                RequestScopes.callAs(ACCOUNT, () -> lambdaService.getEventSourceMapping(uuid)),
                new StreamBatchFailures.DiscardedBatch("KinesisBatchInfo", "shardId-000000000000", "1", "3",
                        "2026-10-20T12:07:26Z", "2026-10-20T12:07:26Z", 3, streamArn, () -> "{\"Records\":[]}"),
                FAILURE, 1, StreamBatchFailures.RETRY_ATTEMPTS_EXHAUSTED);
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
