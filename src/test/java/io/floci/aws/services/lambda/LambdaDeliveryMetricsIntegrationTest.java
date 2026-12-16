package io.floci.aws.services.lambda;

import io.floci.aws.core.common.RequestScopes;
import io.floci.aws.services.cloudwatch.metrics.EndedMinuteTicks;
import io.floci.aws.services.lambda.model.EventSourceMapping;
import io.floci.aws.services.lambda.model.InvokeResult;
import io.floci.aws.services.lambda.model.LambdaFunction;
import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudwatch.CloudWatchClient;
import software.amazon.awssdk.services.cloudwatch.model.Datapoint;
import software.amazon.awssdk.services.cloudwatch.model.Statistic;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * A dead-letter queue or destination that refuses what Lambda sends it is counted in the function's
 * {@code DeadLetterErrors} or {@code DestinationDeliveryFailures} metric, as the Lambda Developer Guide
 * describes, and a delivered record counts nothing.
 */
@QuarkusTest
class LambdaDeliveryMetricsIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String ACCOUNT = "000000000000";
    private static final String MISSING_QUEUE_ARN = "arn:aws:sqs:us-east-1:000000000000:lambda-metrics-missing";
    private static final InvokeResult FAILURE = new InvokeResult(200, "Unhandled",
            "{\"errorMessage\":\"always fails\"}".getBytes(), null, "lambda-metrics-req");

    @Inject
    LambdaService lambdaService;

    @Inject
    AsyncInvokeDestinationRouter destinationRouter;

    @Inject
    StreamBatchFailures streamBatchFailures;

    @Inject
    LambdaMetrics metrics;

    @Test
    void refusedDeadLetterQueueAndDestinationsAreCountedOnTheFunction() {
        LambdaFunction deadLettered = function("lambda-metrics-dlq", Map.of("TargetArn", MISSING_QUEUE_ARN));
        destinationRouter.route(deadLettered, "{}".getBytes(), FAILURE, 0);

        LambdaFunction destined = function("lambda-metrics-destination", null);
        RequestScopes.runAs(ACCOUNT, () -> lambdaService.putEventInvokeConfig(REGION, destined.getFunctionName(),
                null, Map.of("DestinationConfig", Map.of("OnFailure", Map.of("Destination", MISSING_QUEUE_ARN)))));
        destinationRouter.route(destined, "{}".getBytes(), FAILURE, 0);

        LambdaFunction streamed = function("lambda-metrics-stream", null);
        streamBatchFailures.sendToOnFailureDestination(mapping(streamed, MISSING_QUEUE_ARN),
                new StreamBatchFailures.DiscardedBatch("DDBStreamBatchInfo", "shardId-000000000000", "s1", "s1",
                        "2026-10-20T12:07:26Z", "2026-10-20T12:07:26Z", 1,
                        "arn:aws:dynamodb:us-east-1:000000000000:table/t/stream/2026-08-01T00:00:00.000",
                        () -> "{\"Records\":[]}"),
                FAILURE, 1, StreamBatchFailures.RETRY_ATTEMPTS_EXHAUSTED);

        publishTheEndedMinute();

        try (CloudWatchClient cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT,
                Region.US_EAST_1)) {
            assertEquals(1.0, sum(cloudWatch, "DeadLetterErrors", "lambda-metrics-dlq"));
            assertEquals(0.0, sum(cloudWatch, "DestinationDeliveryFailures", "lambda-metrics-dlq"));
            assertEquals(1.0, sum(cloudWatch, "DestinationDeliveryFailures", "lambda-metrics-destination"));
            assertEquals(0.0, sum(cloudWatch, "DeadLetterErrors", "lambda-metrics-destination"));
            assertEquals(1.0, sum(cloudWatch, "DestinationDeliveryFailures", "lambda-metrics-stream"));
        }
    }

    private LambdaFunction function(String name, Map<String, Object> deadLetterConfig) {
        Map<String, Object> request = new HashMap<>(Map.of(
                "FunctionName", name,
                "Runtime", "nodejs22.x",
                "Role", "arn:aws:iam::" + ACCOUNT + ":role/test-role",
                "Handler", "index.handler"));
        if (deadLetterConfig != null) {
            request.put("DeadLetterConfig", deadLetterConfig);
        }
        return RequestScopes.callAs(ACCOUNT, () -> lambdaService.createFunction(REGION, request));
    }

    private static EventSourceMapping mapping(LambdaFunction fn, String destinationArn) {
        EventSourceMapping esm = new EventSourceMapping();
        esm.setUuid("lambda-metrics-esm");
        esm.setAccountId(ACCOUNT);
        esm.setRegion(REGION);
        esm.setFunctionArn(fn.getFunctionArn());
        EventSourceMapping.OnFailure onFailure = new EventSourceMapping.OnFailure();
        onFailure.setDestination(destinationArn);
        EventSourceMapping.DestinationConfig destinationConfig = new EventSourceMapping.DestinationConfig();
        destinationConfig.setOnFailure(onFailure);
        esm.setDestinationConfig(destinationConfig);
        return esm;
    }

    /**
     * Runs the minute publisher's tick now, as if the minute had ended, instead of waiting for it. A tick the
     * scheduler ran meanwhile has published its share already; the sums cover both.
     */
    private void publishTheEndedMinute() {
        metrics.publish(EndedMinuteTicks.next());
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
