package io.floci.aws.services.sns;

import io.floci.aws.services.cloudwatch.metrics.EndedMinuteTicks;
import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudwatch.CloudWatchClient;
import software.amazon.awssdk.services.cloudwatch.model.Datapoint;
import software.amazon.awssdk.services.cloudwatch.model.Statistic;
import software.amazon.awssdk.services.sns.SnsClient;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.QueueAttributeName;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * A notification a subscription takes counts on its topic in {@code NumberOfNotificationsDelivered}, one SNS stops
 * trying to deliver in {@code NumberOfNotificationsFailed}, and one a filter policy rejects in neither, as the
 * Amazon SNS Developer Guide describes.
 */
@QuarkusTest
class SnsDeliveryMetricsIntegrationTest {

    private static final String ACCOUNT = "000000000000";

    @Inject
    SnsMetrics metrics;

    @Test
    void deliveredAndFailedNotificationsAreCountedOnTheTopic() {
        try (SnsClient sns = AwsTestClients.create(SnsClient.builder(), ACCOUNT, Region.US_EAST_1);
             SqsClient sqs = AwsTestClients.create(SqsClient.builder(), ACCOUNT, Region.US_EAST_1);
             CloudWatchClient cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT,
                     Region.US_EAST_1)) {
            String delivered = topic(sns, "sns-metrics-delivered");
            subscribe(sns, delivered, "sqs", queueArn(sqs, "sns-metrics-delivered-queue"));
            sns.publish(request -> request.topicArn(delivered).message("delivered"));

            String unavailableQueue = topic(sns, "sns-metrics-unavailable-queue");
            subscribe(sns, unavailableQueue, "sqs", "arn:aws:sqs:us-east-1:000000000000:sns-metrics-missing");
            sns.publish(request -> request.topicArn(unavailableQueue).message("lost"));

            String unavailableFunction = topic(sns, "sns-metrics-unavailable-function");
            subscribe(sns, unavailableFunction, "lambda",
                    "arn:aws:lambda:us-east-1:000000000000:function:sns-metrics-missing");
            sns.publish(request -> request.topicArn(unavailableFunction).message("lost"));

            String filtered = topic(sns, "sns-metrics-filtered");
            String subscriptionArn = subscribe(sns, filtered, "sqs", queueArn(sqs, "sns-metrics-filtered-queue"));
            sns.setSubscriptionAttributes(request -> request.subscriptionArn(subscriptionArn)
                    .attributeName("FilterPolicy").attributeValue("{\"kind\":[\"wanted\"]}"));
            sns.publish(request -> request.topicArn(filtered).message("filtered out"));

            publishTheEndedMinute();

            assertEquals(1.0, sum(cloudWatch, "NumberOfNotificationsDelivered", "sns-metrics-delivered"));
            assertEquals(0.0, sum(cloudWatch, "NumberOfNotificationsFailed", "sns-metrics-delivered"));
            assertEquals(0.0, sum(cloudWatch, "NumberOfNotificationsDelivered", "sns-metrics-unavailable-queue"));
            assertEquals(1.0, sum(cloudWatch, "NumberOfNotificationsFailed", "sns-metrics-unavailable-queue"));
            assertEquals(0.0, sum(cloudWatch, "NumberOfNotificationsDelivered", "sns-metrics-unavailable-function"));
            assertEquals(1.0, sum(cloudWatch, "NumberOfNotificationsFailed", "sns-metrics-unavailable-function"));
            assertEquals(0.0, sum(cloudWatch, "NumberOfNotificationsDelivered", "sns-metrics-filtered"));
            assertEquals(0.0, sum(cloudWatch, "NumberOfNotificationsFailed", "sns-metrics-filtered"));
        }
    }

    private static String topic(SnsClient sns, String name) {
        return sns.createTopic(request -> request.name(name)).topicArn();
    }

    private static String subscribe(SnsClient sns, String topicArn, String protocol, String endpoint) {
        return sns.subscribe(request -> request.topicArn(topicArn).protocol(protocol).endpoint(endpoint)
                .returnSubscriptionArn(true)).subscriptionArn();
    }

    private static String queueArn(SqsClient sqs, String name) {
        String url = sqs.createQueue(request -> request.queueName(name)).queueUrl();
        return sqs.getQueueAttributes(request -> request.queueUrl(url).attributeNames(QueueAttributeName.QUEUE_ARN))
                .attributes().get(QueueAttributeName.QUEUE_ARN);
    }

    /**
     * Runs the minute publisher's tick now, as if the minute had ended, instead of waiting for it. A tick the
     * scheduler ran meanwhile has published its share already; the sums cover both.
     */
    private void publishTheEndedMinute() {
        metrics.publish(EndedMinuteTicks.next());
    }

    private static double sum(CloudWatchClient cloudWatch, String metricName, String topicName) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MINUTES);
        return cloudWatch.getMetricStatistics(request -> request
                        .namespace("AWS/SNS")
                        .metricName(metricName)
                        .dimensions(dimension -> dimension.name("TopicName").value(topicName))
                        .startTime(now.minus(1, ChronoUnit.HOURS))
                        .endTime(now.plus(2, ChronoUnit.MINUTES))
                        .period(3600)
                        .statistics(Statistic.SUM))
                .datapoints().stream()
                .mapToDouble(Datapoint::sum)
                .sum();
    }
}
