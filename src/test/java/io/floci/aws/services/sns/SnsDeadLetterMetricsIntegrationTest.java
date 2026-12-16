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
 * A notification SNS gives up delivering to an SQS subscription is counted on its topic in
 * {@code NumberOfNotificationsRedrivenToDlq} when the subscription's dead-letter queue takes it, and in
 * {@code NumberOfNotificationsFailedToRedriveToDlq} when that queue refuses it, as the Amazon SNS Developer Guide
 * describes.
 */
@QuarkusTest
class SnsDeadLetterMetricsIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String MISSING_QUEUE_ARN = "arn:aws:sqs:us-east-1:000000000000:sns-metrics-missing";

    @Inject
    SnsMetrics metrics;

    @Test
    void deadLetterQueueOutcomesAreCountedOnTheTopic() {
        try (SnsClient sns = AwsTestClients.create(SnsClient.builder(), ACCOUNT, Region.US_EAST_1);
             SqsClient sqs = AwsTestClients.create(SqsClient.builder(), ACCOUNT, Region.US_EAST_1);
             CloudWatchClient cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT,
                     Region.US_EAST_1)) {
            String deadLetterArn = queueArn(sqs, "sns-metrics-dlq");

            String redrivenTopic = topicWithDeadLetterQueue(sns, "sns-metrics-redriven", deadLetterArn);
            String unsentTopic = topicWithDeadLetterQueue(sns, "sns-metrics-unsent", MISSING_QUEUE_ARN);
            sns.publish(request -> request.topicArn(redrivenTopic).message("redriven"));
            sns.publish(request -> request.topicArn(unsentTopic).message("unsent"));

            publishTheEndedMinute();

            assertEquals(1.0, sum(cloudWatch, "NumberOfNotificationsRedrivenToDlq", "sns-metrics-redriven"));
            assertEquals(0.0, sum(cloudWatch, "NumberOfNotificationsFailedToRedriveToDlq", "sns-metrics-redriven"));
            assertEquals(1.0, sum(cloudWatch, "NumberOfNotificationsFailedToRedriveToDlq", "sns-metrics-unsent"));
            assertEquals(0.0, sum(cloudWatch, "NumberOfNotificationsRedrivenToDlq", "sns-metrics-unsent"));
        }
    }

    /** A topic whose one SQS subscription names a queue that does not exist, with this dead-letter queue. */
    private static String topicWithDeadLetterQueue(SnsClient sns, String name, String deadLetterArn) {
        String topicArn = sns.createTopic(request -> request.name(name)).topicArn();
        String subscriptionArn = sns.subscribe(request -> request.topicArn(topicArn).protocol("sqs")
                .endpoint("arn:aws:sqs:us-east-1:000000000000:" + name + "-unavailable")
                .returnSubscriptionArn(true)).subscriptionArn();
        sns.setSubscriptionAttributes(request -> request.subscriptionArn(subscriptionArn)
                .attributeName("RedrivePolicy")
                .attributeValue("{\"deadLetterTargetArn\":\"" + deadLetterArn + "\"}"));
        return topicArn;
    }

    /**
     * Runs the minute publisher's tick now, as if the minute had ended, instead of waiting for it. A tick the
     * scheduler ran meanwhile has published its share already; the sums cover both.
     */
    private void publishTheEndedMinute() {
        metrics.publish(EndedMinuteTicks.next());
    }

    private static String queueArn(SqsClient sqs, String name) {
        String url = sqs.createQueue(request -> request.queueName(name)).queueUrl();
        return sqs.getQueueAttributes(request -> request.queueUrl(url).attributeNames(QueueAttributeName.QUEUE_ARN))
                .attributes().get(QueueAttributeName.QUEUE_ARN);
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
