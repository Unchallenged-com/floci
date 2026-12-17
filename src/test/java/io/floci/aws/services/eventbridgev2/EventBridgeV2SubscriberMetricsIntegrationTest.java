package io.floci.aws.services.eventbridgev2;

import io.floci.aws.services.cloudwatch.metrics.EndedMinuteTicks;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.PartitionCleanup;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudwatch.CloudWatchClient;
import software.amazon.awssdk.services.cloudwatch.model.Datapoint;
import software.amazon.awssdk.services.cloudwatch.model.Dimension;
import software.amazon.awssdk.services.cloudwatch.model.Statistic;
import software.amazon.awssdk.services.eventbridgev2.EventBridgeV2Client;
import software.amazon.awssdk.services.eventbridgev2.model.CreateSubscriberRequest;
import software.amazon.awssdk.services.eventbridgev2.model.TransformerType;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.Message;
import software.amazon.awssdk.services.sqs.model.QueueAttributeName;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;

import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * A subscriber's {@code AWS/EventsV2} metrics, as the EventBridge User Guide describes them: the filter evaluations
 * and matches, the delivery attempts, target calls and their latencies, the events delivered, the retries by depth,
 * the failed transformations, and what became of an event that ran out of retries, on the {@code EventBus} and
 * {@code Subscriber} dimensions; {@code EventsDelivered} also on {@code EventBus} and {@code SubscriberAccount}.
 */
@QuarkusTest
class EventBridgeV2SubscriberMetricsIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String ROLE = "arn:aws:iam::" + ACCOUNT + ":role/v2-metrics";

    private static EventBridgeV2Client events;
    private static SqsClient sqs;
    private static CloudWatchClient cloudWatch;

    @Inject
    EventBridgeV2Metrics metrics;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    private record Subscriber(String busArn, String subscriberArn) {

        List<Dimension> dimensions() {
            return List.of(dimension("EventBus", nameAndId(busArn)), dimension("Subscriber", nameAndId(subscriberArn)));
        }
    }

    @BeforeEach
    void openClients() {
        if (events != null) {
            return;
        }
        events = AwsTestClients.create(EventBridgeV2Client.builder(), ACCOUNT, Region.US_EAST_1);
        sqs = AwsTestClients.create(SqsClient.builder(), ACCOUNT, Region.US_EAST_1);
        cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT, Region.US_EAST_1);
    }

    @AfterAll
    static void closeClients() {
        events.close();
        sqs.close();
        cloudWatch.close();
    }

    @Test
    void matchedEventsTheTargetAcceptsAreCountedAsDelivered() {
        String suffix = suffix();
        String queueUrl = queue("v2-metrics-target-" + suffix);
        Subscriber subscriber = subscriber(suffix, r -> r
                .invokeConfiguration(invoke -> invoke.targetArn(queueArn(queueUrl)).roleArn(ROLE))
                .filterConfiguration(filter -> filter.filters(pattern -> pattern.scope("DATA")
                        .pattern("{\"detail-type\":[\"wanted\"]}"))));

        events.putEvents(r -> r.eventBusArn(subscriber.busArn()).entries(
                entry -> entry.source("com.shop").detailType("wanted").detail("{\"id\":\"o-1\"}"),
                entry -> entry.source("com.shop").detailType("unwanted").detail("{\"id\":\"o-2\"}"),
                entry -> entry.source("com.shop").detailType("wanted").detail("{\"id\":\"o-3\"}")));
        assertEquals(2, receive(queueUrl, 2).size());
        publishTheEndedMinute();

        List<Dimension> dimensions = subscriber.dimensions();
        assertEquals(3.0, sum("FilterEvaluatedCount", dimensions));
        assertEquals(2.0, sum("FilterMatchedCount", dimensions));
        assertEquals(2.0, sum("EventDeliveryAttempts", dimensions));
        assertEquals(1.0, sum("TargetInvocations", dimensions));
        assertEquals(2.0, sum("EventsDelivered", dimensions));
        assertEquals(2.0, sum("EventsDelivered", List.of(dimension("EventBus", nameAndId(subscriber.busArn())),
                dimension("SubscriberAccount", ACCOUNT))));
        assertEquals(2.0, sampleCount("IngestionToInvocationStartTime", dimensions));
        assertEquals(2.0, sampleCount("IngestionToInvocationEndTime", dimensions));
        assertEquals(0.0, sampleCount("RetryInvocationAttempts", dimensions));
        assertEquals(0.0, sum("EventsDropped", dimensions));
    }

    @Test
    void aRetriedEventThatEndsInTheDeadLetterQueueIsCountedByRetryDepth() {
        String suffix = suffix();
        String deadUrl = queue("v2-metrics-dead-" + suffix);
        Subscriber subscriber = subscriber(suffix, r -> r
                .invokeConfiguration(invoke -> invoke.targetArn(missingQueueArn(suffix)).roleArn(ROLE))
                .retryPolicy(policy -> policy.maxRetryAttempts(1))
                .onFailureConfiguration(failure -> failure.arn(queueArn(deadUrl))));

        put(subscriber);
        assertEquals(1, receive(deadUrl, 1).size());
        publishTheEndedMinute();

        List<Dimension> dimensions = subscriber.dimensions();
        assertEquals(2.0, sum("EventDeliveryAttempts", dimensions));
        assertEquals(2.0, sum("TargetInvocations", dimensions));
        assertEquals(1.0, sampleCount("RetryInvocationAttempts", dimensions));
        assertEquals(1.0, sum("RetryInvocationAttempts", dimensions));
        assertEquals(1.0, sum("OnFailureDestinationDelivered", dimensions));
        assertEquals(0.0, sum("OnFailureDestinationFailed", dimensions));
        assertEquals(0.0, sum("EventsDelivered", dimensions));
        assertEquals(0.0, sum("EventsDropped", dimensions));
    }

    @Test
    void anEventThatRunsOutOfRetriesWithoutADeadLetterQueueIsDropped() {
        String suffix = suffix();
        Subscriber subscriber = subscriber(suffix, r -> r
                .invokeConfiguration(invoke -> invoke.targetArn(missingQueueArn(suffix)).roleArn(ROLE))
                .retryPolicy(policy -> policy.maxRetryAttempts(0)));

        put(subscriber);

        List<Dimension> dimensions = subscriber.dimensions();
        List<Double> dropped = new ArrayList<>();
        await().atMost(Duration.ofSeconds(10)).until(() -> {
            publishTheEndedMinute();
            dropped.add(sum("EventsDropped", dimensions));
            return dropped.getLast() > 0;
        });
        assertEquals(1.0, dropped.getLast());
        assertEquals(1.0, sum("EventDeliveryAttempts", dimensions));
        assertEquals(0.0, sum("OnFailureDestinationDelivered", dimensions));
    }

    @Test
    void anEventWhoseTransformerFailsIsCountedWithoutATargetCall() {
        String suffix = suffix();
        String targetUrl = queue("v2-metrics-target-" + suffix);
        String deadUrl = queue("v2-metrics-dead-" + suffix);
        Subscriber subscriber = subscriber(suffix, r -> r
                .invokeConfiguration(invoke -> invoke.targetArn(queueArn(targetUrl)).roleArn(ROLE))
                .transformer(transformer -> transformer.type(TransformerType.JSONATA)
                        .jsonataConfiguration(jsonata -> jsonata.expression("{% $error('boom') %}")))
                .retryPolicy(policy -> policy.maxRetryAttempts(0))
                .onFailureConfiguration(failure -> failure.arn(queueArn(deadUrl))));

        put(subscriber);
        assertEquals(1, receive(deadUrl, 1).size());
        publishTheEndedMinute();

        List<Dimension> dimensions = subscriber.dimensions();
        assertEquals(1.0, sum("EventTransformationFailures", dimensions));
        assertEquals(1.0, sum("EventDeliveryAttempts", dimensions));
        assertEquals(0.0, sum("TargetInvocations", dimensions));
        assertEquals(0.0, sampleCount("IngestionToInvocationStartTime", dimensions));
        assertEquals(1.0, sum("OnFailureDestinationDelivered", dimensions));
    }

    private Subscriber subscriber(String suffix, Consumer<CreateSubscriberRequest.Builder> settings) {
        String busArn = events.createEventBus(r -> r.name("v2-metrics-" + suffix)).eventBusArn();
        cleanup.register(() -> events.deleteEventBus(r -> r.eventBusArn(busArn)));
        String subscriberArn = events.createSubscriber(r -> settings.accept(r.name("metrics-" + suffix)
                .eventBusArn(busArn))).subscriberArn();
        cleanup.register(() -> events.deleteSubscriber(r -> r.subscriberArn(subscriberArn)));
        return new Subscriber(busArn, subscriberArn);
    }

    private static void put(Subscriber subscriber) {
        events.putEvents(r -> r.eventBusArn(subscriber.busArn()).entries(entry -> entry.source("com.shop")
                .detailType("Order Placed").detail("{\"id\":\"o-1\"}")));
    }

    private String queue(String name) {
        String url = sqs.createQueue(r -> r.queueName(name)).queueUrl();
        cleanup.register(() -> sqs.deleteQueue(r -> r.queueUrl(url)));
        return url;
    }

    private static String queueArn(String queueUrl) {
        return sqs.getQueueAttributes(r -> r.queueUrl(queueUrl).attributeNames(QueueAttributeName.QUEUE_ARN))
                .attributes().get(QueueAttributeName.QUEUE_ARN);
    }

    private static String missingQueueArn(String suffix) {
        return "arn:aws:sqs:us-east-1:" + ACCOUNT + ":v2-metrics-missing-" + suffix;
    }

    private static List<Message> receive(String queueUrl, int count) {
        List<Message> received = new ArrayList<>();
        await().atMost(Duration.ofSeconds(10)).until(() -> {
            received.addAll(sqs.receiveMessage(r -> r.queueUrl(queueUrl).maxNumberOfMessages(10)).messages());
            return received.size() >= count;
        });
        return received;
    }

    /**
     * Runs the minute publisher's tick now, as if the minute had ended, instead of waiting for it. A tick the
     * scheduler ran meanwhile has published its share already; the statistics cover both.
     */
    private void publishTheEndedMinute() {
        metrics.publish(EndedMinuteTicks.next());
    }

    private static double sum(String metricName, List<Dimension> dimensions) {
        return statistics(metricName, dimensions).stream().mapToDouble(Datapoint::sum).sum();
    }

    private static double sampleCount(String metricName, List<Dimension> dimensions) {
        return statistics(metricName, dimensions).stream().mapToDouble(Datapoint::sampleCount).sum();
    }

    private static List<Datapoint> statistics(String metricName, List<Dimension> dimensions) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MINUTES);
        return cloudWatch.getMetricStatistics(r -> r
                        .namespace("AWS/EventsV2")
                        .metricName(metricName)
                        .dimensions(dimensions)
                        .startTime(now.minus(1, ChronoUnit.HOURS))
                        .endTime(now.plus(1, ChronoUnit.HOURS))
                        .period(3600)
                        .statistics(Statistic.SUM, Statistic.SAMPLE_COUNT))
                .datapoints();
    }

    private static Dimension dimension(String name, String value) {
        return Dimension.builder().name(name).value(value).build();
    }

    /** The last two segments of an ARN, which the dimensions hold. */
    private static String nameAndId(String arn) {
        String[] segments = arn.split("/");
        return segments[segments.length - 2] + "/" + segments[segments.length - 1];
    }

    private static String suffix() {
        return UUID.randomUUID().toString().substring(0, 8);
    }
}
