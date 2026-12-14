package io.floci.aws.services.eventbridge;

import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudwatch.CloudWatchClient;
import software.amazon.awssdk.services.cloudwatch.model.Dimension;
import software.amazon.awssdk.services.cloudwatch.model.DimensionFilter;
import software.amazon.awssdk.services.cloudwatch.model.GetMetricDataResponse;
import software.amazon.awssdk.services.cloudwatch.model.Metric;
import software.amazon.awssdk.services.cloudwatch.model.MetricDataQuery;
import software.amazon.awssdk.services.cloudwatch.model.MetricDataResult;
import software.amazon.awssdk.services.eventbridge.EventBridgeClient;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.QueueAttributeName;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasItems;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;

@QuarkusTest
class EventBridgeCloudWatchMetricsIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String NAMESPACE = "AWS/Events";
    private static final String BUS = "eb-metrics-bus";
    private static final String DELIVERED_RULE = "eb-metrics-delivered";
    private static final String DEAD_LETTERED_RULE = "eb-metrics-dead-lettered";
    private static final String UNSENT_RULE = "eb-metrics-dead-letter-unsent";

    @Inject
    EventBridgeMetrics metrics;

    @Test
    void deliveriesPublishTheirMetricsOnTheRuleTheBusAndTheAccount() {
        try (EventBridgeClient events = AwsTestClients.create(EventBridgeClient.builder(), ACCOUNT, Region.US_EAST_1);
             SqsClient sqs = AwsTestClients.create(SqsClient.builder(), ACCOUNT, Region.US_EAST_1);
             CloudWatchClient cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT,
                     Region.US_EAST_1)) {
            String targetArn = queueArn(sqs, "eb-metrics-target");
            String deadLetterArn = queueArn(sqs, "eb-metrics-dlq");
            String missingArn = targetArn.replace("eb-metrics-target", "eb-metrics-missing");
            String fifoDeadLetterArn = deadLetterArn + ".fifo";

            events.createEventBus(request -> request.name(BUS));
            rule(events, BUS, DELIVERED_RULE, "eb.metrics.delivered");
            events.putTargets(request -> request.rule(DELIVERED_RULE).eventBusName(BUS)
                    .targets(target -> target.id("Queue").arn(targetArn)));
            rule(events, "default", DEAD_LETTERED_RULE, "eb.metrics.dead-lettered");
            events.putTargets(request -> request.rule(DEAD_LETTERED_RULE)
                    .targets(target -> target.id("Missing").arn(missingArn)
                            .deadLetterConfig(dlq -> dlq.arn(deadLetterArn))));
            rule(events, "default", UNSENT_RULE, "eb.metrics.unsent");
            events.putTargets(request -> request.rule(UNSENT_RULE)
                    .targets(target -> target.id("Missing").arn(missingArn)
                            .deadLetterConfig(dlq -> dlq.arn(fifoDeadLetterArn))));

            events.putEvents(request -> request.entries(
                    entry -> entry.eventBusName(BUS).source("eb.metrics.delivered").detailType("Test").detail("{}"),
                    entry -> entry.source("eb.metrics.dead-lettered").detailType("Test").detail("{}"),
                    entry -> entry.source("eb.metrics.unsent").detailType("Test").detail("{}")));
            publishTheEndedMinute();

            List<Dimension> delivered = List.of(dimension("EventBusName", BUS),
                    dimension("RuleName", DELIVERED_RULE));
            assertEquals(Map.of("Invocations", 1.0, "InvocationAttempts", 1.0, "SuccessfulInvocationAttempts", 1.0,
                            "MatchedEvents", 1.0, "TriggeredRules", 1.0),
                    sums(cloudWatch, delivered));
            assertEquals(Map.of("InvocationAttempts", 1.0, "SuccessfulInvocationAttempts", 1.0,
                            "MatchedEvents", 1.0, "TriggeredRules", 1.0),
                    sums(cloudWatch, List.of(dimension("EventBusName", BUS))));

            assertEquals(Map.of("Invocations", 1.0, "FailedInvocations", 1.0, "InvocationsSentToDlq", 1.0,
                            "InvocationAttempts", 1.0, "MatchedEvents", 1.0, "TriggeredRules", 1.0),
                    sums(cloudWatch, List.of(dimension("RuleName", DEAD_LETTERED_RULE))));
            assertEquals(Map.of("Invocations", 1.0, "FailedInvocations", 1.0, "InvocationsFailedToBeSentToDlq", 1.0,
                            "InvocationAttempts", 1.0, "MatchedEvents", 1.0, "TriggeredRules", 1.0),
                    sums(cloudWatch, List.of(dimension("RuleName", UNSENT_RULE))));

            List<String> unscoped = cloudWatch.listMetricsPaginator(request -> request.namespace(NAMESPACE))
                    .metrics().stream()
                    .filter(metric -> metric.dimensions().isEmpty())
                    .map(Metric::metricName)
                    .toList();
            assertThat(unscoped, hasItems("Invocations", "InvocationAttempts", "SuccessfulInvocationAttempts",
                    "TriggeredRules"));
            assertThat(unscoped, not(hasItem("MatchedEvents")));
            assertThat(unscoped, not(hasItem("FailedInvocations")));

            Set<List<String>> deadLetteredDimensions = cloudWatch.listMetricsPaginator(request -> request
                            .namespace(NAMESPACE).metricName("Invocations")
                            .dimensions(DimensionFilter.builder().name("RuleName").value(DEAD_LETTERED_RULE).build()))
                    .metrics().stream()
                    .map(metric -> metric.dimensions().stream().map(Dimension::name).toList())
                    .collect(Collectors.toSet());
            assertThat(deadLetteredDimensions, containsInAnyOrder(List.of("RuleName")));
        }
    }

    /**
     * Runs the minute publisher's tick now, as if the minute had ended, instead of waiting for it. A tick the
     * scheduler ran meanwhile has published its share already; the Sums cover both. It claims the current
     * minute, so the class runs it once.
     */
    private void publishTheEndedMinute() {
        metrics.publish(Instant.now().plusSeconds(30));
    }

    private static void rule(EventBridgeClient events, String bus, String name, String source) {
        events.putRule(request -> request.name(name).eventBusName(bus)
                .eventPattern("{\"source\":[\"" + source + "\"]}"));
    }

    private static String queueArn(SqsClient sqs, String name) {
        String url = sqs.createQueue(request -> request.queueName(name)).queueUrl();
        return sqs.getQueueAttributes(request -> request.queueUrl(url).attributeNames(QueueAttributeName.QUEUE_ARN))
                .attributes().get(QueueAttributeName.QUEUE_ARN);
    }

    private static Dimension dimension(String name, String value) {
        return Dimension.builder().name(name).value(value).build();
    }

    /** The Sum of every AWS/Events metric listed on exactly these dimensions, over the last hour. */
    private static Map<String, Double> sums(CloudWatchClient cloudWatch, List<Dimension> dimensions) {
        Set<String> wanted = dimensions.stream().map(Dimension::name).collect(Collectors.toSet());
        List<String> names = cloudWatch.listMetricsPaginator(request -> request.namespace(NAMESPACE)
                        .dimensions(dimensions.stream()
                                .map(d -> DimensionFilter.builder().name(d.name()).value(d.value()).build())
                                .toList()))
                .metrics().stream()
                .filter(metric -> metric.dimensions().stream().map(Dimension::name)
                        .collect(Collectors.toSet()).equals(wanted))
                .map(Metric::metricName)
                .distinct()
                .toList();
        Instant now = Instant.now().truncatedTo(ChronoUnit.MINUTES);
        GetMetricDataResponse response = cloudWatch.getMetricData(request -> request
                .startTime(now.minus(1, ChronoUnit.HOURS))
                .endTime(now.plus(2, ChronoUnit.MINUTES))
                .metricDataQueries(IntStream.range(0, names.size()).mapToObj(i -> MetricDataQuery.builder()
                        .id("m" + i)
                        .label(names.get(i))
                        .metricStat(stat -> stat.stat("Sum").period(3600).metric(metric -> metric
                                .namespace(NAMESPACE).metricName(names.get(i)).dimensions(dimensions)))
                        .build()).toList()));
        return response.metricDataResults().stream()
                .collect(Collectors.toMap(MetricDataResult::label,
                        result -> result.values().stream().mapToDouble(Double::doubleValue).sum()));
    }
}
