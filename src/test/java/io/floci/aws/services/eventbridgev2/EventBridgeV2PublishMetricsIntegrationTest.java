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
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudwatch.CloudWatchClient;
import software.amazon.awssdk.services.cloudwatch.model.Datapoint;
import software.amazon.awssdk.services.cloudwatch.model.Dimension;
import software.amazon.awssdk.services.cloudwatch.model.Statistic;
import software.amazon.awssdk.services.eventbridgev2.EventBridgeV2Client;
import software.amazon.awssdk.services.eventbridgev2.model.InvalidInputException;
import software.amazon.awssdk.services.eventbridgev2.model.PutRawEventsRequestEntry;
import software.amazon.awssdk.services.eventbridgev2.model.ResourceNotFoundException;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * A bus's {@code AWS/EventsV2} publish metrics, as the EventBridge User Guide describes them: each {@code PutEvents}
 * and {@code PutRawEvents} call, whether it returned 200 or an error, and its entries, on the {@code EventBus}
 * dimension.
 */
@QuarkusTest
class EventBridgeV2PublishMetricsIntegrationTest {

    private static final String ACCOUNT = "000000000000";

    private static EventBridgeV2Client events;
    private static CloudWatchClient cloudWatch;

    @Inject
    EventBridgeV2Metrics metrics;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeEach
    void openClients() {
        if (events != null) {
            return;
        }
        events = AwsTestClients.create(EventBridgeV2Client.builder(), ACCOUNT, Region.US_EAST_1);
        cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT, Region.US_EAST_1);
    }

    @AfterAll
    static void closeClients() {
        events.close();
        cloudWatch.close();
    }

    @Test
    void anAcceptedCallIsCountedWithItsEntriesAndTheEntriesThatFailedInIt() {
        String name = "v2-publish-" + suffix();
        String busArn = bus(name);

        events.putEvents(r -> r.eventBusArn(busArn).entries(
                entry -> entry.source("com.shop").detailType("Order Placed").detail("{\"id\":\"o-1\"}"),
                entry -> entry.source("com.shop").detailType("Order Placed"),
                entry -> entry.source("com.shop").detailType("Order Placed").detail("{\"id\":\"o-3\"}")));
        publishTheEndedMinute();

        List<Dimension> bus = List.of(dimension("EventBus", name));
        assertEquals(1.0, sum("PublishEventsApproximateCallCount", bus));
        assertEquals(1.0, sum("PublishEventsApproximateSuccessCallCount", bus));
        assertEquals(0.0, sum("PublishEventsApproximateFailedCallCount", bus));
        assertEquals(1.0, sampleCount("PublishEventsApproximateFailedCallCount", bus));
        assertEquals(0.0, sum("PublishEventsApproximateThrottledCallCount", bus));
        assertEquals(1.0, sampleCount("PublishEventsApproximateThrottledCallCount", bus));
        assertEquals(3.0, sum("PublishEventsEntryCount", bus));
        assertEquals(1.0, sum("PublishEventsFailedEntriesCount", bus));
    }

    @Test
    void rawEventsCallsAreCountedAsPublishCalls() {
        String name = "v2-publish-raw-" + suffix();
        String busArn = bus(name);

        for (int i = 0; i < 2; i++) {
            events.putRawEvents(r -> r.eventBusArn(busArn).entries(json("{\"id\":\"o-1\"}"),
                    json("{\"id\":\"o-2\"}")));
        }
        publishTheEndedMinute();

        List<Dimension> bus = List.of(dimension("EventBus", name));
        assertEquals(2.0, sum("PublishEventsApproximateCallCount", bus));
        assertEquals(2.0, sum("PublishEventsApproximateSuccessCallCount", bus));
        assertEquals(4.0, sum("PublishEventsEntryCount", bus));
        assertEquals(0.0, sum("PublishEventsFailedEntriesCount", bus));
        assertEquals(2.0, sampleCount("PublishEventsFailedEntriesCount", bus));
    }

    @Test
    void aCallRefusedWithAnErrorIsCountedAsFailed() {
        String name = "v2-publish-refused-" + suffix();
        String busArn = bus(name);

        assertThrows(InvalidInputException.class, () -> events.putRawEvents(r -> r.eventBusArn(busArn)
                .entries(json("\"" + "a".repeat(1_048_576) + "\""))));
        publishTheEndedMinute();

        List<Dimension> bus = List.of(dimension("EventBus", name));
        assertEquals(1.0, sum("PublishEventsApproximateCallCount", bus));
        assertEquals(1.0, sum("PublishEventsApproximateFailedCallCount", bus));
        assertEquals(0.0, sum("PublishEventsApproximateSuccessCallCount", bus));
        assertEquals(1.0, sum("PublishEventsEntryCount", bus));
        assertEquals(0.0, sampleCount("PublishEventsFailedEntriesCount", bus));
    }

    @Test
    void aCallToABusThatDoesNotExistIsNotCountedForIt() {
        String name = "v2-publish-gone-" + suffix();
        String busArn = events.createEventBus(r -> r.name(name)).eventBusArn();
        events.deleteEventBus(r -> r.eventBusArn(busArn));

        assertThrows(ResourceNotFoundException.class, () -> events.putEvents(r -> r.eventBusArn(busArn)
                .entries(entry -> entry.source("com.shop").detailType("Order Placed").detail("{}"))));
        publishTheEndedMinute();

        assertEquals(0.0, sampleCount("PublishEventsApproximateCallCount", List.of(dimension("EventBus", name))));
    }

    private String bus(String name) {
        String busArn = events.createEventBus(r -> r.name(name)).eventBusArn();
        cleanup.register(() -> events.deleteEventBus(r -> r.eventBusArn(busArn)));
        return busArn;
    }

    private static PutRawEventsRequestEntry json(String data) {
        return PutRawEventsRequestEntry.builder().data(SdkBytes.fromUtf8String(data))
                .systemMetadata(system -> system.contentType("application/json")).build();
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

    private static String suffix() {
        return UUID.randomUUID().toString().substring(0, 8);
    }
}
