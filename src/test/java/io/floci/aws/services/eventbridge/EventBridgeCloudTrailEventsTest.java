package io.floci.aws.services.eventbridge;

import io.floci.aws.services.cloudtrail.CloudTrailService;
import io.quarkus.test.junit.QuarkusTest;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.ext.web.RoutingContext;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * EventBridge V2 signs with EventBridge's {@code events} scope, so IAM enforcement asks EventBridge's recorder about
 * a refused Custom Event Bus call too, under an operation name both APIs have ({@code CreateEventBus}): that call is
 * recorded under {@code eventsv2.amazonaws.com}, never under {@code events.amazonaws.com}.
 */
@QuarkusTest
class EventBridgeCloudTrailEventsTest {

    @Inject
    EventBridgeCloudTrailEvents recorder;

    @Test
    void aRefusedCustomEventBusCallIsNotEventBridgesToRecord() {
        assertNull(recorder.refused("CreateEventBus", "AKIAEXAMPLE", "us-east-1",
                request("/service/AWSEventsV2/operation/CreateEventBus"), null));
    }

    @Test
    void aRefusedEventBridgeCallIsStillRecorded() {
        CloudTrailService.ManagementEventInput event = recorder.refused("CreateEventBus", "AKIAEXAMPLE", "us-east-1",
                request("/"), null);
        assertNotNull(event);
        assertEquals("events.amazonaws.com", event.eventSource());
    }

    private static RoutingContext request(String path) {
        RoutingContext context = mock(RoutingContext.class);
        HttpServerRequest request = mock(HttpServerRequest.class);
        when(context.request()).thenReturn(request);
        when(request.path()).thenReturn(path);
        return context;
    }
}
