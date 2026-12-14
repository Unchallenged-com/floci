package io.floci.aws.services.eventbridge;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.eventbridge.EventBridgeClient;
import software.amazon.awssdk.services.eventbridge.model.ApiDestinationHttpMethod;
import software.amazon.awssdk.services.eventbridge.model.ConnectionAuthorizationType;
import software.amazon.awssdk.services.eventbridge.model.HttpParameters;
import software.amazon.awssdk.services.eventbridge.model.PutEventsResponse;
import software.amazon.awssdk.services.eventbridge.model.PutTargetsResponse;
import software.amazon.awssdk.services.eventbridge.model.Target;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.Message;
import software.amazon.awssdk.services.sqs.model.QueueAttributeName;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * An API destination target's {@code HttpParameters} values that are JSON paths are replaced with values of the
 * event, "before input transformation" (PutTargets, "Adds a API Gateway API as a target").
 */
@QuarkusTest
class EventBridgeApiDestinationHttpParametersIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String DETAIL = """
            {"tenant": "acme", "order": {"id": "o-42"}, "count": 3, "urgent": true, "nothing": null}
            """;

    private EventBridgeClient events;
    private SqsClient sqs;
    private HttpServer server;
    private final CountDownLatch delivered = new CountDownLatch(1);
    private final AtomicReference<HttpExchange> request = new AtomicReference<>();
    private final AtomicReference<String> body = new AtomicReference<>();

    @BeforeEach
    void startEndpoint() throws IOException {
        events = AwsTestClients.create(EventBridgeClient.builder(), ACCOUNT, Region.US_EAST_1);
        sqs = AwsTestClients.create(SqsClient.builder(), ACCOUNT, Region.US_EAST_1);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            request.set(exchange);
            body.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] reply = "{}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, reply.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(reply);
            }
            delivered.countDown();
        });
        server.start();
    }

    @AfterEach
    void stopEndpoint() {
        server.stop(0);
        events.close();
        sqs.close();
    }

    @Test
    void jsonPathValuesAreReadFromTheEventBeforeInputTransformation() throws Exception {
        String name = "http-paths-" + UUID.randomUUID();
        String destinationArn = destination(name, "/tenants/*/orders/*");
        HttpParameters parameters = HttpParameters.builder()
                .pathParameterValues("$.detail.tenant", "$.detail.order.id")
                .queryStringParameters(Map.of(
                        "source", "$.source",
                        "count", "$.detail.count",
                        "static", "fixed",
                        "partial", "id-$.detail.tenant"))
                .headerParameters(Map.of(
                        "x-order", "$.detail.order.id",
                        "x-resource", "$.resources[0]",
                        "x-urgent", "$.detail.urgent",
                        "x-static", "plain"))
                .build();
        route(name, Target.builder().id("t1").arn(destinationArn).httpParameters(parameters)
                .inputTransformer(transformer -> transformer
                        .inputPathsMap(Map.of("tenant", "$.detail.tenant"))
                        .inputTemplate("{\"only\": <tenant>}"))
                .build());

        putEvent(name);

        assertTrue(delivered.await(5, TimeUnit.SECONDS), "the endpoint should receive the delivery");
        HttpExchange exchange = request.get();
        assertEquals("/tenants/acme/orders/o-42", exchange.getRequestURI().getRawPath());
        List<String> query = List.of(exchange.getRequestURI().getRawQuery().split("&"));
        assertTrue(query.contains("source=" + name), query.toString());
        assertTrue(query.contains("count=3"), query.toString());
        assertTrue(query.contains("static=fixed"), query.toString());
        assertTrue(query.contains("partial=id-%24.detail.tenant"), query.toString());
        assertEquals("o-42", exchange.getRequestHeaders().getFirst("x-order"));
        assertEquals("arn:aws:s3:::bucket-1", exchange.getRequestHeaders().getFirst("x-resource"));
        assertEquals("true", exchange.getRequestHeaders().getFirst("x-urgent"));
        assertEquals("plain", exchange.getRequestHeaders().getFirst("x-static"));
        assertEquals("{\"only\": \"acme\"}", body.get());
    }

    @ParameterizedTest
    @ValueSource(strings = {"$.detail.missing", "$.detail.nothing", "$.detail.order", "$.resources"})
    void aJsonPathWithoutAScalarValueDeadLettersTheEventWithoutCallingTheEndpoint(String path) throws Exception {
        String name = "http-paths-" + UUID.randomUUID();
        String destinationArn = destination(name, "/hook");
        String queueUrl = sqs.createQueue(q -> q.queueName(name)).queueUrl();
        String queueArn = sqs.getQueueAttributes(q -> q.queueUrl(queueUrl)
                .attributeNames(QueueAttributeName.QUEUE_ARN)).attributes().get(QueueAttributeName.QUEUE_ARN);
        route(name, Target.builder().id("t1").arn(destinationArn)
                .httpParameters(p -> p.headerParameters(Map.of("x-value", path)))
                .deadLetterConfig(dlq -> dlq.arn(queueArn))
                .build());

        putEvent(name);

        List<Message> dead = sqs.receiveMessage(r -> r.queueUrl(queueUrl).waitTimeSeconds(5)
                .messageAttributeNames("All")).messages();
        assertEquals(1, dead.size(), "the event should be dead-lettered");
        assertEquals("INVALID_PARAMETER", dead.get(0).messageAttributes().get("ERROR_CODE").stringValue());
        assertFalse(delivered.await(1, TimeUnit.SECONDS), "the endpoint must not be called");
    }

    private String destination(String name, String path) {
        String connectionArn = events.createConnection(c -> c.name(name)
                .authorizationType(ConnectionAuthorizationType.API_KEY)
                .authParameters(a -> a.apiKeyAuthParameters(k -> k.apiKeyName("x-api-key").apiKeyValue("secret"))))
                .connectionArn();
        return events.createApiDestination(d -> d.name(name).connectionArn(connectionArn)
                .httpMethod(ApiDestinationHttpMethod.POST)
                .invocationEndpoint("http://127.0.0.1:" + server.getAddress().getPort() + path))
                .apiDestinationArn();
    }

    private void route(String name, Target target) {
        events.putRule(r -> r.name(name).eventPattern("{\"source\": [\"" + name + "\"]}"));
        PutTargetsResponse response = events.putTargets(t -> t.rule(name).targets(target));
        assertEquals(0, response.failedEntryCount());
    }

    private void putEvent(String source) {
        PutEventsResponse response = events.putEvents(p -> p.entries(e -> e.source(source).detailType("Test")
                .resources("arn:aws:s3:::bucket-1").detail(DETAIL)));
        assertEquals(0, response.failedEntryCount());
    }
}
