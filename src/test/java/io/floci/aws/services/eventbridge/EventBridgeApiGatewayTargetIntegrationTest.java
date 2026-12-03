package io.floci.aws.services.eventbridge;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.apigateway.ApiGatewayClient;
import software.amazon.awssdk.services.apigateway.model.IntegrationType;
import software.amazon.awssdk.services.eventbridge.EventBridgeClient;
import software.amazon.awssdk.services.eventbridge.model.HttpParameters;
import software.amazon.awssdk.services.eventbridge.model.Target;
import software.amazon.awssdk.services.iam.IamClient;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.nullValue;

/**
 * A rule whose target is an API Gateway REST API sends each matched event to the stage, method and path its ARN
 * names: "The EventBridge JSON event information is sent as the body of the HTTP request to your endpoint", with the
 * target's {@code HttpParameters} giving the path parameter values, the query string and the headers (EventBridge
 * User Guide, "Amazon API Gateway targets for rules in Amazon EventBridge"). The API fronts an HTTP backend through
 * an {@code HTTP_PROXY} integration, which shows the request the stage received.
 */
@QuarkusTest
class EventBridgeApiGatewayTargetIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final Region REGION = Region.US_EAST_1;
    private static final List<Received> RECEIVED = new CopyOnWriteArrayList<>();

    private static HttpServer backend;

    private EventBridgeClient events;
    private ApiGatewayClient apiGateway;
    private final List<String> apis = new ArrayList<>();
    private String suffix;

    private record Received(String method, String path, String query, String body, String tenant,
                            String forbidden, String contentType) {
    }

    @BeforeAll
    static void startBackend() throws IOException {
        backend = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        backend.createContext("/", EventBridgeApiGatewayTargetIntegrationTest::handle);
        backend.start();
    }

    @AfterAll
    static void stopBackend() {
        backend.stop(0);
    }

    private static void handle(HttpExchange exchange) throws IOException {
        RECEIVED.add(new Received(exchange.getRequestMethod(), exchange.getRequestURI().getPath(),
                exchange.getRequestURI().getQuery(),
                new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8),
                exchange.getRequestHeaders().getFirst("X-Tenant"),
                exchange.getRequestHeaders().getFirst("X-Amz-Custom"),
                exchange.getRequestHeaders().getFirst("Content-Type")));
        byte[] response = "{}".getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(200, response.length);
        exchange.getResponseBody().write(response);
        exchange.close();
    }

    @BeforeEach
    void setUp() {
        RECEIVED.clear();
        events = AwsTestClients.create(EventBridgeClient.builder(), ACCOUNT, REGION);
        apiGateway = AwsTestClients.create(ApiGatewayClient.builder(), ACCOUNT, REGION);
        suffix = UUID.randomUUID().toString().substring(0, 8);
    }

    @AfterEach
    void tearDown() {
        apis.forEach(id -> apiGateway.deleteRestApi(r -> r.restApiId(id)));
        events.close();
        apiGateway.close();
    }

    @Test
    void eventIsSentToTheStageMethodAndPathWithTheTargetHttpParameters() {
        String apiId = proxyApi("NONE");
        route("apigw-params-" + suffix, Target.builder().id("api")
                .arn(executeApiArn(apiId, "POST", "orders/*"))
                .httpParameters(HttpParameters.builder()
                        .pathParameterValues("42")
                        .queryStringParameters(Map.of("origin", "eventbridge"))
                        .headerParameters(Map.of("X-Tenant", "alpha", "X-Amz-Custom", "dropped"))
                        .build())
                .build());

        putEvent();

        assertThat(RECEIVED, hasSize(1));
        Received request = RECEIVED.getFirst();
        assertThat(request.method(), equalTo("POST"));
        assertThat(request.path(), equalTo("/orders/42"));
        assertThat(request.query(), equalTo("origin=eventbridge"));
        assertThat(request.tenant(), equalTo("alpha"));
        assertThat(request.forbidden(), nullValue());
        assertThat(request.contentType(), containsString("application/json"));
        assertThat(request.body(), containsString("\"source\":\"apigw.test." + suffix + "\""));
        assertThat(request.body(), containsString("\"detail\":{\"order\":\"42\"}"));
    }

    /**
     * "If you provide a JSON Path (prefixed with "$."), it will be dynamically replaced at runtime with a value from
     * the event payload (before input transformation)" (PutTargets, "Adds a API Gateway API as a target").
     */
    @Test
    void jsonPathHttpParametersAreReadFromTheEventBeforeInputTransformation() {
        String apiId = proxyApi("NONE");
        route("apigw-paths-" + suffix, Target.builder().id("api")
                .arn(executeApiArn(apiId, "POST", "orders/*"))
                .httpParameters(HttpParameters.builder()
                        .pathParameterValues("$.detail.order")
                        .queryStringParameters(Map.of("origin", "$.source"))
                        .headerParameters(Map.of("X-Tenant", "$.detail.order"))
                        .build())
                .inputTransformer(transformer -> transformer
                        .inputPathsMap(Map.of("order", "$.detail.order"))
                        .inputTemplate("{\"id\": <order>}"))
                .build());

        putEvent();

        assertThat(RECEIVED, hasSize(1));
        Received request = RECEIVED.getFirst();
        assertThat(request.path(), equalTo("/orders/42"));
        assertThat(request.query(), equalTo("origin=apigw.test." + suffix));
        assertThat(request.tenant(), equalTo("42"));
        assertThat(request.body(), equalTo("{\"id\": \"42\"}"));
    }

    @Test
    void theMethodTheArnNamesIsTheOneSent() {
        String apiId = proxyApi("NONE");
        route("apigw-put-" + suffix, Target.builder().id("api")
                .arn(executeApiArn(apiId, "PUT", "inventory")).build());

        putEvent();

        assertThat(RECEIVED, hasSize(1));
        assertThat(RECEIVED.getFirst().method(), equalTo("PUT"));
        assertThat(RECEIVED.getFirst().path(), equalTo("/inventory"));
    }

    /**
     * EventBridge does not document the method a wildcard ARN is invoked with; POST is inferred from the AWS CDK,
     * whose API Gateway target defaults its method to "'*' that treated as ANY" and calls the body "the post request
     * body" (ApiGatewayProps).
     */
    @Test
    void aWildcardMethodIsSentAsPostToAnAnyMethod() {
        String apiId = proxyApi("NONE");
        route("apigw-wildcard-any-" + suffix, Target.builder().id("api")
                .arn(executeApiArn(apiId, "*", "wildcard")).build());

        putEvent();

        assertThat(RECEIVED, hasSize(1));
        assertThat(RECEIVED.getFirst().method(), equalTo("POST"));
        assertThat(RECEIVED.getFirst().path(), equalTo("/wildcard"));
        assertThat(RECEIVED.getFirst().body(), containsString("\"source\":\"apigw.test." + suffix + "\""));
    }

    @Test
    void aWildcardMethodReachesAResourceThatOnlyHasPost() {
        String apiId = api("orders", "POST", "NONE", "/orders");
        route("apigw-wildcard-post-" + suffix, Target.builder().id("api")
                .arn(executeApiArn(apiId, "*", "orders")).build());

        putEvent();

        assertThat(RECEIVED, hasSize(1));
        assertThat(RECEIVED.getFirst().method(), equalTo("POST"));
        assertThat(RECEIVED.getFirst().path(), equalTo("/orders"));
        assertThat(RECEIVED.getFirst().body(), containsString("\"detail\":{\"order\":\"42\"}"));
    }

    @Test
    void aMethodWithIamAuthorizationIsReachedOnlyWithTheTargetRole() {
        String apiId = proxyApi("AWS_IAM");
        route("apigw-unsigned-" + suffix, Target.builder().id("api")
                .arn(executeApiArn(apiId, "POST", "signed")).build());

        putEvent();

        assertThat(RECEIVED, empty());

        String roleArn;
        try (IamClient iam = AwsTestClients.create(IamClient.builder(), ACCOUNT, Region.AWS_GLOBAL)) {
            roleArn = iam.createRole(r -> r.roleName("eventbridge-invoke-" + suffix)
                    .assumeRolePolicyDocument("""
                            {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                            "Principal":{"Service":"events.amazonaws.com"},"Action":"sts:AssumeRole"}]}"""))
                    .role().arn();
        }
        events.putTargets(r -> r.rule("apigw-unsigned-" + suffix).targets(Target.builder().id("api")
                .arn(executeApiArn(apiId, "POST", "signed")).roleArn(roleArn).build()));

        putEvent();

        assertThat(RECEIVED, hasSize(1));
        assertThat(RECEIVED.getFirst().path(), equalTo("/signed"));
    }

    private String proxyApi(String authorizationType) {
        return api("{proxy+}", "ANY", authorizationType, "/{proxy}");
    }

    /** A REST API whose one resource, under the root, has {@code httpMethod} proxied to the backend. */
    private String api(String pathPart, String httpMethod, String authorizationType, String backendPath) {
        String apiId = apiGateway.createRestApi(r -> r.name("eventbridge-target-" + suffix)).id();
        apis.add(apiId);
        String rootId = apiGateway.getResources(r -> r.restApiId(apiId)).items().getFirst().id();
        String resourceId = apiGateway.createResource(r -> r.restApiId(apiId).parentId(rootId).pathPart(pathPart))
                .id();
        apiGateway.putMethod(r -> r.restApiId(apiId).resourceId(resourceId).httpMethod(httpMethod)
                .authorizationType(authorizationType));
        apiGateway.putIntegration(r -> r.restApiId(apiId).resourceId(resourceId).httpMethod(httpMethod)
                .type(IntegrationType.HTTP_PROXY).integrationHttpMethod(httpMethod)
                .uri("http://127.0.0.1:" + backend.getAddress().getPort() + backendPath));
        apiGateway.createDeployment(r -> r.restApiId(apiId).stageName("test"));
        return apiId;
    }

    private void route(String rule, Target target) {
        events.putRule(r -> r.name(rule).eventPattern("{\"source\":[\"apigw.test." + suffix + "\"]}"));
        events.putTargets(r -> r.rule(rule).targets(target));
    }

    private void putEvent() {
        events.putEvents(r -> r.entries(e -> e.source("apigw.test." + suffix).detailType("Test")
                .detail("{\"order\":\"42\"}")));
    }

    private static String executeApiArn(String apiId, String method, String path) {
        return "arn:aws:execute-api:" + REGION.id() + ":" + ACCOUNT + ":" + apiId + "/test/" + method + "/" + path;
    }
}
