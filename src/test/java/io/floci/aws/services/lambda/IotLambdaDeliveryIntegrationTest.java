package io.floci.aws.services.lambda;

import io.floci.aws.services.lambda.model.InvocationType;
import io.floci.aws.services.lambda.model.InvokeResult;
import io.floci.aws.services.sqs.SqsService;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.SqsTestQueue;
import io.quarkus.test.InjectMock;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.http.ContentType;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.lambda.LambdaClient;
import tools.jackson.databind.JsonNode;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * With IAM enforcement on, an AWS IoT rule's lambda action invokes its function only where the function's resource
 * policy grants {@code lambda:InvokeFunction} to {@code iot.amazonaws.com}, for the rule's ARN and account where the
 * statement names them. A refused action invokes nothing, and the rule's error action receives the failure.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class IotLambdaDeliveryIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final Region REGION = Region.US_EAST_1;
    private static final Duration WAIT = Duration.ofSeconds(10);

    @TestHTTPResource("/")
    URI endpoint;

    @Inject
    SqsService sqsService;

    @InjectMock
    LambdaExecutorService executor;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    private final List<String> rules = new ArrayList<>();
    private SqsTestQueue errors;
    private LambdaClient lambda;
    private String function;
    private String functionArn;

    @BeforeEach
    void setUp() throws Exception {
        when(executor.invoke(any(), any(), eq(InvocationType.Event), anyInt(), any(), any()))
                .thenReturn(new InvokeResult());
        errors = SqsTestQueue.create(sqsService, ACCOUNT, REGION.id(), "iot-lambda-errors-");
        lambda = AwsTestClients.create(LambdaClient.builder(), ACCOUNT, REGION);
        function = "iot-lambda-" + UUID.randomUUID().toString().substring(0, 8);
        functionArn = LambdaFunctionUrlFixtures.createFunction(lambda, function, ACCOUNT, REGION, endpoint, cleanup);
    }

    @AfterEach
    void tearDown() {
        rules.forEach(rule -> signed("iot").delete("/rules/" + rule));
        errors.delete();
        lambda.close();
    }

    @Test
    void functionWithoutAPolicyIsNotInvokedAndTheErrorActionReceivesTheFailure() throws Exception {
        String rule = rule();

        publish(rule, "{\"reading\":1}");

        JsonNode failure = errors.awaitJson(WAIT);
        assertThat(failure.path("ruleName").asString(), equalTo(rule));
        assertThat(failure.path("failures").get(0).path("failedAction").asString(), equalTo("LambdaAction"));
        assertThat(failure.path("failures").get(0).path("failedResource").asString(), equalTo(functionArn));
        assertThat(failure.path("failures").get(0).path("errorMessage").asString(),
                containsString("lambda:InvokeFunction"));
        verify(executor, never()).invoke(any(), any(), eq(InvocationType.Event), anyInt(), any(), any());
    }

    @Test
    void functionGrantingIotForTheRuleIsInvoked() throws Exception {
        String rule = rule();
        allowIot("allow-rule", ruleArn(rule));

        publish(rule, "{\"reading\":2}");

        verify(executor, timeout(WAIT.toMillis())).invoke(any(), any(), eq(InvocationType.Event), anyInt(), any(),
                any());
        assertThat(errors.receive(), empty());
    }

    @Test
    void functionGrantingIotForAnotherRuleIsNotInvoked() throws Exception {
        String rule = rule();
        allowIot("allow-other", ruleArn("another_rule"));

        publish(rule, "{\"reading\":3}");

        assertThat(errors.awaitJson(WAIT).path("failures").get(0).path("failedAction").asString(),
                equalTo("LambdaAction"));
        verify(executor, never()).invoke(any(), any(), eq(InvocationType.Event), anyInt(), any(), any());
    }

    private void allowIot(String statementId, String sourceArn) {
        lambda.addPermission(r -> r.functionName(function).statementId(statementId).action("lambda:InvokeFunction")
                .principal("iot.amazonaws.com").sourceArn(sourceArn).sourceAccount(ACCOUNT));
    }

    private static String ruleArn(String rule) {
        return "arn:aws:iot:" + REGION.id() + ":" + ACCOUNT + ":rule/" + rule;
    }

    /** A rule on its own topic invoking the function, with an error action sending to the errors queue. */
    private String rule() {
        String name = "iot_lambda_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        String payload = "{\"topicRulePayload\":{\"sql\":\"SELECT * FROM 'iot/lambda/" + name + "'\","
                + "\"actions\":[{\"lambda\":{\"functionArn\":\"" + functionArn + "\"}}],"
                + "\"errorAction\":{\"sqs\":{\"roleArn\":\"arn:aws:iam::" + ACCOUNT + ":role/iot-errors\","
                + "\"queueUrl\":\"" + errors.url() + "\"}}}}";
        signed("iot").contentType(ContentType.JSON).body(payload).post("/rules/" + name).then().statusCode(200);
        rules.add(name);
        return name;
    }

    private void publish(String rule, String payload) {
        signed("iotdata").body(payload).post("/topics/iot/lambda/" + rule).then().statusCode(200);
    }

    private static RequestSpecification signed(String service) {
        return given().header("Authorization", EnforcementFixtures.auth(ACCOUNT, REGION.id(), service));
    }
}
