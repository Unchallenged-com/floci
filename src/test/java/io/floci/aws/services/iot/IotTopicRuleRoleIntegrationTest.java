package io.floci.aws.services.iot;

import io.floci.aws.services.sqs.SqsService;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.SqsTestQueue;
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
import tools.jackson.databind.JsonNode;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;

/**
 * With IAM enforcement on, a topic rule action acts as its {@code roleArn}: IoT has to be able to assume the role
 * for the rule, and the role has to be allowed the calls the action makes. An action whose role is refused fails,
 * and the rule's error action receives the failure.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class IotTopicRuleRoleIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String REGION = "us-east-1";
    private static final Duration WAIT = Duration.ofSeconds(10);

    @TestHTTPResource("/")
    URI baseUri;

    @Inject
    SqsService sqsService;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    private final List<String> rules = new ArrayList<>();
    private SqsTestQueue target;
    private SqsTestQueue errors;
    private String errorRole;

    @BeforeEach
    void setUp() {
        target = SqsTestQueue.create(sqsService, ACCOUNT, REGION, "iot-role-target-");
        errors = SqsTestQueue.create(sqsService, ACCOUNT, REGION, "iot-role-errors-");
        errorRole = role(trust("iot.amazonaws.com", null), allow("sqs:SendMessage", errors.arn()));
    }

    @AfterEach
    void tearDown() {
        rules.forEach(rule -> signed("iot").delete("/rules/" + rule));
        target.delete();
        errors.delete();
    }

    @Test
    void roleAllowedToSendDeliversToTheQueue() throws Exception {
        String rule = rule(sqsAction(role(trust("iot.amazonaws.com", null), allow("sqs:SendMessage", target.arn()))));

        publish(rule, "{\"reading\":1}");

        assertThat(target.awaitJson(WAIT).path("reading").asInt(), equalTo(1));
        assertThat(errors.receive(), empty());
    }

    @Test
    void roleWithoutThePermissionFailsTheActionAndTheErrorActionReceivesIt() throws Exception {
        String role = role(trust("iot.amazonaws.com", null), allow("sqs:GetQueueAttributes", target.arn()));
        String rule = rule(sqsAction(role));

        publish(rule, "{\"reading\":2}");

        JsonNode failure = errors.awaitJson(WAIT);
        assertThat(failure.path("ruleName").asString(), equalTo(rule));
        assertThat(failure.path("failures").size(), equalTo(1));
        assertThat(failure.path("failures").get(0).path("failedAction").asString(), equalTo("SqsAction"));
        assertThat(failure.path("failures").get(0).path("failedResource").asString(), equalTo(target.url()));
        assertThat(failure.path("failures").get(0).path("errorMessage").asString(),
                containsString("sqs:SendMessage"));
        assertThat(target.receive(), empty());
    }

    @Test
    void roleThatDoesNotTrustIotFailsTheAction() throws Exception {
        String rule = rule(sqsAction(role(trust("lambda.amazonaws.com", null),
                allow("sqs:SendMessage", target.arn()))));

        publish(rule, "{\"reading\":3}");

        assertThat(errors.awaitJson(WAIT).path("failures").get(0).path("errorMessage").asString(),
                containsString("does not trust iot.amazonaws.com"));
        assertThat(target.receive(), empty());
    }

    @Test
    void roleTrustingIotForAnotherRuleOnlyFailsTheAction() throws Exception {
        String other = "arn:aws:iot:" + REGION + ":" + ACCOUNT + ":rule/another_rule";
        String rule = rule(sqsAction(role(trust("iot.amazonaws.com", other), allow("sqs:SendMessage", target.arn()))));

        publish(rule, "{\"reading\":4}");

        assertThat(errors.awaitJson(WAIT).path("failures").get(0).path("failedAction").asString(),
                equalTo("SqsAction"));
        assertThat(target.receive(), empty());
    }

    @Test
    void roleTrustingIotForThisRuleDeliversToTheQueue() throws Exception {
        String name = ruleName();
        String ruleArn = "arn:aws:iot:" + REGION + ":" + ACCOUNT + ":rule/" + name;
        String role = role(trust("iot.amazonaws.com", ruleArn), allow("sqs:SendMessage", target.arn()));
        rule(name, sqsAction(role));

        publish(name, "{\"reading\":5}");

        assertThat(target.awaitJson(WAIT).path("reading").asInt(), equalTo(5));
    }

    @Test
    void missingRoleFailsTheAction() throws Exception {
        String rule = rule(sqsAction("arn:aws:iam::" + ACCOUNT + ":role/missing-" + UUID.randomUUID()));

        publish(rule, "{\"reading\":6}");

        assertThat(errors.awaitJson(WAIT).path("failures").get(0).path("failedAction").asString(),
                equalTo("SqsAction"));
        assertThat(target.receive(), empty());
    }

    @Test
    void everyActionWithARoleNeedsTheCallsItMakes() throws Exception {
        String role = role(trust("iot.amazonaws.com", null), allow("sqs:GetQueueAttributes", target.arn()));
        String rule = rule(String.join(",",
                "{\"republish\":{\"roleArn\":\"" + role + "\",\"topic\":\"iot/role/out\"}}",
                "{\"sns\":{\"roleArn\":\"" + role + "\",\"targetArn\":\"arn:aws:sns:" + REGION + ":" + ACCOUNT
                        + ":iot-role-topic\"}}",
                "{\"s3\":{\"roleArn\":\"" + role + "\",\"bucketName\":\"iot-role-bucket\",\"key\":\"k\"}}",
                "{\"kinesis\":{\"roleArn\":\"" + role + "\",\"streamName\":\"iot-role-stream\"}}",
                "{\"dynamoDBv2\":{\"roleArn\":\"" + role + "\",\"putItem\":{\"tableName\":\"iot-role-table\"}}}",
                "{\"firehose\":{\"roleArn\":\"" + role + "\",\"deliveryStreamName\":\"iot-role-firehose\"}}",
                "{\"cloudwatchLogs\":{\"roleArn\":\"" + role + "\",\"logGroupName\":\"iot-role-logs\"}}"));

        publish(rule, "{\"reading\":7}");

        JsonNode failures = errors.awaitJson(WAIT).path("failures");
        List<String> failed = new ArrayList<>();
        failures.forEach(failure -> failed.add(failure.path("failedAction").asString() + " "
                + call(failure.path("errorMessage").asString())));
        assertThat(failed, containsInAnyOrder("RepublishAction iot:Publish", "SnsAction sns:Publish",
                "S3Action s3:PutObject", "KinesisAction kinesis:PutRecord", "DynamoDBv2Action dynamodb:PutItem",
                "FirehoseAction firehose:PutRecord", "CloudwatchLogsAction logs:CreateLogStream"));
    }

    @Test
    void firehoseBatchNeedsPutRecordBatch() throws Exception {
        String role = role(trust("iot.amazonaws.com", null), allow("firehose:PutRecord", "*"));
        String rule = rule("{\"firehose\":{\"roleArn\":\"" + role
                + "\",\"deliveryStreamName\":\"iot-role-firehose\",\"batchMode\":true}}");

        publish(rule, "[{\"reading\":8},{\"reading\":9}]");

        assertThat(errors.awaitJson(WAIT).path("failures").get(0).path("errorMessage").asString(),
                containsString("firehose:PutRecordBatch"));
    }

    @Test
    void cloudwatchLogsNeedsEveryCallTheGuideLists() throws Exception {
        String role = role(trust("iot.amazonaws.com", null), "{\"Version\":\"2012-10-17\",\"Statement\":["
                + EnforcementFixtures.statement("Allow", "logs:CreateLogStream", "*") + ","
                + EnforcementFixtures.statement("Allow", "logs:PutLogEvents", "*") + "]}");
        String rule = rule("{\"cloudwatchLogs\":{\"roleArn\":\"" + role + "\",\"logGroupName\":\"iot-role-logs\"}}");

        publish(rule, "{\"reading\":10}");

        assertThat(errors.awaitJson(WAIT).path("failures").get(0).path("errorMessage").asString(),
                containsString("logs:DescribeLogStreams"));
    }

    @Test
    void errorActionActsAsItsOwnRole() throws Exception {
        String refused = role(trust("iot.amazonaws.com", null), allow("sqs:GetQueueAttributes", errors.arn()));
        String rule = ruleName();
        String failing = sqsAction("arn:aws:iam::" + ACCOUNT + ":role/missing-" + UUID.randomUUID());
        createRule(rule, failing, "{\"sqs\":{\"roleArn\":\"" + refused + "\",\"queueUrl\":\"" + errors.url()
                + "\"}}");

        publish(rule, "{\"reading\":11}");
        // A second rule whose error action may send shows the first one's error action has run and sent nothing.
        String witness = rule(sqsAction("arn:aws:iam::" + ACCOUNT + ":role/missing-" + UUID.randomUUID()));
        publish(witness, "{\"reading\":12}");

        assertThat(errors.awaitJson(WAIT).path("ruleName").asString(), equalTo(witness));
        assertThat(errors.receive(), empty());
    }

    /** The action the access denied message names, the word after {@code perform: }. */
    private static String call(String message) {
        int start = message.indexOf("perform: ");
        if (start < 0) {
            return message;
        }
        String rest = message.substring(start + "perform: ".length());
        int end = rest.indexOf(' ');
        return end < 0 ? rest : rest.substring(0, end);
    }

    private String sqsAction(String roleArn) {
        return "{\"sqs\":{\"roleArn\":\"" + roleArn + "\",\"queueUrl\":\"" + target.url() + "\"}}";
    }

    /** A rule on its own topic with {@code actions} and an error action sending to the errors queue. */
    private String rule(String actions) {
        String name = ruleName();
        rule(name, actions);
        return name;
    }

    private void rule(String name, String actions) {
        createRule(name, actions, "{\"sqs\":{\"roleArn\":\"" + errorRole + "\",\"queueUrl\":\"" + errors.url()
                + "\"}}");
    }

    private void createRule(String name, String actions, String errorAction) {
        String payload = "{\"topicRulePayload\":{\"sql\":\"SELECT * FROM 'iot/role/" + name + "'\","
                + "\"actions\":[" + actions + "],\"errorAction\":" + errorAction + "}}";
        signed("iot").contentType(ContentType.JSON).body(payload).post("/rules/" + name).then().statusCode(200);
        rules.add(name);
    }

    private static String ruleName() {
        return "iot_role_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
    }

    private void publish(String rule, String payload) {
        signed("iotdata").body(payload).post("/topics/iot/role/" + rule).then().statusCode(200);
    }

    private String role(String trustPolicy, String policy) {
        return EnforcementFixtures.createRole(cleanup, baseUri.getPort(), ACCOUNT, "/",
                "iot-rule-" + UUID.randomUUID().toString().substring(0, 8), trustPolicy, policy);
    }

    /** A trust policy letting {@code service} assume the role, for {@code sourceArn} alone when it is not null. */
    private static String trust(String service, String sourceArn) {
        String condition = sourceArn == null ? ""
                : ",\"Condition\":{\"ArnLike\":{\"aws:SourceArn\":\"" + sourceArn + "\"}}";
        return "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\""
                + service + "\"},\"Action\":\"sts:AssumeRole\"" + condition + "}]}";
    }

    private static String allow(String action, String resource) {
        return "{\"Version\":\"2012-10-17\",\"Statement\":["
                + EnforcementFixtures.statement("Allow", action, resource) + "]}";
    }

    private static RequestSpecification signed(String service) {
        return given().header("Authorization", EnforcementFixtures.auth(ACCOUNT, REGION, service));
    }
}
