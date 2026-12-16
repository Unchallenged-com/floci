package io.floci.aws.services.sqs;

import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.ValidatableResponse;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.Message;
import software.amazon.awssdk.services.sqs.model.MessageAttributeValue;
import software.amazon.awssdk.services.sqs.model.MessageSystemAttributeValue;
import software.amazon.awssdk.services.sqs.model.SqsException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.awaitility.Awaitility.await;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * SQS's data plane calls reach a trail's log files as CloudTrail data events when an advanced event selector
 * selects the {@code AWS::SQS::Queue} resource type, and never the event history. The expected records follow
 * the SQS guide's {@code SendMessage} example and records captured in 2026.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class SqsCloudTrailDataEventsIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String HIDDEN = "HIDDEN_DUE_TO_SECURITY_REASONS";
    private static final String UNIVERSAL_SEND_MESSAGE = "arn:aws:scheduler:::aws-sdk:sqs:sendMessage";
    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();

    @TestHTTPResource("/")
    static URI baseUri;

    @Inject
    CloudTrailLogWriter writer;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void messageCallsAreRecordedAsDataEventsWithTheirBodiesHidden() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String name = "ct-data-" + suffix;
        String logs = "ct-sqsd-logs-" + suffix;
        String queueUrl = createQueue(account, name);
        String queueArn = "arn:aws:sqs:" + REGION + ":" + account + ":" + name;
        startTrail(account, "ct-sqsd-" + suffix, logs, """
                [{"Name":"queue","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::SQS::Queue"]},
                  {"Field":"resources.ARN","Equals":["%s"]}]}]""".formatted(queueArn));

        sqs(account, "SendMessage", """
                {"QueueUrl": "%s", "MessageBody": "secret-%s",
                 "MessageAttributes": {"kind": {"DataType": "String", "StringValue": "invoice"}}}"""
                .formatted(queueUrl, suffix)).statusCode(200);
        String receipt = sqs(account, "ReceiveMessage", """
                {"QueueUrl": "%s", "MaxNumberOfMessages": 10, "VisibilityTimeout": 120,
                 "MessageAttributeNames": ["All"], "MessageSystemAttributeNames": ["All"]}"""
                .formatted(queueUrl)).statusCode(200).extract().path("Messages[0].ReceiptHandle");
        sqs(account, "ChangeMessageVisibility", """
                {"QueueUrl": "%s", "ReceiptHandle": "%s", "VisibilityTimeout": 60}"""
                .formatted(queueUrl, receipt)).statusCode(200);
        sqs(account, "DeleteMessage", "{\"QueueUrl\": \"" + queueUrl + "\", \"ReceiptHandle\": \"" + receipt + "\"}")
                .statusCode(200);
        sqs(account, "SendMessageBatch", """
                {"QueueUrl": "%s", "Entries": [{"Id": "valid", "MessageBody": "one-%s"},
                 {"Id": "invalid", "MessageBody": "two-%s", "DelaySeconds": 901}]}"""
                .formatted(queueUrl, suffix, suffix)).statusCode(200);
        sqs(account, "GetQueueUrl", "{\"QueueName\": \"" + name + "\"}").statusCode(200);
        sqs(account, "GetQueueAttributes", """
                {"QueueUrl": "%s", "AttributeNames": ["QueueArn", "VisibilityTimeout"]}"""
                .formatted(queueUrl)).statusCode(200);
        sqs(account, "DeleteMessage", "{\"QueueUrl\": \"" + queueUrl + "\", \"ReceiptHandle\": \"bogus\"}")
                .statusCode(400);

        List<JsonNode> records = sqsRecords(account, logs);

        JsonNode sent = only(records, "SendMessage");
        assertThat(sent.path("eventCategory").asString(), equalTo("Data"));
        assertThat(sent.path("managementEvent").asBoolean(), equalTo(false));
        assertThat(sent.path("eventType").asString(), equalTo("AwsApiCall"));
        assertThat(sent.path("readOnly").asBoolean(), equalTo(false));
        assertThat(sent.path("awsRegion").asString(), equalTo(REGION));
        assertThat(sent.path("recipientAccountId").asString(), equalTo(account));
        assertThat(sent.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(sent.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(sent.path("userIdentity").path("accountId").asString(), equalTo(account));
        assertThat(sent.path("requestParameters").path("queueUrl").asString(), equalTo(queueUrl));
        // The guide's example and 2026 records hide the body; a record of 2026 keeps the attributes as {}.
        assertThat(sent.path("requestParameters").path("messageBody").asString(), equalTo(HIDDEN));
        assertThat(sent.path("requestParameters").path("messageAttributes").toString(), equalTo("{}"));
        assertThat(sent.path("responseElements").path("messageId").asString(), not(emptyOrNullString()));
        assertThat(sent.path("responseElements").path("mD5OfMessageBody").asString(), not(emptyOrNullString()));
        assertThat(sent.path("resources").toString(), equalTo("""
                [{"accountId":"%s","type":"AWS::SQS::Queue","ARN":"%s"}]""".formatted(account, queueArn)));
        assertThat(sent.toString().contains("secret-" + suffix), equalTo(false));
        assertThat(sent.toString().contains("invoice"), equalTo(false));

        JsonNode received = only(records, "ReceiveMessage");
        assertThat(received.path("readOnly").asBoolean(), equalTo(true));
        assertThat(received.path("responseElements").isNull(), equalTo(true));
        assertThat(received.path("requestParameters").path("maxNumberOfMessages").asInt(), equalTo(10));
        assertThat(received.path("requestParameters").path("messageAttributeNames").toString(),
                equalTo("[\"" + HIDDEN + "\"]"));
        assertThat(received.path("requestParameters").path("messageSystemAttributeNames").toString(),
                equalTo("[\"All\"]"));

        JsonNode changed = only(records, "ChangeMessageVisibility");
        assertThat(changed.path("readOnly").asBoolean(), equalTo(false));
        assertThat(changed.path("requestParameters").path("receiptHandle").asString(), equalTo(receipt));
        assertThat(changed.path("requestParameters").path("visibilityTimeout").asInt(), equalTo(60));
        assertThat(changed.path("responseElements").isNull(), equalTo(true));

        // A batch's failed entry stays in its responseElements, with no errorCode on the record.
        JsonNode batch = only(records, "SendMessageBatch");
        assertThat(batch.has("errorCode"), equalTo(false));
        assertThat(batch.path("requestParameters").path("entries").get(0).path("messageBody").asString(),
                equalTo(HIDDEN));
        assertThat(batch.path("requestParameters").path("entries").get(1).path("delaySeconds").asInt(),
                equalTo(901));
        assertThat(batch.path("responseElements").path("successful").get(0).path("id").asString(),
                equalTo("valid"));
        assertThat(batch.path("responseElements").path("failed").get(0).path("id").asString(), equalTo("invalid"));

        JsonNode url = only(records, "GetQueueUrl");
        assertThat(url.path("readOnly").asBoolean(), equalTo(true));
        assertThat(url.path("requestParameters").path("queueName").asString(), equalTo(name));
        assertThat(url.path("responseElements").isNull(), equalTo(true));
        assertThat(url.path("resources").get(0).path("ARN").asString(), equalTo(queueArn));

        assertThat(only(records, "GetQueueAttributes").path("requestParameters").path("attributeNames").toString(),
                equalTo("[\"QueueArn\",\"VisibilityTimeout\"]"));

        List<JsonNode> deletes = named(records, "DeleteMessage");
        assertThat(deletes, hasSize(2));
        JsonNode invalid = deletes.stream().filter(r -> r.has("errorCode")).findFirst().orElseThrow();
        assertThat(invalid.path("errorCode").asString(), equalTo("ReceiptHandleIsInvalid"));
        assertThat(invalid.path("errorMessage").asString(), not(emptyOrNullString()));
        assertThat(invalid.path("responseElements").isNull(), equalTo(true));
    }

    @Test
    void aRuleSendMessageIsRecordedAsTheTargetRoleSessionInvokedByEventBridge() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String name = "ct-rule-" + suffix;
        String logs = "ct-sqse-logs-" + suffix;
        String queueUrl = createQueue(account, name);
        String queueArn = "arn:aws:sqs:" + REGION + ":" + account + ":" + name;
        startTrail(account, "ct-sqse-" + suffix, logs, """
                [{"Name":"queue","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::SQS::Queue"]}]}]""");
        String role = "ct-rule-role-" + suffix;
        String roleArn = EnforcementFixtures.createRole(cleanup, baseUri.getPort(), account, "/", role, """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                  "Principal":{"Service":"events.amazonaws.com"},"Action":"sts:AssumeRole"}]}""", """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:SendMessage","Resource":"*"}]}""");
        String rule = "ct-rule-" + suffix;
        events(account, "PutRule", """
                {"Name":"%s","EventPattern":"{\\"source\\":[\\"local.invoked\\"]}"}""".formatted(rule));
        cleanup.register(() -> events(account, "DeleteRule", "{\"Name\":\"" + rule + "\"}"));
        events(account, "PutTargets", """
                {"Rule":"%s","Targets":[{"Id":"queue","Arn":"%s","RoleArn":"%s"}]}"""
                .formatted(rule, queueArn, roleArn));
        cleanup.register(() -> events(account, "RemoveTargets", "{\"Rule\":\"" + rule + "\",\"Ids\":[\"queue\"]}"));

        events(account, "PutEvents", """
                {"Entries":[{"Source":"local.invoked","DetailType":"t","Detail":"{\\"secret\\":\\"%s\\"}"}]}"""
                .formatted(suffix));

        // As 2026 records of a rule's SendMessage to a target with a role: the role's session, named by 32
        // hexadecimal digits, invoked by EventBridge, which is also the source address and the user agent.
        JsonNode sent = only(sqsRecords(account, logs), "SendMessage");
        JsonNode identity = sent.path("userIdentity");
        assertThat(sent.toString(), identity.path("type").asString(), equalTo("AssumedRole"));
        assertThat(identity.path("arn").asString(),
                matchesPattern("arn:aws:sts::" + account + ":assumed-role/" + role + "/[0-9a-f]{32}"));
        assertThat(identity.path("accessKeyId").asString(), matchesPattern("ASIA[A-Z0-9]{16}"));
        assertThat(identity.path("sessionContext").path("sessionIssuer").path("arn").asString(), equalTo(roleArn));
        assertThat(identity.path("invokedBy").asString(), equalTo("events.amazonaws.com"));
        assertThat(sent.path("sourceIPAddress").asString(), equalTo("events.amazonaws.com"));
        assertThat(sent.path("userAgent").asString(), equalTo("events.amazonaws.com"));
        assertThat(sent.has("tlsDetails"), equalTo(false));
        assertThat(sent.path("eventCategory").asString(), equalTo("Data"));
        assertThat(sent.path("requestParameters").toString(), equalTo("""
                {"queueUrl":"%s","messageBody":"%s"}""".formatted(queueUrl, HIDDEN)));
        assertThat(sent.path("responseElements").path("messageId").asString(), not(emptyOrNullString()));
        assertThat(sent.path("resources").toString(), equalTo("""
                [{"accountId":"%s","type":"AWS::SQS::Queue","ARN":"%s"}]""".formatted(account, queueArn)));
    }

    @Test
    void aRuleTargetKeepsItsSessionNameAcrossDeliveriesWithFreshCredentials() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-sqsn2-logs-" + suffix;
        String firstArn = "arn:aws:sqs:" + REGION + ":" + account + ":ct-first-" + suffix;
        String secondArn = "arn:aws:sqs:" + REGION + ":" + account + ":ct-second-" + suffix;
        createQueue(account, "ct-first-" + suffix);
        createQueue(account, "ct-second-" + suffix);
        startTrail(account, "ct-sqsn2-" + suffix, logs, """
                [{"Name":"queue","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::SQS::Queue"]}]}]""");
        String roleArn = EnforcementFixtures.createRole(cleanup, baseUri.getPort(), account, "/",
                "ct-names-role-" + suffix, """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                  "Principal":{"Service":"events.amazonaws.com"},"Action":"sts:AssumeRole"}]}""", """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:SendMessage","Resource":"*"}]}""");
        String rule = "ct-names-" + suffix;
        events(account, "PutRule", """
                {"Name":"%s","EventPattern":"{\\"source\\":[\\"local.named\\"]}"}""".formatted(rule));
        cleanup.register(() -> events(account, "DeleteRule", "{\"Name\":\"" + rule + "\"}"));
        events(account, "PutTargets", """
                {"Rule":"%s","Targets":[{"Id":"first","Arn":"%s","RoleArn":"%s"},
                  {"Id":"second","Arn":"%s","RoleArn":"%s"}]}""".formatted(rule, firstArn, roleArn, secondArn, roleArn));
        cleanup.register(() -> events(account, "RemoveTargets",
                "{\"Rule\":\"" + rule + "\",\"Ids\":[\"first\",\"second\"]}"));

        String entry = "{\"Entries\":[{\"Source\":\"local.named\",\"DetailType\":\"t\",\"Detail\":\"{}\"}]}";
        events(account, "PutEvents", entry);
        events(account, "PutEvents", entry);

        // 2026 records of two deliveries of one rule to two targets with the same role: each target's session keeps
        // its 32-hexadecimal-digit name from one delivery to the next, assumed afresh each time, and the two targets'
        // names differ.
        List<JsonNode> sent = named(sqsRecords(account, logs), "SendMessage");
        assertThat(sent, hasSize(4));
        List<JsonNode> first = sent.stream()
                .filter(r -> firstArn.equals(r.path("resources").get(0).path("ARN").asString())).toList();
        List<JsonNode> second = sent.stream()
                .filter(r -> secondArn.equals(r.path("resources").get(0).path("ARN").asString())).toList();
        assertThat(first, hasSize(2));
        assertThat(second, hasSize(2));
        assertThat(sessionName(first.get(0)), matchesPattern("[0-9a-f]{32}"));
        assertThat(sessionName(first.get(1)), equalTo(sessionName(first.get(0))));
        assertThat(sessionName(second.get(1)), equalTo(sessionName(second.get(0))));
        assertThat(sessionName(second.get(0)), not(equalTo(sessionName(first.get(0)))));
        assertThat(first.get(1).path("userIdentity").path("accessKeyId").asString(),
                not(equalTo(first.get(0).path("userIdentity").path("accessKeyId").asString())));
    }

    /**
     * As 2026 records of a schedule's {@code SendMessage} to its SQS target: the schedule role's session, named by 32
     * hexadecimal digits, with no {@code invokedBy}, and the source address, user agent and {@code tlsDetails} of a
     * client of SQS's Regional endpoint.
     */
    @Test
    void aScheduleSendMessageIsRecordedAsTheScheduleRoleSession() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String name = "ct-sched-" + suffix;
        String logs = "ct-sqss-logs-" + suffix;
        String queueUrl = createQueue(account, name);
        String queueArn = "arn:aws:sqs:" + REGION + ":" + account + ":" + name;
        startTrail(account, "ct-sqss-" + suffix, logs, """
                [{"Name":"queue","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::SQS::Queue"]}]}]""");
        String role = "ct-sched-role-" + suffix;
        String roleArn = EnforcementFixtures.createRole(cleanup, baseUri.getPort(), account, "/", role, """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                  "Principal":{"Service":"scheduler.amazonaws.com"},"Action":"sts:AssumeRole"}]}""", """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:SendMessage","Resource":"*"}]}""");
        scheduleNow(account, "ct-sched-" + suffix, queueArn, roleArn,
                MAPPER.createObjectNode().put("marker", suffix).toString(), null);

        await().atMost(Duration.ofSeconds(40)).until(() -> !named(sqsRecords(account, logs), "SendMessage").isEmpty());
        JsonNode sent = only(sqsRecords(account, logs), "SendMessage");
        assertScheduleSession(sent, account, role, roleArn);
        assertThat(sent.path("requestParameters").toString(), equalTo("""
                {"queueUrl":"%s","messageBody":"%s"}""".formatted(queueUrl, HIDDEN)));
        assertThat(sent.path("responseElements").path("messageId").asString(), not(emptyOrNullString()));
        assertThat(sent.path("responseElements").path("mD5OfMessageBody").asString(), matchesPattern("[0-9a-f]{32}"));
        assertThat(sent.path("resources").toString(), equalTo("""
                [{"accountId":"%s","type":"AWS::SQS::Queue","ARN":"%s"}]""".formatted(account, queueArn)));
    }

    /**
     * A universal target's {@code sqs:sendMessage} is the same call of the schedule role's session, with the members
     * its {@code Input} gives SendMessage. No record of a universal target's call has been published: its identity is
     * that of the 2026 records of a templated SQS target's {@code SendMessage}.
     */
    @Test
    void aScheduleUniversalTargetSendMessageIsRecordedAsTheScheduleRoleSession() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String name = "ct-schedu-" + suffix;
        String logs = "ct-sqsu-logs-" + suffix;
        String queueUrl = createQueue(account, name);
        String queueArn = "arn:aws:sqs:" + REGION + ":" + account + ":" + name;
        startTrail(account, "ct-sqsu-" + suffix, logs, """
                [{"Name":"queue","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::SQS::Queue"]}]}]""");
        String role = "ct-schedu-role-" + suffix;
        String roleArn = EnforcementFixtures.createRole(cleanup, baseUri.getPort(), account, "/", role, """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                  "Principal":{"Service":"scheduler.amazonaws.com"},"Action":"sts:AssumeRole"}]}""", """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:SendMessage","Resource":"*"}]}""");
        ObjectNode input = MAPPER.createObjectNode().put("QueueUrl", queueUrl).put("MessageBody", "secret-" + suffix)
                .put("DelaySeconds", 0);
        input.putObject("MessageAttributes").putObject("kind").put("DataType", "String").put("StringValue", "invoice");
        scheduleNow(account, "ct-schedu-" + suffix, UNIVERSAL_SEND_MESSAGE, roleArn, input.toString(), null);

        await().atMost(Duration.ofSeconds(40)).until(() -> !named(sqsRecords(account, logs), "SendMessage").isEmpty());
        JsonNode sent = only(sqsRecords(account, logs), "SendMessage");
        assertScheduleSession(sent, account, role, roleArn);
        JsonNode parameters = sent.path("requestParameters");
        assertThat(parameters.path("queueUrl").asString(), equalTo(queueUrl));
        assertThat(parameters.path("messageBody").asString(), equalTo(HIDDEN));
        assertThat(parameters.path("delaySeconds").asInt(-1), equalTo(0));
        assertThat(parameters.path("messageAttributes").toString(), equalTo("{}"));
        assertThat(sent.path("responseElements").path("messageId").asString(), not(emptyOrNullString()));
        assertThat(sent.path("resources").toString(), equalTo("""
                [{"accountId":"%s","type":"AWS::SQS::Queue","ARN":"%s"}]""".formatted(account, queueArn)));
    }

    /**
     * The record of a universal target's {@code SendMessage} holds the request Scheduler sent: a binary value its
     * {@code Input} gives as text is sent as the bytes of that text, base64-encoded as SQS's JSON protocol carries a
     * blob, and is recorded as an SDK client's {@code SendMessage} of the same bytes is.
     */
    @Test
    void aScheduleUniversalTargetSendMessageIsRecordedAsSent() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String name = "ct-schedb-" + suffix;
        String logs = "ct-sqsb-logs-" + suffix;
        String queueUrl = createQueue(account, name);
        startTrail(account, "ct-sqsb-" + suffix, logs, """
                [{"Name":"queue","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::SQS::Queue"]}]}]""");
        String role = "ct-schedb-role-" + suffix;
        String roleArn = schedulerRole(account, role);
        String trace = "trace-" + suffix;
        try (SqsClient client = AwsTestClients.create(SqsClient.builder(), account, Region.US_EAST_1)) {
            client.sendMessage(request -> request.queueUrl(queueUrl).messageBody("direct-" + suffix)
                    .messageSystemAttributesWithStrings(Map.of("AWSTraceHeader", MessageSystemAttributeValue.builder()
                            .dataType("Binary").binaryValue(SdkBytes.fromUtf8String(trace)).build())));
        }
        ObjectNode input = MAPPER.createObjectNode().put("QueueUrl", queueUrl).put("MessageBody", "secret-" + suffix);
        input.putObject("MessageSystemAttributes").putObject("AWSTraceHeader").put("DataType", "Binary")
                .put("BinaryValue", trace);
        scheduleNow(account, "ct-schedb-" + suffix, UNIVERSAL_SEND_MESSAGE, roleArn, input.toString(), null);

        await().atMost(Duration.ofSeconds(40)).until(() -> named(sqsRecords(account, logs), "SendMessage").size() == 2);
        List<JsonNode> sends = named(sqsRecords(account, logs), "SendMessage");
        JsonNode direct = sends.stream().filter(record -> record.path("userIdentity").path("type").asString()
                .equals("Root")).findFirst().orElseThrow();
        JsonNode scheduled = sends.stream().filter(record -> record != direct).findFirst().orElseThrow();
        assertScheduleSession(scheduled, account, role, roleArn);
        String encoded = Base64.getEncoder().encodeToString(trace.getBytes(StandardCharsets.UTF_8));
        assertThat(scheduled.path("requestParameters").path("messageSystemAttributes").toString(), equalTo("""
                {"AWSTraceHeader":{"dataType":"Binary","binaryValue":"%s"}}""".formatted(encoded)));
        assertThat(scheduled.path("requestParameters").path("messageSystemAttributes"),
                equalTo(direct.path("requestParameters").path("messageSystemAttributes")));
    }

    /**
     * A universal target's {@code SendMessage} SQS refuses is recorded as the schedule role session's failed call, as
     * a client's refused call is, and the delivery fails: "EventBridge Scheduler delivers a JSON payload containing
     * invocation details and any response received from the target" to the dead-letter queue, whose
     * {@code ERROR_CODE} "Contains the error code that EventBridge Scheduler receives from the target's service API"
     * and {@code ERROR_MESSAGE} its error message, as the guide's dead-letter event of a missing queue shows. A
     * missing queue is not a retryable error, so the event carries no {@code EXHAUSTED_RETRY_CONDITION}.
     */
    @Test
    void aScheduleUniversalTargetSendMessageSqsRefusesIsRecordedAsFailedAndDeadLettered() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-sqsf-logs-" + suffix;
        String dlqName = "ct-schedf-dlq-" + suffix;
        String dlqUrl = createQueue(account, dlqName);
        String missingUrl = dlqUrl.substring(0, dlqUrl.lastIndexOf('/') + 1) + "ct-schedf-missing-" + suffix;
        startTrail(account, "ct-sqsf-" + suffix, logs, """
                [{"Name":"queue","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::SQS::Queue"]}]}]""");
        String role = "ct-schedf-role-" + suffix;
        String roleArn = schedulerRole(account, role);
        AwsErrorDetails refusal;
        try (SqsClient client = AwsTestClients.create(SqsClient.builder(), account, Region.US_EAST_1)) {
            refusal = assertThrows(SqsException.class, () -> client.sendMessage(
                    request -> request.queueUrl(missingUrl).messageBody("direct-" + suffix))).awsErrorDetails();
        }
        String input = MAPPER.createObjectNode().put("QueueUrl", missingUrl).put("MessageBody", "secret-" + suffix)
                .toString();
        scheduleNow(account, "ct-schedf-" + suffix, UNIVERSAL_SEND_MESSAGE, roleArn, input,
                "arn:aws:sqs:" + REGION + ":" + account + ":" + dlqName);

        List<Message> dead;
        try (SqsClient client = AwsTestClients.create(SqsClient.builder(), account, Region.US_EAST_1)) {
            dead = await().atMost(Duration.ofSeconds(40)).until(() -> client.receiveMessage(request -> request
                    .queueUrl(dlqUrl).messageAttributeNames("All").waitTimeSeconds(1)).messages(), hasSize(1));
        }
        Map<String, MessageAttributeValue> attributes = dead.getFirst().messageAttributes();
        assertThat(attributes.get("ERROR_CODE").stringValue(), equalTo("AWS.SimpleQueueService.NonExistentQueue"));
        assertThat(attributes.get("ERROR_MESSAGE").stringValue(), equalTo(refusal.errorMessage()));
        assertThat(attributes.get("RETRY_ATTEMPTS").stringValue(), equalTo("0"));
        assertThat(attributes.get("TARGET_ARN").stringValue(), equalTo(UNIVERSAL_SEND_MESSAGE));
        assertThat(attributes.containsKey("EXHAUSTED_RETRY_CONDITION"), equalTo(false));
        assertThat(MAPPER.readTree(dead.getFirst().body()), equalTo(MAPPER.readTree(input)));

        await().atMost(Duration.ofSeconds(40)).until(() -> named(sqsRecords(account, logs), "SendMessage").size() == 2);
        List<JsonNode> sends = named(sqsRecords(account, logs), "SendMessage");
        JsonNode direct = sends.stream().filter(record -> record.path("userIdentity").path("type").asString()
                .equals("Root")).findFirst().orElseThrow();
        JsonNode scheduled = sends.stream().filter(record -> record != direct).findFirst().orElseThrow();
        assertScheduleSession(scheduled, account, role, roleArn);
        assertThat(scheduled.path("errorCode").asString(), not(emptyOrNullString()));
        assertThat(scheduled.path("errorCode"), equalTo(direct.path("errorCode")));
        assertThat(scheduled.path("errorMessage"), equalTo(direct.path("errorMessage")));
        assertThat(scheduled.path("requestParameters").toString(), equalTo("""
                {"queueUrl":"%s","messageBody":"%s"}""".formatted(missingUrl, HIDDEN)));
        assertThat(scheduled.path("responseElements").isNull(), equalTo(true));
    }

    /** A role EventBridge Scheduler may assume, allowed to send messages to every queue. */
    private String schedulerRole(String account, String role) {
        return EnforcementFixtures.createRole(cleanup, baseUri.getPort(), account, "/", role, """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                  "Principal":{"Service":"scheduler.amazonaws.com"},"Action":"sts:AssumeRole"}]}""", """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:SendMessage","Resource":"*"}]}""");
    }

    /**
     * Checks that {@code sent} is the call of a session of the schedule's role, as 2026 records of a schedule's
     * {@code SendMessage} write it: no {@code invokedBy}, and the source address, user agent and {@code tlsDetails}
     * of a client of SQS's Regional endpoint.
     */
    private static void assertScheduleSession(JsonNode sent, String account, String role, String roleArn) {
        JsonNode identity = sent.path("userIdentity");
        assertThat(sent.toString(), identity.path("type").asString(), equalTo("AssumedRole"));
        assertThat(identity.path("arn").asString(),
                matchesPattern("arn:aws:sts::" + account + ":assumed-role/" + role + "/[0-9a-f]{32}"));
        assertThat(identity.path("accessKeyId").asString(), matchesPattern("ASIA[A-Z0-9]{16}"));
        assertThat(identity.path("sessionContext").path("sessionIssuer").path("arn").asString(), equalTo(roleArn));
        assertThat(identity.has("invokedBy"), equalTo(false));
        assertThat(sent.path("sourceIPAddress").asString(), equalTo("192.0.2.10"));
        assertThat(sent.path("userAgent").asString(), equalTo("AmazonEventBridgeScheduler aws-sdk-java/2.50.3"));
        assertThat(sent.path("tlsDetails").toString(), equalTo("""
                {"tlsVersion":"TLSv1.3","cipherSuite":"TLS_AES_128_GCM_SHA256",\
                "clientProvidedHostHeader":"sqs.%s.amazonaws.com"}""".formatted(REGION)));
        assertThat(sent.path("eventCategory").asString(), equalTo("Data"));
        assertThat(sent.path("recipientAccountId").asString(), equalTo(account));
    }

    /**
     * Creates a schedule of {@code account} that fires now and calls {@code targetArn} with {@code input}, its failed
     * deliveries sent to the queue {@code deadLetterArn} when it is set.
     */
    private void scheduleNow(String account, String name, String targetArn, String roleArn, String input,
                             String deadLetterArn) {
        String at = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss").withZone(ZoneOffset.UTC)
                .format(Instant.now());
        ObjectNode body = MAPPER.createObjectNode().put("ScheduleExpression", "at(" + at + ")");
        body.putObject("FlexibleTimeWindow").put("Mode", "OFF");
        ObjectNode target = body.putObject("Target").put("Arn", targetArn).put("RoleArn", roleArn).put("Input", input);
        if (deadLetterArn != null) {
            target.putObject("DeadLetterConfig").put("Arn", deadLetterArn);
        }
        given().port(baseUri.getPort()).header("Authorization", auth(account, REGION, "scheduler"))
                .contentType("application/json").body(body.toString())
                .when().post("/schedules/" + name).then().statusCode(200);
        cleanup.register(() -> given().port(baseUri.getPort())
                .header("Authorization", auth(account, REGION, "scheduler"))
                .when().delete("/schedules/" + name));
    }

    private static String sessionName(JsonNode record) {
        String arn = record.path("userIdentity").path("arn").asString();
        return arn.substring(arn.lastIndexOf('/') + 1);
    }

    @Test
    void aCallIamEnforcementRefusesIsRecordedWithoutItsParameters() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String name = "ct-refused-" + suffix;
        String logs = "ct-sqsr-logs-" + suffix;
        String queueUrl = createQueue(account, name);
        String queueArn = "arn:aws:sqs:" + REGION + ":" + account + ":" + name;
        startTrail(account, "ct-sqsr-" + suffix, logs, """
                [{"Name":"queue","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::SQS::Queue"]}]}]""");
        String user = "ct-sqsr-user-" + suffix;
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);

        String answer = sqs(credentials.accessKeyId(), "SendMessage", """
                {"QueueUrl": "%s", "MessageBody": "secret-%s"}""".formatted(queueUrl, suffix))
                .statusCode(400).extract().path("message");

        // Records of data calls IAM refused, as of SQS's own refused management calls, carry AccessDenied, the
        // refusal's message and "requestParameters": null, and name the resource the call was refused on.
        JsonNode refused = only(sqsRecords(account, logs), "SendMessage");
        assertThat(refused.path("eventCategory").asString(), equalTo("Data"));
        assertThat(refused.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refused.path("errorMessage").asString(), equalTo(answer));
        assertThat(refused.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(refused.path("readOnly").asBoolean(), equalTo(false));
        assertThat(refused.path("requestParameters").isNull(), equalTo(true));
        assertThat(refused.path("responseElements").isNull(), equalTo(true));
        assertThat(refused.path("resources").toString(), equalTo("""
                [{"accountId":"%s","type":"AWS::SQS::Queue","ARN":"%s"}]""".formatted(account, queueArn)));
    }

    @Test
    void selectorsFilterByReadOnlyAndEventName() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-sqsf-logs-" + suffix;
        String queueUrl = createQueue(account, "ct-filter-" + suffix);
        startTrail(account, "ct-sqsf-" + suffix, logs, """
                [{"Name":"writes","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::SQS::Queue"]},
                  {"Field":"readOnly","Equals":["false"]},
                  {"Field":"eventName","NotEquals":["DeleteMessage"]}]}]""");

        sqs(account, "SendMessage", "{\"QueueUrl\": \"" + queueUrl + "\", \"MessageBody\": \"m\"}").statusCode(200);
        String receipt = sqs(account, "ReceiveMessage", "{\"QueueUrl\": \"" + queueUrl + "\"}").statusCode(200)
                .extract().path("Messages[0].ReceiptHandle");
        sqs(account, "DeleteMessage", "{\"QueueUrl\": \"" + queueUrl + "\", \"ReceiptHandle\": \"" + receipt + "\"}")
                .statusCode(200);

        assertThat(sqsRecords(account, logs).stream().map(r -> r.path("eventName").asString()).toList(),
                containsInAnyOrder("SendMessage"));
    }

    @Test
    void listQueuesNamesEveryQueueOfTheAccount() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-sqsl-logs-" + suffix;
        createQueue(account, "ct-list-" + suffix);
        startTrail(account, "ct-sqsl-" + suffix, logs, """
                [{"Name":"queues","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::SQS::Queue"]}]}]""");

        sqs(account, "ListQueues", "{\"QueueNamePrefix\": \"ct-list-" + suffix + "\"}").statusCode(200);

        // "The ListQueues operation is a unique case ... the ARN field doesn't include a queue name and uses a
        // wildcard (*) instead."
        JsonNode listed = only(sqsRecords(account, logs), "ListQueues");
        assertThat(listed.path("readOnly").asBoolean(), equalTo(true));
        assertThat(listed.path("resources").toString(), equalTo("""
                [{"accountId":"%s","type":"AWS::SQS::Queue","ARN":"arn:aws:sqs:%s:%s:*"}]"""
                .formatted(account, REGION, account)));
    }

    @Test
    void dataEventsNeedASelectorAndStayOutOfTheEventHistory() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-sqsn-logs-" + suffix;
        String queueUrl = createQueue(account, "ct-none-" + suffix);
        startTrail(account, "ct-sqsn-" + suffix, logs, null);

        sqs(account, "SendMessage", "{\"QueueUrl\": \"" + queueUrl + "\", \"MessageBody\": \"m\"}").statusCode(200);

        assertThat(named(sqsRecords(account, logs), "SendMessage"), hasSize(0));
        // "The CloudTrail Event history doesn't record data events."
        assertThat(CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), "LookupEvents", """
                {"LookupAttributes":[{"AttributeKey":"EventName","AttributeValue":"SendMessage"}]}""")
                .then().statusCode(200).extract().jsonPath().getList("Events"), hasSize(0));
    }

    /** An account of its own, so that this test reads only its own records. */
    private static String account() {
        return "6614" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private String createQueue(String account, String name) {
        String queueUrl = sqs(account, "CreateQueue", "{\"QueueName\": \"" + name + "\"}").statusCode(200)
                .extract().path("QueueUrl");
        cleanup.register(() -> sqs(account, "DeleteQueue", "{\"QueueUrl\": \"" + queueUrl + "\"}"));
        return queueUrl;
    }

    private void startTrail(String account, String trail, String bucket, String advancedSelectors) {
        given().port(baseUri.getPort()).header("Authorization", auth(account, "s3"))
                .when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth(account, "s3"), bucket));
        cloudTrail(account, "CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + bucket + "\"}");
        cleanup.register(() -> cloudTrail(account, "DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        if (advancedSelectors != null) {
            cloudTrail(account, "PutEventSelectors", "{\"TrailName\":\"" + trail + "\",\"AdvancedEventSelectors\":"
                    + advancedSelectors + "}");
        }
        cloudTrail(account, "StartLogging", "{\"Name\":\"" + trail + "\"}");
    }

    private static void cloudTrail(String account, String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), action, body).then().statusCode(200);
    }

    private ValidatableResponse events(String account, String action, String body) {
        return given().port(baseUri.getPort())
                .header("Authorization", auth(account, REGION, "events"))
                .header("X-Amz-Target", "AWSEvents." + action)
                .contentType("application/x-amz-json-1.1")
                .body(body)
                .when().post("/")
                .then().statusCode(200);
    }

    private ValidatableResponse sqs(String accessKeyId, String action, String body) {
        return given().port(baseUri.getPort())
                .header("Authorization", auth(accessKeyId, REGION, "sqs"))
                .header("X-Amz-Target", "AmazonSQS." + action)
                .contentType("application/x-amz-json-1.0")
                .body(body)
                .when().post("/")
                .then();
    }

    /** The SQS records of {@code account}, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> sqsRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> "sqs.amazonaws.com".equals(record.path("eventSource").asString()))
                .toList();
    }

    private static List<JsonNode> named(List<JsonNode> records, String eventName) {
        return records.stream().filter(record -> eventName.equals(record.path("eventName").asString())).toList();
    }

    private static JsonNode only(List<JsonNode> records, String eventName) {
        List<JsonNode> found = named(records, eventName);
        assertThat(eventName + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}
