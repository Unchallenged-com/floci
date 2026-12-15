package io.floci.aws.services.pipes;

import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.ValidatableResponse;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.awaitility.Awaitility.await;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;

/**
 * A pipe from an SQS queue to an SQS queue makes its calls with sessions of its role, recorded as 2026 records of
 * such a pipe write them. Its poller, under the session {@code poller-platform-customer-role-session}, probes the
 * source when the pipe is created, updated, started and stopped (an {@code AssumeRole} of 900 seconds, a
 * {@code ReceiveMessage} with {@code maxNumberOfMessages} -1, a {@code DeleteMessage} of {@code DummyReceiptHandle}
 * and a {@code GetQueueAttributes} of {@code DummyAttributeName}, both refused), and while the pipe runs, five pollers
 * each assume the role for an hour, read the queue's attributes and long-poll it for 20 seconds, deleting what they
 * dispose of with {@code DeleteMessageBatch}. The target gets each event in a {@code SendMessageBatch} of one entry,
 * under a session of 32 hexadecimal digits that is the pipe's. Every call is invoked by {@code pipes.amazonaws.com},
 * which is also its source address and user agent, with no {@code tlsDetails}.
 */
@QuarkusTest
class PipesRoleSessionsIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String PIPES = "pipes.amazonaws.com";
    private static final String POLLER_SESSION = "poller-platform-customer-role-session";
    private static final String HIDDEN = "HIDDEN_DUE_TO_SECURITY_REASONS";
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
    void aPipeRecordsItsPollerAndTargetCallsAsSessionsOfItsRole() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-pipes-logs-" + suffix;
        String sourceName = "pipe-src-" + suffix;
        String targetName = "pipe-tgt-" + suffix;
        String sourceUrl = createQueue(account, sourceName);
        String targetUrl = createQueue(account, targetName);
        String sourceArn = "arn:aws:sqs:" + REGION + ":" + account + ":" + sourceName;
        String targetArn = "arn:aws:sqs:" + REGION + ":" + account + ":" + targetName;
        startTrail(account, "ct-pipes-" + suffix, logs);
        String role = "pipe-role-" + suffix;
        String roleArn = EnforcementFixtures.createRole(cleanup, baseUri.getPort(), account, "/", role, """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                  "Principal":{"Service":"%s"},"Action":"sts:AssumeRole"}]}""".formatted(PIPES), """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:*","Resource":"*"}]}""");
        String pipe = "pipe-" + suffix;

        pipes(account, "POST", "/v1/pipes/" + pipe, """
                {"Source":"%s","Target":"%s","RoleArn":"%s","DesiredState":"STOPPED",
                 "SourceParameters":{"SqsQueueParameters":{"BatchSize":1},
                   "FilterCriteria":{"Filters":[{"Pattern":"{\\"body\\":{\\"keep\\":[true]}}"}]}},
                 "TargetParameters":{"InputTemplate":"{\\"marker\\":<$.body.marker>}"}}"""
                .formatted(sourceArn, targetArn, roleArn));
        cleanup.register(() -> given().port(baseUri.getPort()).header("Authorization", auth(account, REGION, "pipes"))
                .when().delete("/v1/pipes/" + pipe));
        pipes(account, "PUT", "/v1/pipes/" + pipe, """
                {"RoleArn":"%s","Description":"updated","DesiredState":"STOPPED"}""".formatted(roleArn));
        String dropped = send(account, sourceUrl, "{\"marker\":\"dropped\",\"keep\":false}");
        String kept = send(account, sourceUrl, "{\"marker\":\"kept\",\"keep\":true}");
        String keptAgain = send(account, sourceUrl, "{\"marker\":\"kept-again\",\"keep\":true}");
        pipes(account, "POST", "/v1/pipes/" + pipe + "/start", "");

        await().atMost(Duration.ofSeconds(30)).until(() -> named(sqsRecords(account, logs), "SendMessageBatch")
                .size() == 2 && named(sqsRecords(account, logs), "DeleteMessageBatch").size() == 3);
        pipes(account, "POST", "/v1/pipes/" + pipe + "/stop", "");
        // The stop's probes, and the long polls the stop ends, each recorded as it ends.
        await().atMost(Duration.ofSeconds(30)).until(() -> probes(sqsRecords(account, logs), "DeleteMessage") == 4
                && named(sqsRecords(account, logs), "ReceiveMessage").size() >= 4 + 5);
        List<JsonNode> records = sqsRecords(account, logs);

        // Every call is the call of a session of the pipe's role, invoked by Pipes.
        for (JsonNode record : records) {
            if (record.path("userIdentity").path("type").asString().equals("AssumedRole")) {
                assertInvoked(record, account, role, roleArn);
            }
        }

        // The probe sets, at create, update, start and stop, each under a poller session of 900 seconds.
        List<JsonNode> probeReceives = named(records, "ReceiveMessage").stream()
                .filter(r -> r.path("requestParameters").path("maxNumberOfMessages").asInt() == -1).toList();
        assertThat(probeReceives, hasSize(4));
        for (JsonNode receive : probeReceives) {
            assertThat(sessionName(receive), equalTo(POLLER_SESSION));
            assertThat(receive.path("requestParameters"), equalTo(MAPPER.readTree("""
                    {"queueUrl":"%s","maxNumberOfMessages":-1}""".formatted(sourceUrl))));
            assertThat(receive.has("errorCode"), equalTo(false));
            assertThat(receive.path("responseElements").isNull(), equalTo(true));
            assertSourceQueue(receive, account, sourceArn);
        }
        List<JsonNode> probeDeletes = named(records, "DeleteMessage");
        assertThat(probeDeletes, hasSize(4));
        for (JsonNode delete : probeDeletes) {
            assertThat(sessionName(delete), equalTo(POLLER_SESSION));
            assertThat(delete.path("requestParameters"), equalTo(MAPPER.readTree("""
                    {"queueUrl":"%s","receiptHandle":"DummyReceiptHandle"}""".formatted(sourceUrl))));
            assertThat(delete.path("errorCode").asString(), equalTo("ReceiptHandleIsInvalid"));
            assertThat(delete.path("errorMessage").asString(), not(equalTo("")));
            assertThat(delete.path("readOnly").asBoolean(true), equalTo(false));
            assertSourceQueue(delete, account, sourceArn);
        }
        List<JsonNode> probeAttributes = named(records, "GetQueueAttributes").stream()
                .filter(r -> r.has("errorCode")).toList();
        assertThat(probeAttributes, hasSize(4));
        for (JsonNode attributes : probeAttributes) {
            assertThat(sessionName(attributes), equalTo(POLLER_SESSION));
            assertThat(attributes.path("requestParameters"), equalTo(MAPPER.readTree("""
                    {"queueUrl":"%s","attributeNames":["DummyAttributeName"]}""".formatted(sourceUrl))));
            assertThat(attributes.path("errorCode").asString(), equalTo("InvalidAttributeName"));
            assertThat(attributes.path("errorMessage").asString(), equalTo("Unknown Attribute DummyAttributeName."));
            assertSourceQueue(attributes, account, sourceArn);
        }

        // Five pollers, each reading the queue's attributes as it starts, then long-polling it.
        List<JsonNode> pollerAttributes = named(records, "GetQueueAttributes").stream()
                .filter(r -> !r.has("errorCode")).toList();
        assertThat(pollerAttributes, hasSize(5));
        for (JsonNode attributes : pollerAttributes) {
            assertThat(sessionName(attributes), equalTo(POLLER_SESSION));
            assertThat(attributes.path("requestParameters"), equalTo(MAPPER.readTree("""
                    {"queueUrl":"%s","attributeNames":["VisibilityTimeout","CreatedTimestamp",\
                    "ApproximateNumberOfMessages"]}""".formatted(sourceUrl))));
            assertThat(attributes.path("responseElements").isNull(), equalTo(true));
        }
        List<JsonNode> polls = named(records, "ReceiveMessage").stream()
                .filter(r -> r.path("requestParameters").path("maxNumberOfMessages").asInt() != -1).toList();
        assertThat(polls.size(), greaterThanOrEqualTo(5));
        for (JsonNode poll : polls) {
            assertThat(sessionName(poll), equalTo(POLLER_SESSION));
            assertThat(poll.path("requestParameters"), equalTo(MAPPER.readTree("""
                    {"queueUrl":"%s","attributeNames":["All"],"messageAttributeNames":["%s"],
                     "maxNumberOfMessages":1,"waitTimeSeconds":20}""".formatted(sourceUrl, HIDDEN))));
            assertThat(poll.has("errorCode"), equalTo(false));
        }

        // Each message the poller disposed of, delivered or filtered out, is deleted by a DeleteMessageBatch
        // whose entry is named by the message's id.
        List<JsonNode> deletes = named(records, "DeleteMessageBatch");
        List<String> deleted = new ArrayList<>();
        for (JsonNode delete : deletes) {
            assertThat(sessionName(delete), equalTo(POLLER_SESSION));
            JsonNode entries = delete.path("requestParameters").path("entries");
            assertThat(entries.size(), equalTo(1));
            String id = entries.get(0).path("id").asString();
            deleted.add(id);
            assertThat(entries.get(0).path("receiptHandle").asString(), not(equalTo("")));
            assertThat(delete.path("requestParameters").path("queueUrl").asString(), equalTo(sourceUrl));
            assertThat(delete.path("responseElements"), equalTo(MAPPER.readTree(
                    "{\"successful\":[{\"id\":\"" + id + "\"}]}")));
            assertSourceQueue(delete, account, sourceArn);
        }
        assertThat(deleted, containsInAnyOrder(dropped, kept, keptAgain));

        // The target gets each kept event in a SendMessageBatch of one entry, named by the source message's id
        // and "-0", under the pipe's own session name, assumed afresh for each delivery.
        List<JsonNode> sends = named(records, "SendMessageBatch");
        assertThat(sends, hasSize(2));
        List<String> sent = new ArrayList<>();
        for (JsonNode send : sends) {
            assertThat(sessionName(send), matchesPattern("[0-9a-f]{32}"));
            JsonNode entries = send.path("requestParameters").path("entries");
            assertThat(send.path("requestParameters").path("queueUrl").asString(), equalTo(targetUrl));
            assertThat(entries.size(), equalTo(1));
            String id = entries.get(0).path("id").asString();
            sent.add(id);
            assertThat(entries.get(0), equalTo(MAPPER.readTree(
                    "{\"id\":\"" + id + "\",\"messageBody\":\"" + HIDDEN + "\"}")));
            JsonNode successful = send.path("responseElements").path("successful");
            assertThat(successful.size(), equalTo(1));
            assertThat(successful.get(0).path("id").asString(), equalTo(id));
            assertThat(successful.get(0).path("messageId").asString(), matchesPattern("[0-9a-f-]{36}"));
            assertThat(successful.get(0).path("mD5OfMessageBody").asString(), matchesPattern("[0-9a-f]{32}"));
            assertThat(send.path("readOnly").asBoolean(true), equalTo(false));
            assertThat(send.path("resources"), equalTo(MAPPER.readTree("""
                    [{"accountId":"%s","type":"AWS::SQS::Queue","ARN":"%s"}]""".formatted(account, targetArn))));
        }
        assertThat(sent, containsInAnyOrder(kept + "-0", keptAgain + "-0"));
        assertThat(sessionName(sends.get(1)), equalTo(sessionName(sends.get(0))));
        assertThat(sends.get(1).path("userIdentity").path("accessKeyId"),
                not(equalTo(sends.get(0).path("userIdentity").path("accessKeyId"))));
        String targetSession = sessionName(sends.get(0));

        // The AssumeRoles that open them: 900 seconds for each probe set, an hour for each poller and each
        // delivery, as Pipes makes them in its own name.
        List<JsonNode> assumptions = assumeRoles(account);
        List<JsonNode> probeSessions = assumptions.stream()
                .filter(r -> r.path("requestParameters").path("durationSeconds").asInt() == 900).toList();
        List<JsonNode> pollerSessions = assumptions.stream()
                .filter(r -> r.path("requestParameters").path("durationSeconds").asInt() == 3600
                        && POLLER_SESSION.equals(r.path("requestParameters").path("roleSessionName").asString()))
                .toList();
        List<JsonNode> targetSessions = assumptions.stream()
                .filter(r -> targetSession.equals(r.path("requestParameters").path("roleSessionName").asString()))
                .toList();
        assertThat(probeSessions, hasSize(4));
        assertThat(pollerSessions, hasSize(5));
        assertThat(targetSessions, hasSize(2));
        assertThat(assumptions, hasSize(11));
        for (JsonNode probe : probeSessions) {
            assertAssumeRole(probe, account, roleArn, POLLER_SESSION, 900);
        }
        for (JsonNode poller : pollerSessions) {
            assertAssumeRole(poller, account, roleArn, POLLER_SESSION, 3600);
        }
        for (JsonNode target : targetSessions) {
            assertAssumeRole(target, account, roleArn, targetSession, 3600);
        }
        Set<String> keys = assumptions.stream()
                .map(r -> r.path("responseElements").path("credentials").path("accessKeyId").asString())
                .collect(Collectors.toSet());
        for (JsonNode record : records) {
            if (record.path("userIdentity").path("type").asString().equals("AssumedRole")) {
                assertThat(keys.contains(record.path("userIdentity").path("accessKeyId").asString()), equalTo(true));
            }
        }
    }

    /** A pipe whose role IAM does not hold delivers as before, and no call of it is recorded. */
    @Test
    void aPipeWhoseRoleIamDoesNotHoldDeliversUnrecorded() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-pipesn-logs-" + suffix;
        String sourceName = "pipe-src-" + suffix;
        String targetName = "pipe-tgt-" + suffix;
        String sourceUrl = createQueue(account, sourceName);
        String targetUrl = createQueue(account, targetName);
        startTrail(account, "ct-pipesn-" + suffix, logs);
        String pipe = "pipe-none-" + suffix;
        pipes(account, "POST", "/v1/pipes/" + pipe, """
                {"Source":"arn:aws:sqs:%s:%s:%s","Target":"arn:aws:sqs:%s:%s:%s",
                 "RoleArn":"arn:aws:iam::%s:role/absent-%s"}"""
                .formatted(REGION, account, sourceName, REGION, account, targetName, account, suffix));
        cleanup.register(() -> given().port(baseUri.getPort()).header("Authorization", auth(account, REGION, "pipes"))
                .when().delete("/v1/pipes/" + pipe));
        send(account, sourceUrl, "{\"marker\":\"unrecorded\"}");

        await().atMost(Duration.ofSeconds(30)).until(() -> sqs(account, "ReceiveMessage", """
                {"QueueUrl":"%s","WaitTimeSeconds":1}""".formatted(targetUrl)).statusCode(200)
                .extract().path("Messages") != null);
        List<JsonNode> pipeCalls = sqsRecords(account, logs).stream()
                .filter(r -> r.path("userIdentity").path("type").asString().equals("AssumedRole")).toList();
        assertThat(pipeCalls, empty());
        assertThat(assumeRoles(account), empty());
    }

    private static void assertInvoked(JsonNode record, String account, String role, String roleArn) {
        JsonNode identity = record.path("userIdentity");
        assertThat(identity.path("arn").asString(), matchesPattern(
                "arn:aws:sts::" + account + ":assumed-role/" + role + "/(" + POLLER_SESSION + "|[0-9a-f]{32})"));
        JsonNode issuer = identity.path("sessionContext").path("sessionIssuer");
        assertThat(issuer.path("type").asString(), equalTo("Role"));
        assertThat(issuer.path("arn").asString(), equalTo(roleArn));
        assertThat(issuer.path("userName").asString(), equalTo(role));
        assertThat(identity.path("principalId").asString(),
                equalTo(issuer.path("principalId").asString() + ":" + sessionName(record)));
        assertThat(identity.path("accountId").asString(), equalTo(account));
        assertThat(identity.path("accessKeyId").asString(), matchesPattern("ASIA[A-Z0-9]{16}"));
        assertThat(identity.path("sessionContext").path("attributes").path("mfaAuthenticated").asString(),
                equalTo("false"));
        assertThat(identity.path("invokedBy").asString(), equalTo(PIPES));
        assertThat(record.path("sourceIPAddress").asString(), equalTo(PIPES));
        assertThat(record.path("userAgent").asString(), equalTo(PIPES));
        assertThat(record.has("tlsDetails"), equalTo(false));
        assertThat(record.has("additionalEventData"), equalTo(false));
        assertThat(record.path("eventCategory").asString(), equalTo("Data"));
        assertThat(record.path("managementEvent").asBoolean(true), equalTo(false));
        assertThat(record.path("eventType").asString(), equalTo("AwsApiCall"));
        assertThat(record.path("awsRegion").asString(), equalTo(REGION));
        assertThat(record.path("recipientAccountId").asString(), equalTo(account));
    }

    private static void assertSourceQueue(JsonNode record, String account, String sourceArn) throws Exception {
        assertThat(record.path("resources"), equalTo(MAPPER.readTree("""
                [{"accountId":"%s","type":"AWS::SQS::Queue","ARN":"%s"}]""".formatted(account, sourceArn))));
    }

    private static void assertAssumeRole(JsonNode record, String account, String roleArn, String sessionName,
                                         int durationSeconds) throws Exception {
        assertThat(record.path("userIdentity"), equalTo(MAPPER.readTree(
                "{\"type\":\"AWSService\",\"invokedBy\":\"" + PIPES + "\"}")));
        assertThat(record.path("eventSource").asString(), equalTo("sts.amazonaws.com"));
        assertThat(record.path("sourceIPAddress").asString(), equalTo(PIPES));
        assertThat(record.path("userAgent").asString(), equalTo(PIPES));
        assertThat(record.path("requestParameters"), equalTo(MAPPER.readTree("""
                {"roleArn":"%s","roleSessionName":"%s","durationSeconds":%d}"""
                .formatted(roleArn, sessionName, durationSeconds))));
        JsonNode credentials = record.path("responseElements").path("credentials");
        long lifetime = Duration.between(Instant.parse(record.path("eventTime").asString()),
                Instant.parse(credentials.path("expiration").asString())).toSeconds();
        assertThat(lifetime >= durationSeconds - 1 && lifetime <= durationSeconds + 1, equalTo(true));
        assertThat(record.path("responseElements").path("assumedRoleUser").path("arn").asString(), matchesPattern(
                "arn:aws:sts::" + account + ":assumed-role/[^/]+/" + sessionName));
        assertThat(record.path("resources"), equalTo(MAPPER.readTree("""
                [{"accountId":"%s","type":"AWS::IAM::Role","ARN":"%s"}]""".formatted(account, roleArn))));
        assertThat(record.path("readOnly").asBoolean(false), equalTo(true));
        assertThat(record.path("managementEvent").asBoolean(false), equalTo(true));
        assertThat(record.path("sharedEventID").asString(), matchesPattern("[0-9a-f-]{36}"));
        assertThat(record.has("tlsDetails"), equalTo(false));
    }

    private static String sessionName(JsonNode record) {
        String arn = record.path("userIdentity").path("arn").asString();
        return arn.substring(arn.lastIndexOf('/') + 1);
    }

    /** How many records of the probe call {@code eventName} {@code records} hold. */
    private static long probes(List<JsonNode> records, String eventName) {
        return named(records, eventName).size();
    }

    /** The AssumeRole records of {@code account}'s event history. */
    private static List<JsonNode> assumeRoles(String account) throws IOException {
        List<String> history = CloudTrailRequests.invokeCloudTrail(auth(account, REGION, "cloudtrail"),
                "LookupEvents", "{\"LookupAttributes\":[{\"AttributeKey\":\"EventName\","
                        + "\"AttributeValue\":\"AssumeRole\"}]}")
                .then().statusCode(200).extract().jsonPath().getList("Events.CloudTrailEvent", String.class);
        List<JsonNode> records = new ArrayList<>();
        for (String event : history) {
            records.addFirst(MAPPER.readTree(event));
        }
        return records;
    }

    /** An account of its own, so that each test reads only its own records. */
    private static String account() {
        return "6615" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private String createQueue(String account, String name) {
        String queueUrl = sqs(account, "CreateQueue", "{\"QueueName\": \"" + name + "\"}").statusCode(200)
                .extract().path("QueueUrl");
        cleanup.register(() -> sqs(account, "DeleteQueue", "{\"QueueUrl\": \"" + queueUrl + "\"}"));
        return queueUrl;
    }

    private static String send(String account, String queueUrl, String body) {
        return sqs(account, "SendMessage", MAPPER.createObjectNode().put("QueueUrl", queueUrl)
                .put("MessageBody", body).toString()).statusCode(200).extract().path("MessageId");
    }

    /** A trail of {@code account} logging every SQS data event to {@code bucket}. */
    private void startTrail(String account, String trail, String bucket) {
        given().port(baseUri.getPort()).header("Authorization", auth(account, "s3"))
                .when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth(account, "s3"), bucket));
        cloudTrail(account, "CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + bucket + "\"}");
        cleanup.register(() -> cloudTrail(account, "DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        cloudTrail(account, "PutEventSelectors", "{\"TrailName\":\"" + trail + "\",\"AdvancedEventSelectors\":"
                + "[{\"Name\":\"queues\",\"FieldSelectors\":[{\"Field\":\"eventCategory\",\"Equals\":[\"Data\"]},"
                + "{\"Field\":\"resources.type\",\"Equals\":[\"AWS::SQS::Queue\"]}]}]}");
        cloudTrail(account, "StartLogging", "{\"Name\":\"" + trail + "\"}");
    }

    private static void cloudTrail(String account, String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), action, body).then().statusCode(200);
    }

    private static void pipes(String account, String method, String path, String body) {
        given().port(baseUri.getPort()).header("Authorization", auth(account, REGION, "pipes"))
                .contentType("application/json").body(body)
                .when().request(method, path).then().statusCode(200);
    }

    private static ValidatableResponse sqs(String account, String action, String body) {
        return given().port(baseUri.getPort())
                .header("Authorization", auth(account, REGION, "sqs"))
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
}
