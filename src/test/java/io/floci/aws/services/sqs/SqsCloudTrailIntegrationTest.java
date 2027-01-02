package io.floci.aws.services.sqs;

import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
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
import io.restassured.path.json.JsonPath;
import io.restassured.response.ValidatableResponse;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;

/**
 * SQS's control plane calls reach a trail's log files as CloudTrail management events, whether SQS
 * ran them, refused them, or IAM enforcement refused them first; its data plane calls do not.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class SqsCloudTrailIntegrationTest {

    private static final String ACCOUNT = "661100000460";
    private static final String REGION = "us-east-1";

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
    void controlPlaneCallsAreRecordedAsManagementEvents() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String name = "ct-queue-" + suffix;
        String logs = "ct-sqs-logs-" + suffix;
        startTrail("ct-sqs-" + suffix, logs);

        String queueUrl = sqs(ACCOUNT, "CreateQueue", """
                {"QueueName": "%s", "Attributes": {"VisibilityTimeout": "45"}, "tags": {"Team": "ops"}}"""
                .formatted(name)).statusCode(200).extract().path("QueueUrl");
        cleanup.register(() -> sqs(ACCOUNT, "DeleteQueue", "{\"QueueUrl\": \"" + queueUrl + "\"}"));
        sqs(ACCOUNT, "SetQueueAttributes", """
                {"QueueUrl": "%s", "Attributes": {"Policy": "{\\"Version\\":\\"2012-10-17\\",\\"Statement\\":[]}"}}"""
                .formatted(queueUrl)).statusCode(200);
        sqs(ACCOUNT, "TagQueue", "{\"QueueUrl\": \"" + queueUrl + "\", \"Tags\": {\"Env\": \"" + suffix + "\"}}")
                .statusCode(200);
        sqs(ACCOUNT, "SendMessage", "{\"QueueUrl\": \"" + queueUrl + "\", \"MessageBody\": \"m-" + suffix + "\"}")
                .statusCode(200);
        sqs(ACCOUNT, "GetQueueAttributes", "{\"QueueUrl\": \"" + queueUrl + "\", \"AttributeNames\": [\"All\"]}")
                .statusCode(200);
        sqs(ACCOUNT, "ListMessageMoveTasks", "{\"SourceArn\": \"arn:aws:sqs:" + REGION + ":" + ACCOUNT + ":"
                + name + "\"}");
        sqs(ACCOUNT, "PurgeQueue", "{\"QueueUrl\": \"" + queueUrl + "\"}").statusCode(200);
        sqs(ACCOUNT, "DeleteQueue", "{\"QueueUrl\": \"" + queueUrl + "-missing\"}").statusCode(400);
        sqs(ACCOUNT, "DeleteQueue", "{\"QueueUrl\": \"" + queueUrl + "\"}").statusCode(200);

        List<JsonNode> records = sqsRecords(logs, suffix);

        JsonNode created = only(records, "CreateQueue", ACCOUNT);
        assertThat(created.path("eventSource").asString(), equalTo("sqs.amazonaws.com"));
        assertThat(created.path("eventCategory").asString(), equalTo("Management"));
        assertThat(created.path("managementEvent").asBoolean(), equalTo(true));
        assertThat(created.path("readOnly").asBoolean(), equalTo(false));
        assertThat(created.path("awsRegion").asString(), equalTo(REGION));
        assertThat(created.path("recipientAccountId").asString(), equalTo(ACCOUNT));
        assertThat(created.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(created.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(created.path("requestParameters").path("queueName").asString(), equalTo(name));
        assertThat(created.path("requestParameters").path("attributes").path("VisibilityTimeout").asString(),
                equalTo("45"));
        assertThat(created.path("requestParameters").path("tags").path("Team").asString(), equalTo("ops"));
        assertThat(created.path("responseElements").path("queueUrl").asString(), equalTo(queueUrl));
        // As a 2025 CreateQueue record names the queue it created, in this key order.
        assertThat(created.path("resources").toString(), equalTo("""
                [{"accountId":"%s","type":"AWS::SQS::Queue","ARN":"arn:aws:sqs:%s:%s:%s"}]"""
                .formatted(ACCOUNT, REGION, ACCOUNT, name)));

        JsonNode policy = only(records, "SetQueueAttributes", ACCOUNT);
        assertThat(policy.path("requestParameters").path("queueUrl").asString(), equalTo(queueUrl));
        assertThat(policy.path("requestParameters").path("attributes").path("Policy").asString(),
                matchesPattern("\\{\"Version\":\"2012-10-17\".*"));
        assertThat(policy.path("responseElements").isNull(), equalTo(true));
        assertThat(policy.has("resources"), equalTo(false));

        assertThat(only(records, "TagQueue", ACCOUNT).path("requestParameters").path("tags").path("Env").asString(),
                equalTo(suffix));
        assertThat(only(records, "PurgeQueue", ACCOUNT).path("readOnly").asBoolean(), equalTo(false));

        JsonNode listed = only(records, "ListMessageMoveTasks", ACCOUNT);
        assertThat(listed.path("readOnly").asBoolean(), equalTo(true));
        assertThat(listed.path("responseElements").isNull(), equalTo(true));

        List<JsonNode> deletes = records.stream().filter(r -> "DeleteQueue".equals(r.path("eventName").asString()))
                .toList();
        assertThat(deletes, hasSize(2));
        JsonNode missing = deletes.stream().filter(r -> r.has("errorCode")).findFirst().orElseThrow();
        assertThat(missing.path("errorCode").asString(), equalTo("QueueDoesNotExist"));
        assertThat(missing.has("resources"), equalTo(false));
        assertThat(missing.path("errorMessage").asString(), not(emptyOrNullString()));
        assertThat(missing.path("responseElements").isNull(), equalTo(true));

        assertThat(records.stream().filter(r -> "SendMessage".equals(r.path("eventName").asString())
                || "GetQueueAttributes".equals(r.path("eventName").asString())).toList(), hasSize(0));
    }

    @Test
    void aCallIamEnforcementRefusesIsRecordedWithoutItsParameters() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-sqs-logs-" + suffix;
        startTrail("ct-sqs-" + suffix, logs);
        String user = "ct-user-" + suffix;
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(ACCOUNT, "iam"), user);

        JsonPath answer = sqs(credentials.accessKeyId(), "CreateQueue",
                "{\"QueueName\": \"ct-refused-" + suffix + "\"}").statusCode(400).extract().jsonPath();

        // AWS records a refusal as AccessDenied, with the message the refusal answered with.
        JsonNode refused = only(sqsRecords(logs, suffix), "CreateQueue", credentials.accessKeyId());
        assertThat(refused.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refused.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(refused.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(refused.path("errorMessage").asString(), equalTo(answer.getString("message")));
        assertThat(refused.path("errorMessage").asString(), containsString("sqs:CreateQueue"));
        assertThat(refused.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(refused.path("requestParameters").isNull(), equalTo(true));
        assertThat(refused.path("responseElements").isNull(), equalTo(true));
        assertThat(refused.has("resources"), equalTo(false));
    }

    @Test
    void aQueryProtocolCallIsNotRecorded() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-sqs-logs-" + suffix;
        startTrail("ct-sqs-" + suffix, logs);
        String queueUrl = given().port(baseUri.getPort()).header("Authorization", auth(ACCOUNT, "sqs"))
                .contentType("application/x-www-form-urlencoded")
                .formParam("Action", "CreateQueue").formParam("Version", "2012-11-05")
                .formParam("QueueName", "ct-query-" + suffix)
                .when().post("/").then().statusCode(200)
                .extract().xmlPath().getString("CreateQueueResponse.CreateQueueResult.QueueUrl");
        cleanup.register(() -> sqs(ACCOUNT, "DeleteQueue", "{\"QueueUrl\": \"" + queueUrl + "\"}"));

        assertThat(sqsRecords(logs, suffix), hasSize(0));
    }

    private void startTrail(String trail, String bucket) {
        given().port(baseUri.getPort()).header("Authorization", auth(ACCOUNT, "s3"))
                .when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth(ACCOUNT, "s3"), bucket));
        cloudTrail("CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + bucket + "\"}");
        cleanup.register(() -> cloudTrail("DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        cloudTrail("StartLogging", "{\"Name\":\"" + trail + "\"}");
    }

    private static void cloudTrail(String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(ACCOUNT, "cloudtrail"), action, body).then().statusCode(200);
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

    /** The SQS records of this test's calls, read from the log files the writer delivers to {@code bucket}. */
    private List<JsonNode> sqsRecords(String bucket, String suffix) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(ACCOUNT, "s3")).stream()
                .filter(record -> "sqs.amazonaws.com".equals(record.path("eventSource").asString())
                        && (record.path("requestParameters").toString().contains(suffix)
                            || record.path("userIdentity").path("userName").asString().contains(suffix)))
                .toList();
    }

    private static JsonNode only(List<JsonNode> records, String eventName, String accessKeyId) {
        List<JsonNode> found = records.stream()
                .filter(record -> eventName.equals(record.path("eventName").asString()))
                .filter(record -> accessKeyId.equals(record.path("userIdentity").path("accessKeyId").asString()))
                .toList();
        assertThat(eventName + " by " + accessKeyId + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}
