package io.floci.aws.services.stepfunctions;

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
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.sfn.SfnClient;
import software.amazon.awssdk.services.sfn.model.LogLevel;
import software.amazon.awssdk.services.sfn.model.SfnException;
import software.amazon.awssdk.services.sfn.model.StateMachineDoesNotExistException;
import software.amazon.awssdk.services.sfn.model.StateMachineType;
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
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The Step Functions calls Floci serves reach a trail's log files as management events, as the
 * Step Functions guide lists them (https://docs.aws.amazon.com/step-functions/latest/dg/procedure-cloud-trail.html),
 * each call made through the Step Functions SDK.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class StepFunctionsCloudTrailIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String EVENT_SOURCE = "states.amazonaws.com";
    private static final String HIDDEN = "HIDDEN_DUE_TO_SECURITY_REASONS";
    private static final String DEFINITION = "{\"StartAt\":\"Wait\",\"States\":{\"Wait\":{\"Type\":\"Wait\","
            + "\"Seconds\":60,\"End\":true}}}";
    private static final String TIMESTAMP = "\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z";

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
    void callsAreRecordedAsManagementEventsWithTheirMembersAndHiddenValues() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-sfn-logs-" + suffix;
        String name = "ct-sfn-" + suffix;
        String roleArn = "arn:aws:iam::" + account + ":role/ct-sfn-" + suffix;
        String logGroupArn = "arn:aws:logs:" + REGION + ":" + account + ":log-group:/aws/vendedlogs/states/" + name
                + ":*";
        String stateMachineArn = "arn:aws:states:" + REGION + ":" + account + ":stateMachine:" + name;
        String executionArn = "arn:aws:states:" + REGION + ":" + account + ":execution:" + name + ":run-" + suffix;
        startTrail(account, "ct-sfn-" + suffix, bucket);

        try (SfnClient client = client(account, "test")) {
            client.createStateMachine(r -> r.name(name).definition(DEFINITION).roleArn(roleArn)
                    .type(StateMachineType.STANDARD)
                    .loggingConfiguration(l -> l.level(LogLevel.ALL).includeExecutionData(true)
                            .destinations(d -> d.cloudWatchLogsLogGroup(g -> g.logGroupArn(logGroupArn))))
                    .tags(t -> t.key("owner").value("ct")));
            client.describeStateMachine(r -> r.stateMachineArn(stateMachineArn));
            assertThrows(StateMachineDoesNotExistException.class,
                    () -> client.describeStateMachine(r -> r.stateMachineArn(stateMachineArn + "-missing")));
            client.updateStateMachine(r -> r.stateMachineArn(stateMachineArn).definition(DEFINITION)
                    .loggingConfiguration(l -> l.level(LogLevel.OFF)));
            client.startExecution(r -> r.stateMachineArn(stateMachineArn).name("run-" + suffix)
                    .input("{\"patient\":\"secret\"}"));
            client.stopExecution(r -> r.executionArn(executionArn).error("Stopped").cause("by the test"));
            client.tagResource(r -> r.resourceArn(stateMachineArn).tags(t -> t.key("purpose").value("ct")));
            client.listStateMachines(r -> { });

            List<JsonNode> records = sfnRecords(account, bucket);

            JsonNode created = only(records, "CreateStateMachine", name, false);
            assertThat(created.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
            assertThat(created.path("userAgent").asString(), not(emptyOrNullString()));
            assertThat(created.path("eventCategory").asString(), equalTo("Management"));
            assertThat(created.path("managementEvent").asBoolean(), equalTo(true));
            assertThat(created.path("readOnly").asBoolean(), equalTo(false));
            assertThat(created.path("awsRegion").asString(), equalTo(REGION));
            assertThat(created.has("apiVersion"), equalTo(false));
            JsonNode createdRequest = created.path("requestParameters");
            // As the guide's example and records of 2026: the definition is hidden, the rest kept.
            assertThat(createdRequest.path("definition").asString(), equalTo(HIDDEN));
            assertThat(createdRequest.path("roleArn").asString(), equalTo(roleArn));
            assertThat(createdRequest.path("type").asString(), equalTo("STANDARD"));
            assertThat(createdRequest.path("loggingConfiguration").path("level").asString(), equalTo("ALL"));
            assertThat(createdRequest.path("loggingConfiguration").path("destinations").get(0)
                    .path("cloudWatchLogsLogGroup").path("logGroupArn").asString(), equalTo(logGroupArn));
            assertThat(createdRequest.path("tags").get(0).path("key").asString(), equalTo("owner"));
            assertThat(created.path("responseElements").path("stateMachineArn").asString(), equalTo(stateMachineArn));
            // As records of 2026 write a creation date: ISO 8601, to the second.
            assertThat(created.path("responseElements").path("creationDate").asString(), matchesPattern(TIMESTAMP));
            assertThat(created.has("resources"), equalTo(false));

            // "For readOnly APIs, this field is null" (CloudTrail record contents).
            JsonNode described = only(records, "DescribeStateMachine", stateMachineArn, false);
            assertThat(described.path("readOnly").asBoolean(), equalTo(true));
            assertThat(described.path("responseElements").isNull(), equalTo(true));

            JsonNode missing = only(records, "DescribeStateMachine", stateMachineArn + "-missing", true);
            assertThat(missing.path("errorCode").asString(), equalTo("StateMachineDoesNotExist"));
            assertThat(missing.path("responseElements").isNull(), equalTo(true));

            JsonNode updated = only(records, "UpdateStateMachine", stateMachineArn, false);
            assertThat(updated.path("requestParameters").path("definition").asString(), equalTo(HIDDEN));
            assertThat(updated.path("requestParameters").path("loggingConfiguration").path("level").asString(),
                    equalTo("OFF"));
            assertThat(updated.path("responseElements").path("updateDate").asString(), matchesPattern(TIMESTAMP));

            JsonNode started = only(records, "StartExecution", stateMachineArn, false);
            assertThat(started.path("requestParameters").path("input").asString(), equalTo(HIDDEN));
            assertThat(started.path("requestParameters").path("name").asString(), equalTo("run-" + suffix));
            assertThat(started.path("responseElements").path("executionArn").asString(), equalTo(executionArn));
            assertThat(started.path("responseElements").path("startDate").asString(), matchesPattern(TIMESTAMP));

            JsonNode stopped = only(records, "StopExecution", executionArn, false);
            assertThat(stopped.path("requestParameters").path("error").asString(), equalTo(HIDDEN));
            assertThat(stopped.path("requestParameters").path("cause").asString(), equalTo(HIDDEN));
            assertThat(stopped.path("responseElements").path("stopDate").asString(), matchesPattern(TIMESTAMP));

            // A call that answers nothing is recorded with no responseElements.
            JsonNode tagged = only(records, "TagResource", stateMachineArn, false);
            assertThat(tagged.path("requestParameters").path("tags").get(0).path("value").asString(),
                    equalTo("ct"));
            assertThat(tagged.path("responseElements").isNull(), equalTo(true));

            JsonNode listed = only(records, "ListStateMachines", null, false);
            assertThat(listed.path("readOnly").asBoolean(), equalTo(true));
        }
    }

    @Test
    void aCallIamEnforcementRefusesIsRecordedAsAccessDenied() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-sfn-logs-" + suffix;
        startTrail(account, "ct-sfn-" + suffix, bucket);
        String user = "ct-user-" + suffix;
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);

        SfnException refusal;
        try (SfnClient client = client(credentials.accessKeyId(), credentials.secretAccessKey())) {
            refusal = assertThrows(SfnException.class, () -> client.deleteStateMachine(r -> r.stateMachineArn(
                    "arn:aws:states:" + REGION + ":" + account + ":stateMachine:ct-sfn-" + suffix)));
        }

        JsonNode refused = only(sfnRecords(account, bucket), "DeleteStateMachine", null, true);
        assertThat(refused.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refused.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(refused.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(refused.path("errorMessage").asString(), containsString("states:DeleteStateMachine"));
        assertThat(refusal.awsErrorDetails().errorMessage(), containsString("states:DeleteStateMachine"));
        assertThat(refused.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(refused.path("readOnly").asBoolean(), equalTo(false));
        assertThat(refused.path("requestParameters").isNull(), equalTo(true));
        assertThat(refused.path("responseElements").isNull(), equalTo(true));
    }

    /** An account of its own, so that this test reads only its own records. */
    private static String account() {
        return "6615" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private static SfnClient client(String accessKeyId, String secretAccessKey) {
        return AwsTestClients.create(SfnClient.builder(), accessKeyId, secretAccessKey, Region.US_EAST_1, baseUri);
    }

    private void startTrail(String account, String trail, String bucket) {
        given().port(baseUri.getPort()).header("Authorization", auth(account, "s3"))
                .when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth(account, "s3"), bucket));
        cloudTrail(account, "CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + bucket + "\"}");
        cleanup.register(() -> cloudTrail(account, "DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        cloudTrail(account, "StartLogging", "{\"Name\":\"" + trail + "\"}");
    }

    private static void cloudTrail(String account, String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), action, body).then().statusCode(200);
    }

    /** The Step Functions records of {@code account}, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> sfnRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> EVENT_SOURCE.equals(record.path("eventSource").asString()))
                .toList();
    }

    /**
     * The one record of {@code eventName} whose request names {@code subject} (its state machine's name or
     * ARN, its execution's ARN or its resource's ARN; any, when null), failed or not.
     */
    private static JsonNode only(List<JsonNode> records, String eventName, String subject, boolean failed) {
        List<JsonNode> found = records.stream()
                .filter(record -> eventName.equals(record.path("eventName").asString()))
                .filter(record -> record.has("errorCode") == failed)
                .filter(record -> subject == null || subject.equals(subjectOf(record.path("requestParameters"))))
                .toList();
        assertThat(eventName + " " + subject + " in " + records, found, hasSize(1));
        return found.getFirst();
    }

    private static String subjectOf(JsonNode request) {
        for (String member : List.of("stateMachineArn", "executionArn", "resourceArn", "name")) {
            if (request.has(member)) {
                return request.path(member).asString();
            }
        }
        return null;
    }
}
