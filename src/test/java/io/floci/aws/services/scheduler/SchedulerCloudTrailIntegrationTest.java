package io.floci.aws.services.scheduler;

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
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;

/**
 * The EventBridge Scheduler calls Floci serves reach a trail's log files as management events, as "All
 * EventBridge Scheduler API actions are logged by CloudTrail"
 * (https://docs.aws.amazon.com/scheduler/latest/UserGuide/logging-using-cloudtrail.html), each call made over
 * Scheduler's REST-JSON protocol as an SDK sends it.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class SchedulerCloudTrailIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String EVENT_SOURCE = "scheduler.amazonaws.com";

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
    void callsAreRecordedAsManagementEventsWithoutTheirTagsOrTargetInput() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-sched-logs-" + suffix;
        String group = "ct-sched-" + suffix;
        String groupArn = "arn:aws:scheduler:" + REGION + ":" + account + ":schedule-group/" + group;
        String scheduleArn = "arn:aws:scheduler:" + REGION + ":" + account + ":schedule/" + group + "/control";
        String queueArn = "arn:aws:sqs:" + REGION + ":" + account + ":ct-sched-" + suffix;
        String roleArn = "arn:aws:iam::" + account + ":role/ct-sched-" + suffix;
        startTrail(account, "ct-sched-" + suffix, bucket);
        String authorization = auth(account, "scheduler");

        call(authorization).body("{\"ClientToken\":\"token-group\",\"Tags\":[{\"Key\":\"stage\",\"Value\":\"probe\"}]}")
                .post("/schedule-groups/" + group).then().statusCode(200);
        call(authorization).body("{}").post("/schedule-groups/" + group).then().statusCode(409);
        call(authorization).body("{\"Tags\":[{\"Key\":\"probe\",\"Value\":\"ct\"}]}")
                .post(tagsPath(groupArn)).then().statusCode(204);
        call(authorization).delete(tagsPath(groupArn) + "?TagKeys=stage").then().statusCode(204);
        String schedule = """
                {"ClientToken":"token-schedule","GroupName":"%s","ScheduleExpression":"rate(1 day)",
                 "StartDate":1790880000,"State":"DISABLED","FlexibleTimeWindow":{"Mode":"OFF"},
                 "Target":{"Arn":"%s","RoleArn":"%s","Input":"{\\"marker\\":\\"control\\"}",
                           "RetryPolicy":{"MaximumEventAgeInSeconds":60,"MaximumRetryAttempts":0}}}
                """.formatted(group, queueArn, roleArn);
        call(authorization).body(schedule).post("/schedules/control").then().statusCode(200);
        call(authorization).get("/schedules/control?groupName=" + group).then().statusCode(200);
        call(authorization).get("/schedules/missing?groupName=" + group).then().statusCode(404);
        call(authorization).get("/schedules?ScheduleGroup=" + group).then().statusCode(200);

        List<JsonNode> records = schedulerRecords(account, bucket);

        JsonNode created = only(records, "CreateScheduleGroup", group, false);
        assertThat(created.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(created.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(created.path("eventCategory").asString(), equalTo("Management"));
        assertThat(created.path("managementEvent").asBoolean(), equalTo(true));
        assertThat(created.path("readOnly").asBoolean(), equalTo(false));
        assertThat(created.has("apiVersion"), equalTo(false));
        assertThat(created.has("resources"), equalTo(false));
        // As a 2026 record of a CreateScheduleGroup that sent tags: its name and client token, not its tags.
        assertThat(created.path("requestParameters").path("name").asString(), equalTo(group));
        assertThat(created.path("requestParameters").path("clientToken").asString(), equalTo("token-group"));
        assertThat(created.path("requestParameters").has("tags"), equalTo(false));
        assertThat(created.path("responseElements").path("scheduleGroupArn").asString(), equalTo(groupArn));

        JsonNode conflict = only(records, "CreateScheduleGroup", group, true);
        assertThat(conflict.path("errorCode").asString(), equalTo("ConflictException"));
        assertThat(conflict.path("responseElements").isNull(), equalTo(true));

        // As 2026 records of TagResource and UntagResource: the resource's ARN alone.
        JsonNode tagged = only(records, "TagResource", groupArn, false);
        assertThat(tagged.path("requestParameters").size(), equalTo(1));
        assertThat(tagged.path("responseElements").isNull(), equalTo(true));
        JsonNode untagged = only(records, "UntagResource", groupArn, false);
        assertThat(untagged.path("requestParameters").size(), equalTo(1));

        // As 2026 records of CreateSchedule: the target without its input, a date to the second.
        JsonNode scheduled = only(records, "CreateSchedule", "control", false);
        JsonNode request = scheduled.path("requestParameters");
        assertThat(request.path("groupName").asString(), equalTo(group));
        assertThat(request.path("scheduleExpression").asString(), equalTo("rate(1 day)"));
        assertThat(request.path("startDate").asString(), equalTo("2026-10-01T18:40:00Z"));
        assertThat(request.path("flexibleTimeWindow").path("mode").asString(), equalTo("OFF"));
        assertThat(request.path("target").path("arn").asString(), equalTo(queueArn));
        assertThat(request.path("target").path("roleArn").asString(), equalTo(roleArn));
        assertThat(request.path("target").path("retryPolicy").path("maximumRetryAttempts").asInt(-1),
                equalTo(0));
        assertThat(request.path("target").has("input"), equalTo(false));
        assertThat(scheduled.path("responseElements").path("scheduleArn").asString(), equalTo(scheduleArn));

        // "For readOnly APIs, this field is null" (CloudTrail record contents).
        JsonNode read = only(records, "GetSchedule", "control", false);
        assertThat(read.path("readOnly").asBoolean(), equalTo(true));
        assertThat(read.path("requestParameters").path("groupName").asString(), equalTo(group));
        assertThat(read.path("responseElements").isNull(), equalTo(true));

        JsonNode missing = only(records, "GetSchedule", "missing", true);
        assertThat(missing.path("errorCode").asString(), equalTo("ResourceNotFoundException"));
        assertThat(missing.path("errorMessage").asString(), containsString("missing"));

        // As a 2026 record of a ListSchedules that sent no MaxResults: "maxResults": 100.
        JsonNode listed = only(records, "ListSchedules", null, false);
        assertThat(listed.path("readOnly").asBoolean(), equalTo(true));
        assertThat(listed.path("requestParameters").path("groupName").asString(), equalTo(group));
        assertThat(listed.path("requestParameters").path("maxResults").asInt(), equalTo(100));
    }

    @Test
    void aCallIamEnforcementRefusesIsRecordedAsAccessDenied() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-sched-logs-" + suffix;
        startTrail(account, "ct-sched-" + suffix, bucket);
        String user = "ct-user-" + suffix;
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);

        call(auth(credentials.accessKeyId(), "scheduler")).delete("/schedules/control")
                .then().statusCode(403);

        JsonNode refused = only(schedulerRecords(account, bucket), "DeleteSchedule", null, true);
        assertThat(refused.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refused.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(refused.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(refused.path("errorMessage").asString(), containsString("scheduler:DeleteSchedule"));
        assertThat(refused.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(refused.path("readOnly").asBoolean(), equalTo(false));
        assertThat(refused.path("requestParameters").isNull(), equalTo(true));
        assertThat(refused.path("responseElements").isNull(), equalTo(true));
    }

    private RequestSpecification call(String authorization) {
        return given().port(baseUri.getPort()).urlEncodingEnabled(false).contentType("application/json")
                .header("Authorization", authorization).when();
    }

    /** The modeled {@code /tags/{ResourceArn}} for an ARN, encoded as one path segment as an SDK sends it. */
    private static String tagsPath(String arn) {
        return "/tags/" + URLEncoder.encode(arn, StandardCharsets.UTF_8);
    }

    /** An account of its own, so that this test reads only its own records. */
    private static String account() {
        return "6616" + String.format("%08d", (int) (Math.random() * 100_000_000));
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

    /** The Scheduler records of {@code account}, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> schedulerRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> EVENT_SOURCE.equals(record.path("eventSource").asString()))
                .toList();
    }

    /**
     * The one record of {@code eventName} whose request names {@code subject} (its name or its resource's ARN;
     * any, when null), failed or not.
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
        if (request.has("name")) {
            return request.path("name").asString();
        }
        return request.path("resourceArn").asString(null);
    }
}
