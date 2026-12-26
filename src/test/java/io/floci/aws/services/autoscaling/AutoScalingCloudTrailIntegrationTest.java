package io.floci.aws.services.autoscaling;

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
import software.amazon.awssdk.services.autoscaling.AutoScalingClient;
import software.amazon.awssdk.services.autoscaling.model.AutoScalingException;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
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
 * The Auto Scaling calls Floci serves reach a trail's log files as management events: "Amazon EC2 Auto
 * Scaling logs all Auto Scaling control plane operations as management events"
 * (https://docs.aws.amazon.com/autoscaling/ec2/userguide/logging-using-cloudtrail.html). Each call is made
 * through the Auto Scaling SDK, and each record checked against the guide's CreateLaunchConfiguration
 * example and records of 2026.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class AutoScalingCloudTrailIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String EVENT_SOURCE = "autoscaling.amazonaws.com";
    private static final String UUID_PATTERN = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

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
    void callsAreRecordedAsManagementEventsWithTheirMembers() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-asg-logs-" + suffix;
        String launchConfiguration = "ct-lc-" + suffix;
        String group = "ct-asg-" + suffix;
        startTrail(account, "ct-asg-" + suffix, bucket);

        String groupArn;
        try (AutoScalingClient client = client(account, "test")) {
            client.createLaunchConfiguration(r -> r.launchConfigurationName(launchConfiguration)
                    .imageId("ami-12345678").instanceType("t3.micro").securityGroups("sg-12345678")
                    .userData(Base64.getEncoder().encodeToString("#!/bin/sh\necho hi\n"
                            .getBytes(StandardCharsets.UTF_8))));
            client.createAutoScalingGroup(r -> r.autoScalingGroupName(group)
                    .launchConfigurationName(launchConfiguration).minSize(0).maxSize(2).desiredCapacity(0)
                    .availabilityZones(REGION + "a")
                    .tags(t -> t.key("suite").value("ct").propagateAtLaunch(true)));
            assertThrows(AutoScalingException.class, () -> client.createAutoScalingGroup(r -> r
                    .autoScalingGroupName(group).launchConfigurationName(launchConfiguration)
                    .minSize(0).maxSize(2).availabilityZones(REGION + "a")));
            groupArn = client.describeAutoScalingGroups(r -> r.autoScalingGroupNames(group))
                    .autoScalingGroups().getFirst().autoScalingGroupARN();
            client.updateAutoScalingGroup(r -> r.autoScalingGroupName(group).maxSize(1));
            assertThrows(AutoScalingException.class,
                    () -> client.setDesiredCapacity(r -> r.autoScalingGroupName(group).desiredCapacity(3)));
            client.putScalingPolicy(r -> r.autoScalingGroupName(group).policyName("simple")
                    .policyType("SimpleScaling").adjustmentType("ExactCapacity").scalingAdjustment(1));
            client.deleteAutoScalingGroup(r -> r.autoScalingGroupName(group).forceDelete(true));
            assertThrows(AutoScalingException.class, () -> client.createLaunchConfiguration(r -> r
                    .launchConfigurationName(launchConfiguration + "-bad").imageId("ami-12345678")
                    .instanceType("t3.micro").metadataOptions(m -> m.httpTokens("required")
                            .httpPutResponseHopLimit(100))));
        }

        List<JsonNode> records = autoScalingRecords(account, bucket);
        String groupId = groupArn.split(":")[6];
        assertThat(groupId, matchesPattern(UUID_PATTERN));

        JsonNode configured = only(records, "CreateLaunchConfiguration", launchConfiguration, false);
        assertThat(configured.path("eventCategory").asString(), equalTo("Management"));
        assertThat(configured.path("managementEvent").asBoolean(), equalTo(true));
        assertThat(configured.path("readOnly").asBoolean(), equalTo(false));
        assertThat(configured.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(configured.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(configured.path("awsRegion").asString(), equalTo(REGION));
        assertThat(configured.has("apiVersion"), equalTo(false));
        assertThat(configured.has("resources"), equalTo(false));
        // As the guide's example writes the request: each member named with a lower first letter, a list
        // as an array.
        JsonNode configuredRequest = configured.path("requestParameters");
        assertThat(configuredRequest.path("imageId").asString(), equalTo("ami-12345678"));
        assertThat(configuredRequest.path("instanceType").asString(), equalTo("t3.micro"));
        assertThat(configuredRequest.path("securityGroups").get(0).asString(), equalTo("sg-12345678"));
        // No record shows a launch configuration's user data: it is left out rather than guessed.
        assertThat(configuredRequest.has("userData"), equalTo(false));
        assertThat(configured.path("responseElements").isNull(), equalTo(true));
        assertThat(configured.has("additionalEventData"), equalTo(false));

        // As records of 2026: the group's ID, the UUID its ARN carries, in additionalEventData.
        JsonNode created = only(records, "CreateAutoScalingGroup", group, false);
        JsonNode createdRequest = created.path("requestParameters");
        assertThat(createdRequest.path("minSize").isNumber(), equalTo(true));
        assertThat(createdRequest.path("maxSize").asInt(), equalTo(2));
        assertThat(createdRequest.path("launchConfigurationName").asString(), equalTo(launchConfiguration));
        assertThat(createdRequest.path("tags").get(0).path("key").asString(), equalTo("suite"));
        assertThat(createdRequest.path("tags").get(0).path("propagateAtLaunch").asBoolean(), equalTo(true));
        assertThat(created.path("responseElements").isNull(), equalTo(true));
        assertThat(created.path("additionalEventData").path("GroupId").asString(), equalTo(groupId));

        // A failed call keeps its members, under the error's name and with no additionalEventData.
        JsonNode duplicate = only(records, "CreateAutoScalingGroup", group, true);
        assertThat(duplicate.path("errorCode").asString(), equalTo("AlreadyExistsFault"));
        assertThat(duplicate.path("requestParameters").path("autoScalingGroupName").asString(), equalTo(group));
        assertThat(duplicate.has("additionalEventData"), equalTo(false));

        JsonNode described = only(records, "DescribeAutoScalingGroups", null, false);
        assertThat(described.path("readOnly").asBoolean(), equalTo(true));
        assertThat(described.path("requestParameters").path("autoScalingGroupNames").get(0).asString(),
                equalTo(group));
        assertThat(described.path("responseElements").isNull(), equalTo(true));
        assertThat(described.has("additionalEventData"), equalTo(false));

        JsonNode updated = only(records, "UpdateAutoScalingGroup", group, false);
        assertThat(updated.path("requestParameters").path("maxSize").asInt(), equalTo(1));
        assertThat(updated.path("additionalEventData").path("GroupId").asString(), equalTo(groupId));

        // Auto Scaling answers ValidationError; records of 2026 write ValidationException.
        JsonNode refusedCapacity = only(records, "SetDesiredCapacity", group, true);
        assertThat(refusedCapacity.path("errorCode").asString(), equalTo("ValidationException"));
        assertThat(refusedCapacity.path("requestParameters").path("desiredCapacity").asInt(), equalTo(3));
        assertThat(refusedCapacity.path("responseElements").isNull(), equalTo(true));

        JsonNode policy = only(records, "PutScalingPolicy", group, false);
        assertThat(policy.path("requestParameters").path("scalingAdjustment").asInt(), equalTo(1));
        assertThat(policy.path("responseElements").path("policyARN").asString(),
                containsString(":scalingPolicy:"));

        JsonNode deleted = only(records, "DeleteAutoScalingGroup", group, false);
        assertThat(deleted.path("requestParameters").path("forceDelete").asBoolean(), equalTo(true));
        assertThat(deleted.path("additionalEventData").path("GroupId").asString(), equalTo(groupId));

        // As records of 2026 write a request that fails the model's constraints: no requestParameters.
        JsonNode invalid = only(records, "CreateLaunchConfiguration", null, true);
        assertThat(invalid.path("errorCode").asString(), equalTo("ValidationException"));
        assertThat(invalid.path("errorMessage").asString(), containsString("1 validation error detected"));
        assertThat(invalid.path("requestParameters").isNull(), equalTo(true));
    }

    @Test
    void aCallIamEnforcementRefusesIsRecordedAsAccessDenied() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-asg-logs-" + suffix;
        startTrail(account, "ct-asg-" + suffix, bucket);
        String user = "ct-user-" + suffix;
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);

        AutoScalingException refusal;
        try (AutoScalingClient client = client(credentials.accessKeyId(), credentials.secretAccessKey())) {
            refusal = assertThrows(AutoScalingException.class,
                    () -> client.deleteAutoScalingGroup(r -> r.autoScalingGroupName("ct-asg-" + suffix)));
        }

        JsonNode refused = only(autoScalingRecords(account, bucket), "DeleteAutoScalingGroup", null, true);
        assertThat(refused.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refused.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(refused.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(refused.path("errorMessage").asString(), containsString("autoscaling:DeleteAutoScalingGroup"));
        assertThat(refusal.awsErrorDetails().errorMessage(), containsString("autoscaling:DeleteAutoScalingGroup"));
        assertThat(refused.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(refused.path("readOnly").asBoolean(), equalTo(false));
        assertThat(refused.path("requestParameters").isNull(), equalTo(true));
        assertThat(refused.path("responseElements").isNull(), equalTo(true));
        assertThat(refused.has("additionalEventData"), equalTo(false));
    }

    /** An account of its own, so that this test reads only its own records. */
    private static String account() {
        return "6616" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private static AutoScalingClient client(String accessKeyId, String secretAccessKey) {
        return AwsTestClients.create(AutoScalingClient.builder(), accessKeyId, secretAccessKey, Region.US_EAST_1,
                baseUri);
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

    /** The Auto Scaling records of {@code account}, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> autoScalingRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> EVENT_SOURCE.equals(record.path("eventSource").asString()))
                .toList();
    }

    /**
     * The one record of {@code eventName} whose request names {@code subject} (its group's or launch
     * configuration's name; any, when null), failed or not.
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
        for (String member : List.of("autoScalingGroupName", "launchConfigurationName")) {
            if (request.has(member)) {
                return request.path(member).asString();
            }
        }
        return null;
    }
}
