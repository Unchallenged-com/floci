package io.floci.aws.services.applicationautoscaling;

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
import software.amazon.awssdk.services.applicationautoscaling.ApplicationAutoScalingClient;
import software.amazon.awssdk.services.applicationautoscaling.model.ApplicationAutoScalingException;
import software.amazon.awssdk.services.applicationautoscaling.model.ObjectNotFoundException;
import software.amazon.awssdk.services.applicationautoscaling.model.PutScalingPolicyResponse;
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
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The Application Auto Scaling calls Floci serves reach a trail's log files as management events: "Application
 * Auto Scaling logs all Application Auto Scaling control plane operations as management events"
 * (https://docs.aws.amazon.com/autoscaling/application/userguide/logging-using-cloudtrail.html). Each call is
 * made through the Application Auto Scaling SDK, and each record checked against the guide's
 * DescribeScalableTargets example and records of 2026.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class ApplicationAutoScalingCloudTrailIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String EVENT_SOURCE = "autoscaling.amazonaws.com";
    private static final String NAMESPACE = "dynamodb";
    private static final String DIMENSION = "dynamodb:table:WriteCapacityUnits";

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
        String bucket = "ct-aas-logs-" + suffix;
        String resource = "table/ct-aas-" + suffix;
        String missing = "table/ct-aas-missing-" + suffix;
        String policyName = "DynamoDBWriteCapacityUtilization:" + resource;
        startTrail(account, "ct-aas-" + suffix, bucket);

        String targetArn;
        PutScalingPolicyResponse policy;
        try (ApplicationAutoScalingClient client = client(account, "test")) {
            targetArn = client.registerScalableTarget(r -> r.serviceNamespace(NAMESPACE).resourceId(resource)
                    .scalableDimension(DIMENSION).minCapacity(2).maxCapacity(6)
                    .suspendedState(s -> s.dynamicScalingInSuspended(true).dynamicScalingOutSuspended(false)
                            .scheduledScalingSuspended(true))).scalableTargetARN();
            client.describeScalableTargets(r -> r.serviceNamespace(NAMESPACE).resourceIds(resource));
            policy = client.putScalingPolicy(r -> r.policyName(policyName).serviceNamespace(NAMESPACE)
                    .resourceId(resource).scalableDimension(DIMENSION).policyType("TargetTrackingScaling")
                    .targetTrackingScalingPolicyConfiguration(c -> c.targetValue(53.0)
                            .predefinedMetricSpecification(m -> m
                                    .predefinedMetricType("DynamoDBWriteCapacityUtilization"))));
            client.describeScalingPolicies(r -> r.serviceNamespace(NAMESPACE).resourceId(resource));
            client.deleteScalingPolicy(r -> r.policyName(policyName).serviceNamespace(NAMESPACE)
                    .resourceId(resource).scalableDimension(DIMENSION));
            client.deregisterScalableTarget(r -> r.serviceNamespace(NAMESPACE).resourceId(resource)
                    .scalableDimension(DIMENSION));
            assertThrows(ObjectNotFoundException.class, () -> client.deregisterScalableTarget(r -> r
                    .serviceNamespace(NAMESPACE).resourceId(missing).scalableDimension(DIMENSION)));
        }

        List<JsonNode> records = applicationAutoScalingRecords(account, bucket);

        // As the 2026 records write a RegisterScalableTarget: the members as botocore names them, the
        // service in additionalEventData, the target's ARN in the answer.
        JsonNode registered = only(records, "RegisterScalableTarget", resource, false);
        assertThat(registered.path("eventCategory").asString(), equalTo("Management"));
        assertThat(registered.path("managementEvent").asBoolean(), equalTo(true));
        assertThat(registered.path("readOnly").asBoolean(), equalTo(false));
        assertThat(registered.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(registered.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(registered.path("awsRegion").asString(), equalTo(REGION));
        assertThat(registered.has("apiVersion"), equalTo(false));
        assertThat(registered.has("resources"), equalTo(false));
        assertThat(registered.path("additionalEventData").path("service").asString(),
                equalTo("application-autoscaling"));
        JsonNode registeredRequest = registered.path("requestParameters");
        assertThat(registeredRequest.path("serviceNamespace").asString(), equalTo(NAMESPACE));
        assertThat(registeredRequest.path("scalableDimension").asString(), equalTo(DIMENSION));
        assertThat(registeredRequest.path("minCapacity").isInt(), equalTo(true));
        assertThat(registeredRequest.path("maxCapacity").asInt(), equalTo(6));
        assertThat(registeredRequest.path("suspendedState").path("dynamicScalingInSuspended").asBoolean(),
                equalTo(true));
        assertThat(registered.path("responseElements").path("scalableTargetARN").asString(), equalTo(targetArn));

        // A read: readOnly, the request's members, no answer.
        JsonNode described = only(records, "DescribeScalableTargets", null, false);
        assertThat(described.path("readOnly").asBoolean(), equalTo(true));
        assertThat(described.path("requestParameters").path("resourceIds").get(0).asString(), equalTo(resource));
        assertThat(described.path("responseElements").isNull(), equalTo(true));
        assertThat(described.path("additionalEventData").path("service").asString(),
                equalTo("application-autoscaling"));
        assertThat(only(records, "DescribeScalingPolicies", resource, false).path("readOnly").asBoolean(),
                equalTo(true));

        // As the 2026 records write a target tracking policy: its configuration, and the answer's policy ARN
        // and alarms.
        JsonNode put = only(records, "PutScalingPolicy", resource, false);
        JsonNode configuration = put.path("requestParameters").path("targetTrackingScalingPolicyConfiguration");
        assertThat(configuration.path("targetValue").isDouble(), equalTo(true));
        assertThat(configuration.path("targetValue").asDouble(), equalTo(53.0));
        assertThat(configuration.path("predefinedMetricSpecification").path("predefinedMetricType").asString(),
                equalTo("DynamoDBWriteCapacityUtilization"));
        assertThat(put.path("responseElements").path("policyARN").asString(), equalTo(policy.policyARN()));
        assertThat(put.path("responseElements").path("alarms").isArray(), equalTo(true));
        assertThat(put.path("responseElements").path("alarms").size(), equalTo(policy.alarms().size()));
        if (!policy.alarms().isEmpty()) {
            assertThat(put.path("responseElements").path("alarms").get(0).path("alarmARN").asString(),
                    equalTo(policy.alarms().getFirst().alarmARN()));
        }

        // A call that answers nothing is recorded with "responseElements": null.
        assertThat(only(records, "DeleteScalingPolicy", resource, false).path("responseElements").isNull(),
                equalTo(true));
        JsonNode deregistered = only(records, "DeregisterScalableTarget", resource, false);
        assertThat(deregistered.path("responseElements").isNull(), equalTo(true));

        // A failed call keeps its members and additionalEventData, under the error's name.
        JsonNode notFound = only(records, "DeregisterScalableTarget", missing, true);
        assertThat(notFound.path("errorCode").asString(), equalTo("ObjectNotFoundException"));
        assertThat(notFound.path("requestParameters").path("scalableDimension").asString(), equalTo(DIMENSION));
        assertThat(notFound.path("responseElements").isNull(), equalTo(true));
        assertThat(notFound.path("additionalEventData").path("service").asString(),
                equalTo("application-autoscaling"));
    }

    @Test
    void aCallIamEnforcementRefusesIsRecordedAsAccessDenied() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-aas-logs-" + suffix;
        startTrail(account, "ct-aas-" + suffix, bucket);
        String user = "ct-user-" + suffix;
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);

        ApplicationAutoScalingException refusal;
        try (ApplicationAutoScalingClient client = client(credentials.accessKeyId(),
                credentials.secretAccessKey())) {
            refusal = assertThrows(ApplicationAutoScalingException.class, () -> client.registerScalableTarget(r -> r
                    .serviceNamespace(NAMESPACE).resourceId("table/ct-aas-" + suffix).scalableDimension(DIMENSION)
                    .minCapacity(1).maxCapacity(2)));
        }

        JsonNode refused = only(applicationAutoScalingRecords(account, bucket), "RegisterScalableTarget", null,
                true);
        assertThat(refused.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refused.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(refused.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(refused.path("errorMessage").asString(),
                containsString("application-autoscaling:RegisterScalableTarget"));
        assertThat(refusal.awsErrorDetails().errorMessage(),
                containsString("application-autoscaling:RegisterScalableTarget"));
        assertThat(refused.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(refused.path("readOnly").asBoolean(), equalTo(false));
        assertThat(refused.path("requestParameters").isNull(), equalTo(true));
        assertThat(refused.path("responseElements").isNull(), equalTo(true));
        assertThat(refused.has("additionalEventData"), equalTo(false));
    }

    /** An account of its own, so that this test reads only its own records. */
    private static String account() {
        return "6617" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private static ApplicationAutoScalingClient client(String accessKeyId, String secretAccessKey) {
        return AwsTestClients.create(ApplicationAutoScalingClient.builder(), accessKeyId, secretAccessKey,
                Region.US_EAST_1, baseUri);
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

    /** The records of {@code account} under Auto Scaling's event source, read from {@code bucket}'s log files. */
    private List<JsonNode> applicationAutoScalingRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> EVENT_SOURCE.equals(record.path("eventSource").asString()))
                .toList();
    }

    /**
     * The one record of {@code eventName} whose request names {@code resourceId} (any, when null), failed or
     * not.
     */
    private static JsonNode only(List<JsonNode> records, String eventName, String resourceId, boolean failed) {
        List<JsonNode> found = records.stream()
                .filter(record -> eventName.equals(record.path("eventName").asString()))
                .filter(record -> record.has("errorCode") == failed)
                .filter(record -> resourceId == null
                        || resourceId.equals(record.path("requestParameters").path("resourceId").asString()))
                .toList();
        assertThat(eventName + " " + resourceId + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}
