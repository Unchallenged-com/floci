package io.floci.aws.services.configservice;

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
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;

/**
 * AWS Config calls reach a trail's log files as management events: stopping the recorder, deleting the
 * delivery channel, a call AWS Config answers with an error, and one IAM enforcement refuses.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class ConfigCloudTrailIntegrationTest {

    private static final String REGION = "us-east-1";
    /** A timestamp as an AWS Config record writes one ({@code "Dec 11, 2014 12:58:42 AM"}). */
    private static final String RECORD_TIME = "[A-Z][a-z]{2} \\d{1,2}, \\d{4} \\d{1,2}:\\d{2}:\\d{2} [AP]M";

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
    void configCallsAreRecordedAsManagementEvents() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-config-logs-" + suffix;
        String recorder = "ct-recorder-" + suffix;
        String channel = "ct-channel-" + suffix;
        String role = "arn:aws:iam::" + account + ":role/config-role";
        startTrail(account, "ct-config-" + suffix, logs);

        config(account, "PutConfigurationRecorder", "{\"ConfigurationRecorder\": {\"name\": \"" + recorder
                + "\", \"roleARN\": \"" + role + "\"}}").statusCode(200);
        cleanup.register(() -> config(account, "DeleteConfigurationRecorder",
                "{\"ConfigurationRecorderName\": \"" + recorder + "\"}"));
        config(account, "PutDeliveryChannel", "{\"DeliveryChannel\": {\"name\": \"" + channel
                + "\", \"s3BucketName\": \"config-bucket-" + suffix + "\"}}").statusCode(200);
        config(account, "StartConfigurationRecorder", "{\"ConfigurationRecorderName\": \"" + recorder + "\"}")
                .statusCode(200);
        config(account, "StopConfigurationRecorder", "{\"ConfigurationRecorderName\": \"" + recorder + "\"}")
                .statusCode(200);
        config(account, "DescribeConfigurationRecorderStatus", "{}").statusCode(200);
        config(account, "DeleteDeliveryChannel", "{\"DeliveryChannelName\": \"" + channel + "-missing\"}")
                .statusCode(400);
        config(account, "DeleteDeliveryChannel", "{\"DeliveryChannelName\": \"" + channel + "\"}").statusCode(200);
        config(account, "PutAggregationAuthorization", "{\"AuthorizedAccountId\": \"111122223333\", "
                + "\"AuthorizedAwsRegion\": \"us-west-2\"}").statusCode(200);
        cleanup.register(() -> config(account, "DeleteAggregationAuthorization",
                "{\"AuthorizedAccountId\": \"111122223333\", \"AuthorizedAwsRegion\": \"us-west-2\"}"));

        List<JsonNode> records = configRecords(account, logs);

        JsonNode put = only(records, "PutConfigurationRecorder", false);
        assertThat(put.path("eventSource").asString(), equalTo("config.amazonaws.com"));
        assertThat(put.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(put.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(put.has("apiVersion"), equalTo(false));
        assertThat(put.path("readOnly").asBoolean(), equalTo(false));
        assertThat(put.path("managementEvent").asBoolean(), equalTo(true));
        assertThat(put.path("requestParameters").path("configurationRecorder").path("name").asString(),
                equalTo(recorder));
        assertThat(put.path("requestParameters").path("configurationRecorder").path("roleARN").asString(),
                equalTo(role));
        assertThat(put.path("responseElements").isNull(), equalTo(true));

        JsonNode delivery = only(records, "PutDeliveryChannel", false);
        assertThat(delivery.path("requestParameters").path("deliveryChannel").path("s3BucketName").asString(),
                equalTo("config-bucket-" + suffix));

        JsonNode stopped = only(records, "StopConfigurationRecorder", false);
        assertThat(stopped.path("readOnly").asBoolean(), equalTo(false));
        assertThat(stopped.path("requestParameters").path("configurationRecorderName").asString(), equalTo(recorder));
        assertThat(stopped.path("responseElements").isNull(), equalTo(true));
        only(records, "StartConfigurationRecorder", false);

        JsonNode status = only(records, "DescribeConfigurationRecorderStatus", false);
        assertThat(status.path("readOnly").asBoolean(), equalTo(true));
        assertThat(status.path("requestParameters").isNull(), equalTo(true));
        assertThat(status.path("responseElements").isNull(), equalTo(true));

        JsonNode missing = only(records, "DeleteDeliveryChannel", true);
        assertThat(missing.path("errorCode").asString(), equalTo("NoSuchDeliveryChannelException"));
        assertThat(missing.path("errorMessage").asString(), not(emptyOrNullString()));
        assertThat(missing.path("requestParameters").path("deliveryChannelName").asString(),
                equalTo(channel + "-missing"));
        JsonNode deleted = only(records, "DeleteDeliveryChannel", false);
        assertThat(deleted.path("requestParameters").path("deliveryChannelName").asString(), equalTo(channel));
        assertThat(deleted.path("responseElements").isNull(), equalTo(true));

        JsonNode authorization = only(records, "PutAggregationAuthorization", false).path("responseElements")
                .path("aggregationAuthorization");
        assertThat(authorization.path("authorizedAccountId").asString(), equalTo("111122223333"));
        assertThat(authorization.path("creationTime").asString(), matchesPattern(RECORD_TIME));
    }

    @Test
    void aCallIamEnforcementRefusesIsRecordedAsAccessDenied() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-config-logs-" + suffix;
        startTrail(account, "ct-config-" + suffix, logs);
        String user = "ct-user-" + suffix;
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);

        JsonPath answer = config(credentials.accessKeyId(), "StopConfigurationRecorder",
                "{\"ConfigurationRecorderName\": \"default\"}").statusCode(400).extract().jsonPath();
        config(credentials.accessKeyId(), "DescribeConfigurationRecorders", "{}").statusCode(400);

        List<JsonNode> records = configRecords(account, logs);
        JsonNode refused = only(records, "StopConfigurationRecorder", true);
        assertThat(refused.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refused.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(refused.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(refused.path("errorMessage").asString(), equalTo(answer.getString("message")));
        assertThat(refused.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(refused.path("requestParameters").isNull(), equalTo(true));
        assertThat(refused.path("responseElements").isNull(), equalTo(true));
        assertThat(refused.path("readOnly").asBoolean(), equalTo(false));
        assertThat(only(records, "DescribeConfigurationRecorders", true).path("readOnly").asBoolean(),
                equalTo(true));
    }

    /** An account of its own, so that this test reads only its own records. */
    private static String account() {
        return "6614" + String.format("%08d", (int) (Math.random() * 100_000_000));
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

    private ValidatableResponse config(String accessKeyId, String action, String body) {
        return given().port(baseUri.getPort())
                .header("Authorization", auth(accessKeyId, REGION, "config"))
                .header("X-Amz-Target", "StarlingDoveService." + action)
                .contentType("application/x-amz-json-1.1")
                .body(body)
                .when().post("/")
                .then();
    }

    /** The AWS Config records of {@code account}, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> configRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> "config.amazonaws.com".equals(record.path("eventSource").asString()))
                .toList();
    }

    private static JsonNode only(List<JsonNode> records, String eventName, boolean failed) {
        List<JsonNode> found = records.stream()
                .filter(record -> eventName.equals(record.path("eventName").asString()))
                .filter(record -> record.has("errorCode") == failed)
                .toList();
        assertThat(eventName + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}
