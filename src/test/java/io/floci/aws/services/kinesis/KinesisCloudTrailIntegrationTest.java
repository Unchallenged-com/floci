package io.floci.aws.services.kinesis;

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
import io.restassured.path.json.JsonPath;
import io.restassured.response.ValidatableResponse;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kinesis.KinesisClient;
import software.amazon.awssdk.services.kinesis.model.KinesisException;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Kinesis Data Streams' management calls reach a trail's log files as the records of 2026 write them
 * (https://docs.aws.amazon.com/streams/latest/dev/logging-using-cloudtrail.html), and its data calls, which those
 * records write as data events, do not reach them as management events.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class KinesisCloudTrailIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String COMMA_TIMESTAMP = "[A-Z][a-z]{2} \\d{1,2}, \\d{4}, \\d{1,2}:\\d{2}:\\d{2} [AP]M";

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
    void managementCallsAreRecordedAsTheirRecordsWriteThem() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-kinesis-logs-" + suffix;
        startTrail(account, "ct-kinesis-" + suffix, logs);
        String stream = "ct-stream-" + suffix;
        String streamArn = "arn:aws:kinesis:" + REGION + ":" + account + ":stream/" + stream;

        kinesis(account, "CreateStream", "{\"StreamName\": \"" + stream + "\", \"ShardCount\": 1}").statusCode(200);
        cleanup.register(() -> kinesis(account, "DeleteStream", "{\"StreamName\": \"" + stream + "\"}"));
        kinesis(account, "DescribeStreamSummary", "{\"StreamARN\": \"" + streamArn + "\"}").statusCode(200);
        kinesis(account, "AddTagsToStream", "{\"StreamName\": \"" + stream + "\", \"Tags\": {\"Team\": \"ops\"}}")
                .statusCode(200);
        kinesis(account, "EnableEnhancedMonitoring", "{\"StreamName\": \"" + stream
                + "\", \"ShardLevelMetrics\": [\"IncomingBytes\"]}").statusCode(200);
        kinesis(account, "PutRecord", "{\"StreamARN\": \"" + streamArn
                + "\", \"Data\": \"aGVsbG8=\", \"PartitionKey\": \"k\"}").statusCode(200);
        kinesis(account, "RegisterStreamConsumer", "{\"StreamARN\": \"" + streamArn
                + "\", \"ConsumerName\": \"reader\"}").statusCode(200);
        kinesis(account, "DescribeStreamConsumer", "{\"StreamARN\": \"" + streamArn
                + "\", \"ConsumerName\": \"reader\"}").statusCode(200);
        kinesis(account, "ListShards", "{\"StreamName\": \"" + stream
                + "\", \"ShardFilter\": {\"Type\": \"FROM_TIMESTAMP\", \"Timestamp\": 1789813504}}")
                .statusCode(200);
        kinesis(account, "ListStreams", "{\"Limit\": 1}").statusCode(200);
        kinesis(account, "DescribeStream", "{\"StreamName\": \"" + stream + "-missing\"}").statusCode(400);

        List<JsonNode> records = kinesisRecords(account, logs);

        JsonNode created = only(records, "CreateStream", false);
        assertThat(created.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(created.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(created.path("readOnly").asBoolean(), equalTo(false));
        assertThat(created.has("apiVersion"), equalTo(false));
        assertThat(created.path("requestParameters").toString(),
                equalTo("{\"streamName\":\"" + stream + "\",\"shardCount\":1}"));
        assertThat(created.path("responseElements").isNull(), equalTo(true));
        // A stream named by its name is written as the 2026 records write it: the name in the account's place.
        assertThat(created.path("resources").toString(), equalTo("[{\"type\":\"AWS::Kinesis::Stream\",\"ARN\":"
                + "\"arn:aws:kinesis:" + REGION + ":" + stream + ":stream/null\"}]"));

        JsonNode summary = only(records, "DescribeStreamSummary", false);
        assertThat(summary.path("readOnly").asBoolean(), equalTo(true));
        assertThat(summary.path("resources").toString(), equalTo("[{\"accountId\":\"" + account
                + "\",\"type\":\"AWS::Kinesis::Stream\",\"ARN\":\"" + streamArn + "\"}]"));

        assertThat(only(records, "AddTagsToStream", false).path("requestParameters").path("tags").path("Team")
                .asString(), equalTo("ops"));

        JsonNode monitoring = only(records, "EnableEnhancedMonitoring", false).path("responseElements");
        assertThat(monitoring.path("streamName").asString(), equalTo(stream));
        assertThat(monitoring.path("desiredShardLevelMetrics").toString(), equalTo("[\"IncomingBytes\"]"));

        JsonNode registered = only(records, "RegisterStreamConsumer", false);
        assertThat(registered.path("responseElements").path("consumer").path("consumerName").asString(),
                equalTo("reader"));
        assertThat(registered.path("responseElements").path("consumer").path("consumerCreationTimestamp")
                .asString(), matchesPattern(COMMA_TIMESTAMP));
        assertThat(registered.path("resources").path(0).path("type").asString(), equalTo("AWS::Kinesis::Stream"));

        // A consumer named by its stream's ARN and its name, as a 2026 record of a DescribeStreamConsumer names it.
        assertThat(only(records, "DescribeStreamConsumer", false).path("resources").toString(),
                equalTo("[{\"accountId\":\"" + account + "\",\"type\":\"AWS::Kinesis::StreamConsumer\",\"ARN\":\""
                        + streamArn + "/consumer/reader\"}]"));

        assertThat(only(records, "ListShards", false).path("requestParameters").path("shardFilter").path("timestamp")
                .asString(), matchesPattern(COMMA_TIMESTAMP));

        JsonNode listed = only(records, "ListStreams", false);
        assertThat(listed.path("requestParameters").toString(), equalTo("{\"limit\":1}"));
        assertThat(listed.has("resources"), equalTo(false));

        JsonNode missing = only(records, "DescribeStream", true);
        assertThat(missing.path("errorCode").asString(), equalTo("ResourceNotFoundException"));
        assertThat(missing.path("requestParameters").path("streamName").asString(), equalTo(stream + "-missing"));
        assertThat(missing.path("resources").path(0).path("ARN").asString(),
                equalTo("arn:aws:kinesis:" + REGION + ":" + stream + "-missing:stream/null"));

        assertThat(records.stream().filter(r -> "PutRecord".equals(r.path("eventName").asString())).toList(),
                hasSize(0));
    }

    @Test
    void aCallIamEnforcementRefusesIsRecordedWithoutItsParametersButWithItsStream() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-kinesis-logs-" + suffix;
        startTrail(account, "ct-kinesis-" + suffix, logs);
        String user = "ct-user-" + suffix;
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);
        String stream = "ct-stream-" + suffix;

        JsonPath answer = kinesis(credentials.accessKeyId(), "AddTagsToStream", "{\"StreamName\": \"" + stream
                + "\", \"Tags\": {\"Team\": \"ops\"}}").statusCode(400).extract().jsonPath();

        // As 2026 records of refused AddTagsToStream calls: AccessDenied, no members, the stream named.
        JsonNode refused = only(kinesisRecords(account, logs), "AddTagsToStream", true);
        assertThat(refused.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refused.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(refused.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(refused.path("errorMessage").asString(), equalTo(answer.getString("message")));
        assertThat(refused.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(refused.path("requestParameters").isNull(), equalTo(true));
        assertThat(refused.path("resources").toString(), equalTo("[{\"type\":\"AWS::Kinesis::Stream\",\"ARN\":"
                + "\"arn:aws:kinesis:" + REGION + ":" + stream + ":stream/null\"}]"));
    }

    @Test
    void aRefusedCallSentInCborIsRecordedAsAJsonOneIs() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-kinesis-logs-" + suffix;
        startTrail(account, "ct-kinesis-" + suffix, logs);
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), "ct-user-" + suffix);
        String stream = "ct-stream-" + suffix;

        // The AWS SDK for Java sends Kinesis calls in CBOR by default.
        KinesisException answer;
        try (KinesisClient kinesis = AwsTestClients.create(KinesisClient.builder(), credentials.accessKeyId(),
                credentials.secretAccessKey(), Region.US_EAST_1)) {
            answer = assertThrows(KinesisException.class, () -> kinesis.addTagsToStream(request -> request
                    .streamName(stream).tags(Map.of("Team", "ops"))));
        }

        JsonNode refused = only(kinesisRecords(account, logs), "AddTagsToStream", true);
        assertThat(refused.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refused.path("errorMessage").asString(), equalTo(answer.awsErrorDetails().errorMessage()));
        assertThat(refused.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(refused.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(refused.path("requestParameters").isNull(), equalTo(true));
        assertThat(refused.path("resources").toString(), equalTo("[{\"type\":\"AWS::Kinesis::Stream\",\"ARN\":"
                + "\"arn:aws:kinesis:" + REGION + ":" + stream + ":stream/null\"}]"));
    }

    /** An account of its own, so that this test reads only its own records. */
    private static String account() {
        return "6613" + String.format("%08d", (int) (Math.random() * 100_000_000));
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

    private ValidatableResponse kinesis(String accessKeyId, String action, String body) {
        return given().port(baseUri.getPort())
                .header("Authorization", auth(accessKeyId, REGION, "kinesis"))
                .header("X-Amz-Target", "Kinesis_20131202." + action)
                .contentType("application/x-amz-json-1.1")
                .body(body)
                .when().post("/")
                .then();
    }

    /** The Kinesis records of {@code account}, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> kinesisRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> "kinesis.amazonaws.com".equals(record.path("eventSource").asString()))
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
