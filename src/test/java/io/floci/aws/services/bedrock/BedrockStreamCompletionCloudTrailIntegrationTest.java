package io.floci.aws.services.bedrock;

import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.floci.aws.testing.ScopedServiceSettingsProfile;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.RestAssured;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;

/**
 * A streamed Amazon Bedrock answer that finishes adds its stream-completion event to a trail, with the token counts
 * the stream reported, answered here by the {@code cli} backend's fixture command, which reports 3 input and 5 output
 * tokens.
 */
@QuarkusTest
@TestProfile(ScopedServiceSettingsProfile.class)
@DisabledOnOs(OS.WINDOWS)
class BedrockStreamCompletionCloudTrailIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String CLAUDE_SYSTEM_PROFILE = "us.anthropic.claude-sonnet-4-5-20250929-v1:0";
    private static final String ANTHROPIC_REQUEST = """
            {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 64,
             "messages": [{"role": "user", "content": "hi"}]}
            """;

    @Inject
    CloudTrailLogWriter writer;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void invokeModelWithResponseStreamAddsItsStreamCompletionEvent() throws IOException {
        String account = account();
        String logs = startTrail(account);

        given().contentType("application/json").header("Authorization", auth(account, "bedrock"))
                .body(ANTHROPIC_REQUEST)
                .when().post("/model/anthropic.cli-text/invoke-with-response-stream")
                .then().statusCode(200);

        List<JsonNode> records = bedrockRecords(account, logs);
        JsonNode call = one(records, "AwsApiCall");
        assertThat(call.path("eventName").asString(), equalTo("InvokeModelWithResponseStream"));
        assertThat(call.path("readOnly").asBoolean(), equalTo(true));
        assertThat(call.path("requestParameters").path("modelId").asString(), equalTo("anthropic.cli-text"));
        JsonNode completion = one(records, "AwsServiceEvent");
        assertThat(completion.path("eventName").asString(), equalTo("InvokeModelWithResponseStream"));
        assertThat(completion.path("serviceEventDetails").path("parentRequestId").asString(),
                equalTo(call.path("requestID").asString()));
        JsonNode entries = completion.path("serviceEventDetails").path("AdditionalEventData")
                .path("additionalEntries");
        assertThat(entries.path("inferenceRegion").asString(), equalTo(REGION));
        assertThat(entries.path("inputTokens").asInt(), equalTo(3));
        assertThat(entries.path("outputTokens").asInt(), equalTo(5));
        assertThat(completion.path("resources").path(0).path("ARN").asString(),
                equalTo("arn:aws:bedrock:us-east-1::foundation-model/anthropic.cli-text"));
    }

    @Test
    void aStreamThroughAnInferenceProfileNamesTheModelItRoutesTo() throws IOException {
        String account = account();
        String profileArn = given().contentType("application/json").header("Authorization", auth(account, "bedrock"))
                .body("{\"inferenceProfileName\": \"ct-stream-" + UUID.randomUUID() + "\", \"modelSource\": "
                        + "{\"copyFrom\": \"arn:aws:bedrock:us-east-1:" + account + ":inference-profile/"
                        + CLAUDE_SYSTEM_PROFILE + "\"}}")
                .when().post("/inference-profiles")
                .then().statusCode(201).extract().path("inferenceProfileArn");
        String logs = startTrail(account);

        given().contentType("application/json").header("Authorization", auth(account, "bedrock"))
                .body("{\"messages\": [{\"role\": \"user\", \"content\": [{\"text\": \"hi\"}]}]}")
                .when().post("/model/" + profileArn + "/converse-stream")
                .then().statusCode(200);

        List<JsonNode> records = bedrockRecords(account, logs);
        assertThat(one(records, "AwsApiCall").path("requestParameters").path("modelId").asString(),
                equalTo(profileArn));
        JsonNode resource = one(records, "AwsServiceEvent").path("resources").path(0);
        assertThat(resource.path("type").asString(), equalTo("AWS::Bedrock::Model"));
        assertThat(resource.path("ARN").asString(),
                equalTo("arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-sonnet-4-5-20250929-v1:0"));
    }

    private static String account() {
        return "6616" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    /** Starts a trail of {@code account} logging to a new bucket, and returns the bucket. */
    private String startTrail(String account) {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-bedrock-stream-" + suffix;
        String trail = "ct-bedrock-stream-" + suffix;
        given().header("Authorization", auth(account, "s3")).when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(RestAssured.port, auth(account, "s3"), bucket));
        cloudTrail(account, "CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + bucket + "\"}");
        cleanup.register(() -> cloudTrail(account, "DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        cloudTrail(account, "StartLogging", "{\"Name\":\"" + trail + "\"}");
        return bucket;
    }

    private static void cloudTrail(String account, String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), action, body).then().statusCode(200);
    }

    private List<JsonNode> bedrockRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> "bedrock.amazonaws.com".equals(record.path("eventSource").asString()))
                .toList();
    }

    private static JsonNode one(List<JsonNode> records, String eventType) {
        List<JsonNode> found = records.stream()
                .filter(record -> eventType.equals(record.path("eventType").asString())).toList();
        assertThat(eventType + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}
