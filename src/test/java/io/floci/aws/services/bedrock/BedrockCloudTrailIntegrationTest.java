package io.floci.aws.services.bedrock;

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
import io.restassured.response.Response;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.bedrock.BedrockClient;
import software.amazon.awssdk.services.bedrock.model.BedrockException;
import software.amazon.awssdk.services.bedrock.model.CreateGuardrailResponse;
import software.amazon.awssdk.services.bedrock.model.GuardrailContentFilterType;
import software.amazon.awssdk.services.bedrock.model.GuardrailFilterStrength;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The Amazon Bedrock calls Floci serves reach a trail's log files as management events from
 * {@code bedrock.amazonaws.com}: the runtime's with the model they name and nothing of their prompt, the control
 * plane's with their members, the sensitive ones hidden.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class BedrockCloudTrailIntegrationTest {

    private static final Region REGION = Region.US_EAST_1;
    private static final String MODEL = "anthropic.claude-3-haiku-20240307-v1:0";
    private static final String HIDDEN = "HIDDEN_DUE_TO_SECURITY_REASONS";
    private static final String SECRET = "do-not-log-" + UUID.randomUUID();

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
    void runtimeCallsAreRecordedWithTheModelTheyName() throws IOException {
        String account = account();
        String logs = startTrail(account);
        String prompt = "{\"messages\":[{\"role\":\"user\",\"content\":[{\"text\":\"" + SECRET + "\"}]}]}";

        runtime(account, "converse", prompt).then().statusCode(200);
        runtime(account, "converse-stream", prompt).then().statusCode(200);
        runtime(account, "invoke", "{\"messages\":[{\"role\":\"user\",\"content\":\"" + SECRET + "\"}]}")
                .then().statusCode(200);
        runtime(account, "converse", "{}").then().statusCode(400);

        List<JsonNode> records = bedrockRecords(account, logs);
        assertThat(records.toString(), not(containsString(SECRET)));
        for (String eventName : List.of("Converse", "ConverseStream", "InvokeModel")) {
            JsonNode record = only(records, eventName);
            assertThat(record.path("eventCategory").asString(), equalTo("Management"));
            assertThat(record.path("readOnly").asBoolean(), equalTo(true));
            assertThat(record.path("requestParameters").size(), equalTo(1));
            assertThat(record.path("requestParameters").path("modelId").asString(), equalTo(MODEL));
            assertThat(record.path("responseElements").isNull(), equalTo(true));
            assertThat(record.has("additionalEventData"), equalTo(false));
        }
        JsonNode failed = records.stream().filter(record -> "Converse".equals(record.path("eventName").asString())
                && record.has("errorCode")).findFirst().orElseThrow();
        assertThat(failed.path("errorCode").asString(), equalTo("ValidationException"));
        assertThat(failed.path("errorMessage").asString(), containsString("messages"));
        assertThat(failed.path("requestParameters").path("modelId").asString(), equalTo(MODEL));
        assertThat(failed.path("responseElements").isNull(), equalTo(true));
    }

    @Test
    void aFinishedConverseStreamAddsItsStreamCompletionEvent() throws IOException {
        String account = account();
        String logs = startTrail(account);
        String prompt = "{\"messages\":[{\"role\":\"user\",\"content\":[{\"text\":\"" + SECRET + "\"}]}]}";

        runtime(account, "converse-stream", prompt).then().statusCode(200);
        runtime(account, "converse-stream", "{}").then().statusCode(400);

        List<JsonNode> records = bedrockRecords(account, logs);
        assertThat(records.toString(), not(containsString(SECRET)));
        List<JsonNode> completions = records.stream()
                .filter(record -> "AwsServiceEvent".equals(record.path("eventType").asString())).toList();
        assertThat(completions, hasSize(1));
        JsonNode completion = completions.getFirst();
        JsonNode call = only(records, "ConverseStream");
        assertThat(completion.path("eventName").asString(), equalTo("ConverseStream"));
        assertThat(completion.path("eventSource").asString(), equalTo("bedrock.amazonaws.com"));
        assertThat(completion.path("awsRegion").asString(), equalTo(REGION.id()));
        assertThat(completion.path("readOnly").asBoolean(), equalTo(true));
        assertThat(completion.path("eventCategory").asString(), equalTo("Management"));
        assertThat(completion.path("userIdentity"), equalTo(call.path("userIdentity")));
        assertThat(completion.path("sourceIPAddress"), equalTo(call.path("sourceIPAddress")));
        assertThat(completion.path("userAgent"), equalTo(call.path("userAgent")));
        assertThat(completion.path("requestID").asString(), not(equalTo(call.path("requestID").asString())));
        assertThat(completion.path("requestParameters").isNull(), equalTo(true));
        JsonNode details = completion.path("serviceEventDetails");
        assertThat(details.path("parentRequestId").asString(), equalTo(call.path("requestID").asString()));
        JsonNode entries = details.path("AdditionalEventData").path("additionalEntries");
        assertThat(entries.path("inferenceRegion").asString(), equalTo(REGION.id()));
        // The stub backend's metadata event reports 10 input and 12 output tokens.
        assertThat(entries.path("inputTokens").asInt(), equalTo(10));
        assertThat(entries.path("outputTokens").asInt(), equalTo(12));
        assertThat(completion.path("resources").size(), equalTo(1));
        assertThat(completion.path("resources").path(0).path("type").asString(), equalTo("AWS::Bedrock::Model"));
        assertThat(completion.path("resources").path(0).path("ARN").asString(),
                equalTo("arn:aws:bedrock:us-east-1::foundation-model/" + MODEL));
        assertThat(call.path("eventType").asString(), equalTo("AwsApiCall"));
        assertThat(call.has("serviceEventDetails"), equalTo(false));
    }

    @Test
    void controlPlaneCallsAreRecordedWithTheirMembers() throws IOException {
        String account = account();
        String logs = startTrail(account);
        String name = "ct-guardrail-" + UUID.randomUUID().toString().substring(0, 8);

        try (BedrockClient bedrock = AwsTestClients.create(BedrockClient.builder(), account, REGION, baseUri)) {
            CreateGuardrailResponse created = bedrock.createGuardrail(request -> request.name(name)
                    .blockedInputMessaging(SECRET).blockedOutputsMessaging(SECRET)
                    .contentPolicyConfig(policy -> policy.filtersConfig(filter -> filter
                            .type(GuardrailContentFilterType.VIOLENCE).inputStrength(GuardrailFilterStrength.HIGH)
                            .outputStrength(GuardrailFilterStrength.HIGH))));
            String id = created.guardrailId();
            bedrock.getGuardrail(request -> request.guardrailIdentifier(id));
            bedrock.updateGuardrail(request -> request.guardrailIdentifier(id).name(name)
                    .blockedInputMessaging(SECRET).blockedOutputsMessaging(SECRET)
                    .contentPolicyConfig(policy -> policy.filtersConfig(filter -> filter
                            .type(GuardrailContentFilterType.VIOLENCE).inputStrength(GuardrailFilterStrength.HIGH)
                            .outputStrength(GuardrailFilterStrength.HIGH))));
            bedrock.listGuardrails(request -> request.maxResults(1000));
            bedrock.listFoundationModels(request -> request.byProvider("Anthropic"));
            bedrock.tagResource(request -> request.resourceARN(created.guardrailArn())
                    .tags(tag -> tag.key("team").value("ml")));
            bedrock.deleteGuardrail(request -> request.guardrailIdentifier(id));
            assertThrows(BedrockException.class, () -> bedrock.getGuardrail(request -> request
                    .guardrailIdentifier(id)));

            List<JsonNode> records = bedrockRecords(account, logs);
            assertThat(records.toString(), not(containsString(SECRET)));

            JsonNode create = only(records, "CreateGuardrail");
            assertThat(create.path("readOnly").asBoolean(true), equalTo(false));
            assertThat(create.path("requestParameters").path("name").asString(), equalTo(HIDDEN));
            assertThat(create.path("requestParameters").path("blockedInputMessaging").asString(), equalTo(HIDDEN));
            assertThat(create.path("requestParameters").path("contentPolicyConfig").path("filtersConfig").path(0)
                    .path("type").asString(), equalTo("VIOLENCE"));
            assertThat(create.path("responseElements").path("guardrailId").asString(), equalTo(id));
            assertThat(create.path("responseElements").path("guardrailArn").asString(),
                    equalTo(created.guardrailArn()));

            JsonNode get = records.stream().filter(record -> "GetGuardrail".equals(record.path("eventName")
                    .asString()) && !record.has("errorCode")).findFirst().orElseThrow();
            assertThat(get.path("readOnly").asBoolean(), equalTo(true));
            assertThat(get.path("requestParameters").path("guardrailIdentifier").asString(), equalTo(id));
            assertThat(get.path("responseElements").isNull(), equalTo(true));

            JsonNode update = only(records, "UpdateGuardrail");
            assertThat(update.path("requestParameters").path("guardrailIdentifier").asString(), equalTo(id));
            assertThat(update.path("requestParameters").path("name").asString(), equalTo(HIDDEN));
            assertThat(update.path("responseElements").path("version").asString(), equalTo("DRAFT"));
            assertThat(update.path("responseElements").path("updatedAt").asString(), containsString("T"));

            JsonNode list = only(records, "ListGuardrails");
            assertThat(list.path("readOnly").asBoolean(), equalTo(true));
            assertThat(list.path("requestParameters").path("maxResults").isNumber(), equalTo(true));
            assertThat(list.path("requestParameters").path("maxResults").asInt(), equalTo(1000));
            assertThat(only(records, "ListFoundationModels").path("requestParameters").path("byProvider")
                    .asString(), equalTo("Anthropic"));
            assertThat(only(records, "TagResource").path("requestParameters").path("tags").path(0).path("key")
                    .asString(), equalTo("team"));

            JsonNode delete = only(records, "DeleteGuardrail");
            assertThat(delete.path("requestParameters").path("guardrailIdentifier").asString(), equalTo(id));
            assertThat(delete.path("responseElements").isNull(), equalTo(true));

            JsonNode missing = records.stream().filter(record -> "GetGuardrail".equals(record.path("eventName")
                    .asString()) && record.has("errorCode")).findFirst().orElseThrow();
            assertThat(missing.path("errorCode").asString(), equalTo("ResourceNotFoundException"));
            assertThat(missing.path("requestParameters").path("guardrailIdentifier").asString(), equalTo(id));
            for (JsonNode record : records) {
                assertThat(record.path("eventSource").asString(), equalTo("bedrock.amazonaws.com"));
                assertThat(record.has("resources"), equalTo(false));
            }
        }
    }

    @Test
    void modelInvocationLoggingCallsAreRecordedWithTheirMembers() throws IOException {
        String account = account();
        String logs = startTrail(account);
        String bucket = "invocation-logs-" + UUID.randomUUID().toString().substring(0, 8);

        try (BedrockClient bedrock = AwsTestClients.create(BedrockClient.builder(), account, REGION, baseUri)) {
            bedrock.putModelInvocationLoggingConfiguration(request -> request.loggingConfig(config -> config
                    .s3Config(s3 -> s3.bucketName(bucket).keyPrefix("bedrock/"))
                    .textDataDeliveryEnabled(true)));
            bedrock.getModelInvocationLoggingConfiguration(request -> { });
            bedrock.deleteModelInvocationLoggingConfiguration(request -> { });
        }

        List<JsonNode> records = bedrockRecords(account, logs);
        JsonNode put = only(records, "PutModelInvocationLoggingConfiguration");
        assertThat(put.path("readOnly").asBoolean(true), equalTo(false));
        JsonNode config = put.path("requestParameters").path("loggingConfig");
        assertThat(config.path("s3Config").path("bucketName").asString(), equalTo(bucket));
        assertThat(config.path("s3Config").path("keyPrefix").asString(), equalTo("bedrock/"));
        assertThat(config.path("textDataDeliveryEnabled").asBoolean(false), equalTo(true));
        JsonNode get = only(records, "GetModelInvocationLoggingConfiguration");
        assertThat(get.path("readOnly").asBoolean(), equalTo(true));
        assertThat(get.path("responseElements").isNull(), equalTo(true));
        JsonNode delete = only(records, "DeleteModelInvocationLoggingConfiguration");
        assertThat(delete.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(delete.path("responseElements").isNull(), equalTo(true));
    }

    @Test
    void aRefusedCallIsRecordedWithItsMembers() throws IOException {
        String account = account();
        String logs = startTrail(account);
        String user = "ct-user-" + UUID.randomUUID().toString().substring(0, 8);
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);

        try (BedrockClient bedrock = AwsTestClients.create(BedrockClient.builder(), credentials.accessKeyId(),
                credentials.secretAccessKey(), REGION, baseUri)) {
            BedrockException error = assertThrows(BedrockException.class, () -> bedrock.deleteGuardrail(request ->
                    request.guardrailIdentifier("abcd1234efgh")));
            assertThat(error.statusCode(), equalTo(403));
        }
        given().port(baseUri.getPort()).contentType("application/json")
                .header("Authorization", auth(credentials.accessKeyId(), "bedrock"))
                .body("{\"messages\":[{\"role\":\"user\",\"content\":[{\"text\":\"hi\"}]}]}")
                .when().post("/model/" + MODEL + "/converse").then().statusCode(403);

        List<JsonNode> records = bedrockRecords(account, logs);
        JsonNode refused = only(records, "DeleteGuardrail");
        assertThat(refused.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refused.path("errorMessage").asString(), containsString("bedrock:DeleteGuardrail"));
        assertThat(refused.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(refused.path("requestParameters").path("guardrailIdentifier").asString(), equalTo("abcd1234efgh"));
        assertThat(refused.path("responseElements").isNull(), equalTo(true));
        JsonNode converse = only(records, "Converse");
        assertThat(converse.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(converse.path("errorMessage").asString(), containsString("is not authorized to perform"));
        assertThat(converse.path("requestParameters").path("modelId").asString(), equalTo(MODEL));
    }

    private Response runtime(String account, String call, String body) {
        return given().port(baseUri.getPort()).contentType("application/json")
                .header("Authorization", auth(account, "bedrock")).body(body)
                .when().post("/model/" + MODEL + "/" + call);
    }

    private static String account() {
        return "6615" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    /** Starts a trail of {@code account} logging to a new bucket, and returns the bucket. */
    private String startTrail(String account) {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-bedrock-logs-" + suffix;
        String trail = "ct-bedrock-" + suffix;
        given().port(baseUri.getPort()).header("Authorization", auth(account, "s3"))
                .when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth(account, "s3"), bucket));
        cloudTrail(account, "CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + bucket + "\"}");
        cleanup.register(() -> cloudTrail(account, "DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        cloudTrail(account, "StartLogging", "{\"Name\":\"" + trail + "\"}");
        return bucket;
    }

    private static void cloudTrail(String account, String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), action, body).then().statusCode(200);
    }

    /** The Amazon Bedrock records of {@code account}, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> bedrockRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> "bedrock.amazonaws.com".equals(record.path("eventSource").asString()))
                .toList();
    }

    /** The one record of a call named {@code eventName}, the successful one when it failed too. */
    private static JsonNode only(List<JsonNode> records, String eventName) {
        List<JsonNode> calls = records.stream()
                .filter(record -> eventName.equals(record.path("eventName").asString())
                        && "AwsApiCall".equals(record.path("eventType").asString()))
                .toList();
        List<JsonNode> found = calls.stream().filter(record -> !record.has("errorCode")).toList();
        if (found.isEmpty()) {
            found = calls;
        }
        assertThat(eventName + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}
