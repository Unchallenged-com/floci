package io.floci.aws.services.lambda;

import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.LambdaCodeFixtures;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.lambda.LambdaClient;
import software.amazon.awssdk.services.lambda.model.InvocationType;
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

/**
 * Lambda's {@code Invoke} reaches a trail's log files as a CloudTrail data event when a selector selects the
 * function, and never the event history. The expected records follow records of 2026 of {@code Invoke} calls:
 * the function's ARN, qualified as the call qualifies it, the invocation type the call names, the version that ran,
 * and no payload.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class LambdaCloudTrailDataEventsIntegrationTest {

    private static final Region REGION = Region.US_EAST_1;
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
    void invokeIsRecordedAsADataEventWithTheVersionThatRan() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-lambdad-logs-" + suffix;
        String name = "ct-fn-" + suffix;
        String functionArn = "arn:aws:lambda:" + REGION.id() + ":" + account + ":function:" + name;
        startTrail(account, "ct-lambdad-" + suffix, logs, """
                [{"Name":"function","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::Lambda::Function"]},
                  {"Field":"resources.ARN","Equals":["%s"]}]}]""".formatted(functionArn), null);

        try (LambdaClient lambda = AwsTestClients.create(LambdaClient.builder(), account, REGION, baseUri)) {
            createFunction(lambda, account, name);
            lambda.publishVersion(request -> request.functionName(name));
            lambda.createAlias(request -> request.functionName(name).name("live").functionVersion("1"));
            SdkBytes payload = SdkBytes.fromUtf8String("{\"secret\":\"" + SECRET + "\"}");

            lambda.invoke(request -> request.functionName(name).invocationType(InvocationType.REQUEST_RESPONSE)
                    .payload(payload));
            lambda.invoke(request -> request.functionName(name).invocationType(InvocationType.DRY_RUN)
                    .payload(payload));
            lambda.invoke(request -> request.functionName(name).qualifier("live")
                    .invocationType(InvocationType.EVENT).payload(payload));
            lambda.invoke(request -> request.functionName(name).qualifier("1")
                    .invocationType(InvocationType.DRY_RUN).payload(payload));
            invokeWithoutType(account, name);
        }

        List<JsonNode> invokes = lambdaRecords(account, logs, "Invoke");
        assertThat(invokes.toString(), not(containsString(SECRET)));
        assertThat(invokes, hasSize(5));
        for (JsonNode invoke : invokes) {
            assertThat(invoke.path("eventCategory").asString(), equalTo("Data"));
            assertThat(invoke.path("managementEvent").asBoolean(true), equalTo(false));
            assertThat(invoke.path("readOnly").asBoolean(true), equalTo(false));
            assertThat(invoke.path("responseElements").isNull(), equalTo(true));
            assertThat(invoke.path("userIdentity").path("accountId").asString(), equalTo(account));
            // The function is named by its unqualified ARN, whatever the call invoked.
            assertThat(invoke.path("resources").toString(), equalTo("""
                    [{"accountId":"%s","type":"AWS::Lambda::Function","ARN":"%s"}]"""
                    .formatted(account, functionArn)));
        }

        JsonNode sync = invoked(invokes, "RequestResponse", null);
        assertThat(sync.path("requestParameters").toString(), equalTo("""
                {"functionName":"%s","invocationType":"RequestResponse"}""".formatted(functionArn)));
        assertThat(sync.path("additionalEventData").toString(), equalTo("""
                {"customerEniId":"","functionVersion":"%s:$LATEST"}""".formatted(functionArn)));

        JsonNode dryRun = invoked(invokes, "DryRun", null);
        assertThat(dryRun.path("additionalEventData").toString(), equalTo("""
                {"functionVersion":"%s:$LATEST"}""".formatted(functionArn)));

        JsonNode alias = invoked(invokes, "Event", "live");
        assertThat(alias.path("requestParameters").toString(), equalTo("""
                {"functionName":"%s:live","invocationType":"Event","qualifier":"live"}""".formatted(functionArn)));
        assertThat(alias.path("additionalEventData").toString(), equalTo("""
                {"functionVersion":"%s:1"}""".formatted(functionArn)));

        JsonNode version = invoked(invokes, "DryRun", "1");
        assertThat(version.path("requestParameters").path("functionName").asString(), equalTo(functionArn + ":1"));
        assertThat(version.path("additionalEventData").path("functionVersion").asString(),
                equalTo(functionArn + ":1"));

        // A call that names no invocation type is recorded without one, and runs synchronously.
        JsonNode untyped = invokes.stream()
                .filter(record -> !record.path("requestParameters").has("invocationType")).findFirst().orElseThrow();
        assertThat(untyped.path("requestParameters").toString(), equalTo("""
                {"functionName":"%s"}""".formatted(functionArn)));
        assertThat(untyped.path("additionalEventData").path("customerEniId").asString(), equalTo(""));
    }

    @Test
    void aBasicSelectorSelectsAFunctionByItsExactArnOrEveryFunctionByThePrefix() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String name = "ct-fn-" + suffix;
        String other = name + "2";
        String functionArn = "arn:aws:lambda:" + REGION.id() + ":" + account + ":function:" + name;
        String exactLogs = "ct-lambdab-logs-" + suffix;
        String prefixLogs = "ct-lambdap-logs-" + suffix;
        startTrail(account, "ct-lambdab-" + suffix, exactLogs, null, """
                [{"ReadWriteType":"All","IncludeManagementEvents":false,
                  "DataResources":[{"Type":"AWS::Lambda::Function","Values":["%s"]}]}]""".formatted(functionArn));
        startTrail(account, "ct-lambdap-" + suffix, prefixLogs, null, """
                [{"ReadWriteType":"All","IncludeManagementEvents":false,
                  "DataResources":[{"Type":"AWS::Lambda::Function","Values":["arn:aws:lambda"]}]}]""");

        try (LambdaClient lambda = AwsTestClients.create(LambdaClient.builder(), account, REGION, baseUri)) {
            createFunction(lambda, account, name);
            createFunction(lambda, account, other);
            lambda.invoke(request -> request.functionName(name).invocationType(InvocationType.DRY_RUN));
            lambda.invoke(request -> request.functionName(other).invocationType(InvocationType.DRY_RUN));
        }

        // "Lambda function ARNs are exact": the trail that names one function does not log helloworld2's calls.
        List<JsonNode> exact = lambdaRecords(account, exactLogs, "Invoke");
        assertThat(exact, hasSize(1));
        assertThat(exact.getFirst().path("resources").path(0).path("ARN").asString(), equalTo(functionArn));
        assertThat(lambdaRecords(account, prefixLogs, "Invoke"), hasSize(2));
    }

    @Test
    void invokeNeedsASelectorAndStaysOutOfTheEventHistory() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-lambdan-logs-" + suffix;
        String name = "ct-fn-" + suffix;
        startTrail(account, "ct-lambdan-" + suffix, logs, null, null);

        try (LambdaClient lambda = AwsTestClients.create(LambdaClient.builder(), account, REGION, baseUri)) {
            createFunction(lambda, account, name);
            lambda.invoke(request -> request.functionName(name).invocationType(InvocationType.DRY_RUN));
        }

        assertThat(lambdaRecords(account, logs, "Invoke"), hasSize(0));
        assertThat(CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), "LookupEvents", """
                {"LookupAttributes":[{"AttributeKey":"EventName","AttributeValue":"Invoke"}]}""")
                .then().statusCode(200).extract().jsonPath().getList("Events"), hasSize(0));
    }

    private void createFunction(LambdaClient lambda, String account, String name) {
        byte[] archive = LambdaCodeFixtures.nodeJsZip("exports.handler = async () => 'ok';");
        lambda.createFunction(request -> request.functionName(name).runtime("nodejs22.x")
                .handler("index.handler").role("arn:aws:iam::" + account + ":role/ct")
                .code(code -> code.zipFile(SdkBytes.fromByteArray(archive))));
        cleanup.register(() -> lambda(account).deleteFunction(request -> request.functionName(name)));
    }

    private LambdaClient lambda(String account) {
        return AwsTestClients.create(LambdaClient.builder(), account, REGION, baseUri);
    }

    /** An Invoke without the X-Amz-Invocation-Type header, as an SDK that leaves the type to its default sends. */
    private void invokeWithoutType(String account, String name) {
        given().port(baseUri.getPort())
                .header("Authorization", auth(account, REGION.id(), "lambda"))
                .contentType("application/json")
                .body("{}")
                .when().post("/2015-03-31/functions/" + name + "/invocations")
                .then().statusCode(200);
    }

    private static JsonNode invoked(List<JsonNode> invokes, String type, String qualifier) {
        List<JsonNode> found = invokes.stream()
                .filter(record -> type.equals(record.path("requestParameters").path("invocationType").asString()))
                .filter(record -> qualifier == null
                        ? !record.path("requestParameters").has("qualifier")
                        : qualifier.equals(record.path("requestParameters").path("qualifier").asString()))
                .toList();
        assertThat(type + " " + qualifier + " in " + invokes, found, hasSize(1));
        return found.getFirst();
    }

    private static String account() {
        return "6614" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private void startTrail(String account, String trail, String bucket, String advancedSelectors,
                            String basicSelectors) {
        given().port(baseUri.getPort()).header("Authorization", auth(account, "s3"))
                .when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth(account, "s3"), bucket));
        cloudTrail(account, "CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + bucket + "\"}");
        cleanup.register(() -> cloudTrail(account, "DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        if (advancedSelectors != null) {
            cloudTrail(account, "PutEventSelectors", "{\"TrailName\":\"" + trail + "\",\"AdvancedEventSelectors\":"
                    + advancedSelectors + "}");
        }
        if (basicSelectors != null) {
            cloudTrail(account, "PutEventSelectors", "{\"TrailName\":\"" + trail + "\",\"EventSelectors\":"
                    + basicSelectors + "}");
        }
        cloudTrail(account, "StartLogging", "{\"Name\":\"" + trail + "\"}");
    }

    private static void cloudTrail(String account, String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), action, body).then().statusCode(200);
    }

    /** The Lambda records named {@code eventName} of {@code account}, read from the log files in {@code bucket}. */
    private List<JsonNode> lambdaRecords(String account, String bucket, String eventName) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> "lambda.amazonaws.com".equals(record.path("eventSource").asString()))
                .filter(record -> eventName.equals(record.path("eventName").asString()))
                .toList();
    }
}
