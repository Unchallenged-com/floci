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
import software.amazon.awssdk.services.lambda.model.CreateEventSourceMappingResponse;
import software.amazon.awssdk.services.lambda.model.InvocationType;
import software.amazon.awssdk.services.lambda.model.InvokeResponse;
import software.amazon.awssdk.services.lambda.model.TooManyRequestsException;
import software.amazon.awssdk.services.sqs.SqsClient;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.awaitility.Awaitility.await;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;

/**
 * Lambda's {@code Invoke} reaches a trail's log files as a CloudTrail data event when a selector selects the
 * function, and never the event history. The expected records follow records of 2026 of {@code Invoke} calls:
 * the function's ARN, qualified as the call qualifies it, the invocation type the call names, the version that ran,
 * and no payload. The {@code InvokeExecution} records of an asynchronous invocation and the {@code Invoke} records of
 * an event source mapping follow records of 2026 of those calls: Lambda's own, {@code AWSService} identity, carrying
 * the source of the invocation in {@code sourceArn}.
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

    @Test
    void anAsynchronousInvokeIsFollowedByLambdasInvokeExecutionForEachAttempt() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-lambdae-logs-" + suffix;
        String name = "ct-fn-" + suffix;
        String functionArn = "arn:aws:lambda:" + REGION.id() + ":" + account + ":function:" + name;
        startTrail(account, "ct-lambdae-" + suffix, logs, """
                [{"Name":"function","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::Lambda::Function"]},
                  {"Field":"resources.ARN","Equals":["%s"]}]}]""".formatted(functionArn), null);

        String failing;
        String succeeding;
        try (LambdaClient lambda = AwsTestClients.create(LambdaClient.builder(), account, REGION, baseUri)) {
            createFunction(lambda, account, name, WORKER);
            lambda.publishVersion(request -> request.functionName(name));
            lambda.createAlias(request -> request.functionName(name).name("live").functionVersion("1"));
            lambda.putFunctionEventInvokeConfig(request -> request.functionName(name).qualifier("live")
                    .maximumRetryAttempts(1));

            // One attempt and one retry: the function fails both.
            failing = lambda.invoke(request -> request.functionName(name).qualifier("live")
                    .invocationType(InvocationType.EVENT).payload(SdkBytes.fromUtf8String("{\"fail\":true}")))
                    .responseMetadata().requestId();
            succeeding = lambda.invoke(request -> request.functionName(name).invocationType(InvocationType.EVENT)
                    .payload(SdkBytes.fromUtf8String("{}"))).responseMetadata().requestId();
            // Neither a synchronous invocation nor a dry run is executed asynchronously.
            lambda.invoke(request -> request.functionName(name).invocationType(InvocationType.REQUEST_RESPONSE)
                    .payload(SdkBytes.fromUtf8String("{}")));
            lambda.invoke(request -> request.functionName(name).invocationType(InvocationType.DRY_RUN));
        }

        List<JsonNode> executions = awaitRecords(account, logs, "InvokeExecution", 3);
        assertThat(executions, hasSize(3));
        for (JsonNode execution : executions) {
            assertThat(execution.path("userIdentity").toString(), equalTo("""
                    {"type":"AWSService","invokedBy":"lambda.amazonaws.com"}"""));
            assertThat(execution.path("sourceIPAddress").asString(), equalTo("lambda.amazonaws.com"));
            assertThat(execution.path("userAgent").asString(), equalTo("lambda.amazonaws.com"));
            assertThat(execution.path("eventCategory").asString(), equalTo("Data"));
            assertThat(execution.path("managementEvent").asBoolean(true), equalTo(false));
            assertThat(execution.path("readOnly").asBoolean(true), equalTo(false));
            assertThat(execution.path("responseElements").isNull(), equalTo(true));
            assertThat(execution.path("sharedEventID").asString().isEmpty(), equalTo(false));
            assertThat(execution.has("tlsDetails"), equalTo(false));
            assertThat(execution.path("resources").toString(), equalTo("""
                    [{"accountId":"%s","type":"AWS::Lambda::Function","ARN":"%s"}]"""
                    .formatted(account, functionArn)));
        }

        // Each attempt of the event names the function as the call named it, and carries the call's request ID.
        List<JsonNode> retried = executions.stream()
                .filter(record -> failing.equals(record.path("requestID").asString())).toList();
        assertThat(retried, hasSize(2));
        for (JsonNode attempt : retried) {
            assertThat(attempt.path("requestParameters").toString(), equalTo("""
                    {"functionName":"%1$s:live","sourceArn":"%1$s:live","logType":"None",\
                    "contentType":"application/json","sourceAccount":"%2$s"}""".formatted(functionArn, account)));
            assertThat(attempt.path("additionalEventData").toString(), equalTo("""
                    {"customerEniId":"","functionVersion":"%s:1"}""".formatted(functionArn)));
        }
        JsonNode unqualified = executions.stream()
                .filter(record -> succeeding.equals(record.path("requestID").asString())).findFirst().orElseThrow();
        assertThat(unqualified.path("requestParameters").toString(), equalTo("""
                {"functionName":"%1$s","sourceArn":"%1$s","logType":"None",\
                "contentType":"application/json","sourceAccount":"%2$s"}""".formatted(functionArn, account)));
        assertThat(unqualified.path("additionalEventData").toString(), equalTo("""
                {"customerEniId":"","functionVersion":"%s:$LATEST"}""".formatted(functionArn)));

        // The caller's Invoke carries the request ID its answer gave, which the executions share.
        List<JsonNode> invokes = lambdaRecords(account, logs, "Invoke");
        assertThat(invokes.stream().filter(record -> failing.equals(record.path("requestID").asString())).toList(),
                hasSize(1));
        assertThat(invokes.stream().filter(record -> succeeding.equals(record.path("requestID").asString())).toList(),
                hasSize(1));
    }

    @Test
    void anAttemptThatFindsTheFunctionsConcurrencyInUseIsAnInvokeExecutionWithoutAnEni() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-lambdat-logs-" + suffix;
        String name = "ct-fn-" + suffix;
        String functionArn = "arn:aws:lambda:" + REGION.id() + ":" + account + ":function:" + name;
        startTrail(account, "ct-lambdat-" + suffix, logs, null, """
                [{"ReadWriteType":"All","IncludeManagementEvents":false,
                  "DataResources":[{"Type":"AWS::Lambda::Function","Values":["%s"]}]}]""".formatted(functionArn));

        String queued;
        try (LambdaClient lambda = AwsTestClients.create(LambdaClient.builder(), account, REGION, baseUri)) {
            createFunction(lambda, account, name, WORKER);
            lambda.putFunctionConcurrency(request -> request.functionName(name).reservedConcurrentExecutions(1));
            // The one slot stays in use while the event is first attempted.
            CompletableFuture<InvokeResponse> blocker = CompletableFuture.supplyAsync(() -> lambda.invoke(request ->
                    request.functionName(name).invocationType(InvocationType.REQUEST_RESPONSE)
                            .payload(SdkBytes.fromUtf8String("{\"sleep\":6000}"))));
            await().atMost(Duration.ofSeconds(30)).until(() -> busy(lambda, name));
            queued = lambda.invoke(request -> request.functionName(name).invocationType(InvocationType.EVENT)
                    .payload(SdkBytes.fromUtf8String("{}"))).responseMetadata().requestId();
            blocker.join();
        }

        List<JsonNode> attempts = await().atMost(Duration.ofSeconds(90)).until(() -> {
            List<JsonNode> found = lambdaRecords(account, logs, "InvokeExecution").stream()
                    .filter(record -> queued.equals(record.path("requestID").asString())).toList();
            return found.stream().anyMatch(record -> record.path("additionalEventData").has("customerEniId"))
                    ? found : null;
        }, found -> found != null);
        List<JsonNode> throttled = attempts.stream()
                .filter(record -> !record.path("additionalEventData").has("customerEniId")).toList();
        assertThat(throttled.size(), greaterThanOrEqualTo(1));
        assertThat(throttled.getFirst().path("additionalEventData").toString(), equalTo("""
                {"functionVersion":"%s:$LATEST"}""".formatted(functionArn)));
        assertThat(attempts.size() - throttled.size(), equalTo(1));
    }

    @Test
    void anEventSourceMappingsInvokeIsLambdasOwnWithTheMappingAsItsSource() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-lambdam-logs-" + suffix;
        String name = "ct-fn-" + suffix;
        String queue = "ct-q-" + suffix;
        String functionArn = "arn:aws:lambda:" + REGION.id() + ":" + account + ":function:" + name;
        startTrail(account, "ct-lambdam-" + suffix, logs, """
                [{"Name":"function","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::Lambda::Function"]}]}]""", null);

        // Lambda refuses to map a queue to a function whose execution role may not read it.
        String role = EnforcementFixtures.createRole(cleanup, baseUri.getPort(), account, "/", "ct-esm-role-" + suffix,
                "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":"
                        + "{\"Service\":\"lambda.amazonaws.com\"},\"Action\":\"sts:AssumeRole\"}]}",
                "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"sqs:ReceiveMessage\","
                        + "\"sqs:DeleteMessage\",\"sqs:GetQueueAttributes\"],\"Resource\":\"*\"}]}");

        String mappingArn;
        try (LambdaClient lambda = AwsTestClients.create(LambdaClient.builder(), account, REGION, baseUri);
             SqsClient sqs = AwsTestClients.create(SqsClient.builder(), account, REGION, baseUri)) {
            createFunction(lambda, account, name, WORKER, role);
            String queueUrl = sqs.createQueue(request -> request.queueName(queue)).queueUrl();
            cleanup.register(() -> sqs(account).deleteQueue(request -> request.queueUrl(queueUrl)));
            String queueArn = "arn:aws:sqs:" + REGION.id() + ":" + account + ":" + queue;
            CreateEventSourceMappingResponse mapping = lambda.createEventSourceMapping(request -> request
                    .functionName(name).eventSourceArn(queueArn).batchSize(1));
            mappingArn = mapping.eventSourceMappingArn();
            cleanup.register(() -> lambda(account).deleteEventSourceMapping(request -> request.uuid(mapping.uuid())));
            sqs.sendMessage(request -> request.queueUrl(queueUrl).messageBody("{\"secret\":\"" + SECRET + "\"}"));
        }

        List<JsonNode> invokes = awaitRecords(account, logs, "Invoke", 1);
        assertThat(invokes.toString(), not(containsString(SECRET)));
        assertThat(invokes, hasSize(1));
        JsonNode invoke = invokes.getFirst();
        assertThat(invoke.path("userIdentity").toString(), equalTo("""
                {"type":"AWSService","invokedBy":"lambda.amazonaws.com"}"""));
        assertThat(invoke.path("sourceIPAddress").asString(), equalTo("lambda.amazonaws.com"));
        assertThat(invoke.path("userAgent").asString(), equalTo("lambda.amazonaws.com"));
        assertThat(invoke.path("requestParameters").toString(), equalTo("""
                {"functionName":"%s","invocationType":"RequestResponse","sourceArn":"%s","logType":"None",\
                "contentType":"application/json","sourceAccount":"%s"}""".formatted(functionArn, mappingArn, account)));
        assertThat(invoke.path("responseElements").isNull(), equalTo(true));
        assertThat(invoke.path("additionalEventData").toString(), equalTo("""
                {"customerEniId":"","functionVersion":"%s:$LATEST"}""".formatted(functionArn)));
        assertThat(invoke.path("sharedEventID").asString().isEmpty(), equalTo(false));
        assertThat(invoke.has("tlsDetails"), equalTo(false));
        assertThat(invoke.path("resources").toString(), equalTo("""
                [{"accountId":"%s","type":"AWS::Lambda::Function","ARN":"%s"}]""".formatted(account, functionArn)));
    }

    /** A function that sleeps for {@code sleep} milliseconds and fails when the event says {@code fail}. */
    private static final String WORKER = """
            exports.handler = async (event) => {
              if (event.sleep) { await new Promise((resolve) => setTimeout(resolve, event.sleep)); }
              if (event.fail) { throw new Error('failed as asked'); }
              return 'ok';
            };""";

    /** Whether the function's one slot is taken: a dry run passes, a synchronous call is turned away. */
    private static boolean busy(LambdaClient lambda, String name) {
        try {
            lambda.invoke(request -> request.functionName(name).invocationType(InvocationType.REQUEST_RESPONSE)
                    .payload(SdkBytes.fromUtf8String("{}")));
            return false;
        } catch (TooManyRequestsException throttled) {
            return true;
        }
    }

    private List<JsonNode> awaitRecords(String account, String bucket, String eventName, int count) {
        return await().atMost(Duration.ofSeconds(90)).pollInterval(Duration.ofSeconds(1)).until(() -> {
            try {
                return lambdaRecords(account, bucket, eventName);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }, records -> records.size() >= count);
    }

    private SqsClient sqs(String account) {
        return AwsTestClients.create(SqsClient.builder(), account, REGION, baseUri);
    }

    private void createFunction(LambdaClient lambda, String account, String name, String source) {
        createFunction(lambda, account, name, source, "arn:aws:iam::" + account + ":role/ct");
    }

    private void createFunction(LambdaClient lambda, String account, String name, String source, String role) {
        byte[] archive = LambdaCodeFixtures.nodeJsZip(source);
        lambda.createFunction(request -> request.functionName(name).runtime("nodejs22.x")
                .handler("index.handler").role(role).timeout(30)
                .code(code -> code.zipFile(SdkBytes.fromByteArray(archive))));
        cleanup.register(() -> lambda(account).deleteFunction(request -> request.functionName(name)));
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
