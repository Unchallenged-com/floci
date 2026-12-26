package io.floci.aws.services.cloudformation;

import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.CfnStackWaits;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudformation.CloudFormationClient;
import software.amazon.awssdk.services.cloudformation.model.AlreadyExistsException;
import software.amazon.awssdk.services.cloudformation.model.Capability;
import software.amazon.awssdk.services.cloudformation.model.ChangeSetType;
import software.amazon.awssdk.services.cloudformation.model.CreateChangeSetResponse;
import software.amazon.awssdk.services.cloudformation.model.Parameter;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * CloudFormation's own API calls reach a trail's log files under their own names, as the caller's calls: the
 * request's members as botocore's model names them, with the parameters' keys but not their values and without the
 * template body, the stack ID a create or an update answers, null for a read and for a call that answers nothing.
 */
@QuarkusTest
class CloudFormationCloudTrailIntegrationTest {

    private static final Region REGION = Region.US_EAST_1;
    private static final String EVENT_SOURCE = "cloudformation.amazonaws.com";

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
    void stackCallsAreRecordedWithParameterKeysAndWithoutTheTemplateBody() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-cfn-logs-" + suffix;
        startTrail(account, "ct-cfn-" + suffix, logs);
        String stack = "ct-cfn-stack-" + suffix;
        String firstValue = "ct-cfn-queue-" + suffix;
        String secondValue = "ct-cfn-renamed-" + suffix;
        String marker = "TemplateMarker" + suffix.replace("-", "");

        String stackId;
        try (CloudFormationClient cfn = AwsTestClients.create(CloudFormationClient.builder(), account, REGION,
                baseUri)) {
            stackId = cfn.createStack(request -> request.stackName(stack).templateBody(template(marker))
                    .parameters(Parameter.builder().parameterKey("QueueName").parameterValue(firstValue).build())
                    .capabilities(Capability.CAPABILITY_IAM)).stackId();
            CfnStackWaits.awaitStatus(cfn, stack, "CREATE_COMPLETE");
            assertThrows(AlreadyExistsException.class,
                    () -> cfn.createStack(request -> request.stackName(stack).templateBody(template(marker))
                            .parameters(Parameter.builder().parameterKey("QueueName").parameterValue(firstValue)
                                    .build())));
            cfn.updateStack(request -> request.stackName(stack).templateBody(template(marker))
                    .parameters(Parameter.builder().parameterKey("QueueName").parameterValue(secondValue).build()));
            CfnStackWaits.awaitStatus(cfn, stack, "UPDATE_COMPLETE");
            cfn.getTemplate(request -> request.stackName(stack));
            cfn.deleteStack(request -> request.stackName(stack));
            CfnStackWaits.awaitStatus(cfn, stackId, "DELETE_COMPLETE");
        }

        List<JsonNode> records = cloudFormationRecords(account, logs);
        for (JsonNode record : records) {
            assertThat(record.toString(), not(containsString(firstValue)));
            assertThat(record.toString(), not(containsString(secondValue)));
            assertThat(record.toString(), not(containsString(marker)));
        }

        List<JsonNode> creates = named(records, "CreateStack");
        assertThat(creates, hasSize(2));
        JsonNode create = creates.stream().filter(record -> !record.has("errorCode")).findFirst().orElseThrow();
        assertThat(create.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(create.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(create.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(create.path("eventType").asString(), equalTo("AwsApiCall"));
        assertThat(create.path("awsRegion").asString(), equalTo(REGION.id()));
        JsonNode created = create.path("requestParameters");
        assertThat(created.path("stackName").asString(), equalTo(stack));
        assertThat(created.has("templateBody"), equalTo(false));
        assertThat(created.path("parameters").size(), equalTo(1));
        assertThat(created.path("parameters").get(0).path("parameterKey").asString(), equalTo("QueueName"));
        assertThat(created.path("parameters").get(0).has("parameterValue"), equalTo(false));
        assertThat(created.path("capabilities").get(0).asString(), equalTo("CAPABILITY_IAM"));
        assertThat(create.path("responseElements").path("stackId").asString(), equalTo(stackId));

        JsonNode duplicate = creates.stream().filter(record -> record.has("errorCode")).findFirst().orElseThrow();
        assertThat(duplicate.path("errorCode").asString(), equalTo("AlreadyExistsException"));
        assertThat(duplicate.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(duplicate.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(duplicate.path("errorMessage").asString().isEmpty(), equalTo(false));
        assertThat(duplicate.path("requestParameters").path("stackName").asString(), equalTo(stack));
        assertThat(duplicate.path("responseElements").isNull(), equalTo(true));

        JsonNode update = only(records, "UpdateStack");
        assertThat(update.path("requestParameters").path("stackName").asString(), equalTo(stack));
        assertThat(update.path("requestParameters").has("templateBody"), equalTo(false));
        assertThat(update.path("requestParameters").path("parameters").get(0).path("parameterKey").asString(),
                equalTo("QueueName"));
        assertThat(update.path("responseElements").path("stackId").asString(), equalTo(stackId));

        JsonNode read = only(records, "GetTemplate");
        assertThat(read.path("readOnly").asBoolean(), equalTo(true));
        assertThat(read.path("requestParameters").path("stackName").asString(), equalTo(stack));
        assertThat(read.path("responseElements").isNull(), equalTo(true));

        JsonNode delete = only(records, "DeleteStack");
        assertThat(delete.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(delete.path("requestParameters").path("stackName").asString(), equalTo(stack));
        assertThat(delete.path("responseElements").isNull(), equalTo(true));
    }

    @Test
    void aCallFlociDoesNotServeIsNotRecorded() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-cfn-unserved-" + suffix;
        startTrail(account, "ct-cfn-unserved-" + suffix, logs);

        // A call AWS serves and Floci does not: Floci's own refusal is no answer AWS records.
        given().port(baseUri.getPort()).header("Authorization", auth(account, REGION.id(), "cloudformation"))
                .contentType("application/x-www-form-urlencoded").formParam("Action", "ListTypes")
                .formParam("Version", "2010-05-15")
                .when().post("/").then().statusCode(400);
        try (CloudFormationClient cfn = AwsTestClients.create(CloudFormationClient.builder(), account, REGION,
                baseUri)) {
            cfn.listStacks();
        }

        List<JsonNode> records = cloudFormationRecords(account, logs);
        assertThat(named(records, "ListTypes"), empty());
        JsonNode list = only(records, "ListStacks");
        assertThat(list.path("readOnly").asBoolean(), equalTo(true));
        assertThat(list.path("requestParameters").isNull(), equalTo(true));
        assertThat(list.path("responseElements").isNull(), equalTo(true));
    }

    @Test
    void changeSetCallsReachEventHistoryWithoutATrail() {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String stack = "ct-cfn-history-" + suffix;
        String changeSet = "ct-cfn-change-" + suffix;
        String marker = "HistoryMarker" + suffix.replace("-", "");

        CreateChangeSetResponse created;
        try (CloudFormationClient cfn = AwsTestClients.create(CloudFormationClient.builder(), account, REGION,
                baseUri)) {
            created = cfn.createChangeSet(request -> request.stackName(stack).changeSetName(changeSet)
                    .changeSetType(ChangeSetType.CREATE).templateBody(template(marker))
                    .parameters(Parameter.builder().parameterKey("QueueName").parameterValue("q-" + suffix).build()));
            CfnStackWaits.awaitStatus(cfn, stack, "REVIEW_IN_PROGRESS");
        }

        List<String> events = CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), "LookupEvents",
                        "{\"LookupAttributes\":[{\"AttributeKey\":\"EventName\","
                                + "\"AttributeValue\":\"CreateChangeSet\"}]}")
                .then().statusCode(200).extract().jsonPath().getList("Events.CloudTrailEvent", String.class);
        List<String> ours = events.stream().filter(event -> event.contains("\"eventSource\":\"" + EVENT_SOURCE + "\"")
                && event.contains("\"changeSetName\":\"" + changeSet + "\"")).toList();
        assertThat(ours, hasSize(1));
        assertThat(ours.getFirst(), containsString("\"changeSetType\":\"CREATE\""));
        assertThat(ours.getFirst(), containsString("\"id\":\"" + created.id() + "\""));
        assertThat(ours.getFirst(), containsString("\"stackId\":\"" + created.stackId() + "\""));
        assertThat(ours.getFirst(), not(containsString(marker)));
        assertThat(ours.getFirst(), not(containsString("q-" + suffix)));
    }

    private static String template(String marker) {
        return "{\"Description\":\"" + marker + "\",\"Parameters\":{\"QueueName\":{\"Type\":\"String\"}},"
                + "\"Resources\":{\"Q\":{\"Type\":\"AWS::SQS::Queue\","
                + "\"Properties\":{\"QueueName\":{\"Ref\":\"QueueName\"}}}}}";
    }

    private static String account() {
        return "6647" + String.format("%08d", (int) (Math.random() * 100_000_000));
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

    /** The CloudFormation records of {@code account}, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> cloudFormationRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> EVENT_SOURCE.equals(record.path("eventSource").asString()))
                .toList();
    }

    private static List<JsonNode> named(List<JsonNode> records, String eventName) {
        return records.stream().filter(record -> eventName.equals(record.path("eventName").asString())).toList();
    }

    private static JsonNode only(List<JsonNode> records, String eventName) {
        List<JsonNode> found = named(records, eventName);
        assertThat(eventName + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}
