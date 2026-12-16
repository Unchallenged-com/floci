package io.floci.aws.services.sns;

import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.ValidatableResponse;
import io.restassured.specification.RequestSpecification;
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
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;

/**
 * SNS's {@code Publish} and {@code PublishBatch} reach a trail's log files as CloudTrail data events when an advanced
 * event selector selects the {@code AWS::SNS::Topic} resource type, over either protocol, and never the event
 * history. The expected records follow the SNS guide's examples and records of 2026: the message, its subject and
 * its attributes hidden, the topic in {@code resources}.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class SnsCloudTrailDataEventsIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String HIDDEN = "HIDDEN_DUE_TO_SECURITY_REASONS";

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
    void publishCallsAreRecordedAsDataEventsWithTheirMessagesHidden() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-snsd-logs-" + suffix;
        String topicArn = createTopic(account, "ct-data-" + suffix);
        startTrail(account, "ct-snsd-" + suffix, logs, """
                [{"Name":"topic","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::SNS::Topic"]},
                  {"Field":"resources.ARN","StartsWith":["%s"]}]}]""".formatted(topicArn));

        query(account, "Publish", "TopicArn", topicArn, "Message", "secret-" + suffix, "Subject", "subject-" + suffix,
                "MessageAttributes.entry.1.Name", "kind", "MessageAttributes.entry.1.Value.DataType", "String",
                "MessageAttributes.entry.1.Value.StringValue", "invoice-" + suffix).statusCode(200);
        json(account, "Publish", """
                {"TopicArn": "%s", "Message": "{\\"default\\": \\"json-%s\\"}", "MessageStructure": "json"}"""
                .formatted(topicArn, suffix)).statusCode(200);
        json(account, "PublishBatch", """
                {"TopicArn": "%s", "PublishBatchRequestEntries": [
                  {"Id": "one", "Message": "batch-one-%s"}, {"Id": "two", "Message": "batch-two-%s"}]}"""
                .formatted(topicArn, suffix, suffix)).statusCode(200);
        json(account, "Publish", """
                {"TopicArn": "%s-removed", "Message": "missing-%s"}""".formatted(topicArn, suffix));

        List<JsonNode> records = snsRecords(account, logs);
        assertThat(records.toString(), not(containsString("secret-" + suffix)));
        assertThat(records.toString(), not(containsString("subject-" + suffix)));
        assertThat(records.toString(), not(containsString("invoice-" + suffix)));
        assertThat(records.toString(), not(containsString("batch-one-" + suffix)));
        assertThat(records.toString(), not(containsString("json-" + suffix)));

        List<JsonNode> published = named(records, "Publish").stream()
                .filter(record -> !record.has("errorCode")).toList();
        assertThat(published, hasSize(2));
        for (JsonNode record : published) {
            assertThat(record.path("eventCategory").asString(), equalTo("Data"));
            assertThat(record.path("managementEvent").asBoolean(true), equalTo(false));
            assertThat(record.path("readOnly").asBoolean(true), equalTo(false));
            assertThat(record.path("resources").toString(), equalTo("""
                    [{"accountId":"%s","type":"AWS::SNS::Topic","ARN":"%s"}]""".formatted(account, topicArn)));
            assertThat(record.path("responseElements").path("messageId").asString().isEmpty(), equalTo(false));
        }
        JsonNode withSubject = published.stream()
                .filter(record -> record.path("requestParameters").has("subject")).findFirst().orElseThrow();
        assertThat(withSubject.path("requestParameters").toString(), equalTo("""
                {"topicArn":"%s","message":"%s","subject":"%s","messageAttributes":"%s"}"""
                .formatted(topicArn, HIDDEN, HIDDEN, HIDDEN)));
        JsonNode structured = published.stream()
                .filter(record -> record.path("requestParameters").has("messageStructure")).findFirst().orElseThrow();
        assertThat(structured.path("requestParameters").toString(), equalTo("""
                {"topicArn":"%s","message":"%s","messageStructure":"json"}""".formatted(topicArn, HIDDEN)));

        JsonNode batch = only(records, "PublishBatch");
        assertThat(batch.path("requestParameters").toString(), equalTo("""
                {"topicArn":"%s","publishBatchRequestEntries":[{"id":"one","message":"%s"},\
                {"id":"two","message":"%s"}]}"""
                .formatted(topicArn, HIDDEN, HIDDEN)));
        assertThat(batch.path("responseElements").path("successful").size(), equalTo(2));
        assertThat(batch.path("responseElements").path("failed").toString(), equalTo("[]"));

        // A failed call keeps its members and names the topic it asked for, as 2026 records of NotFound do.
        JsonNode missing = named(records, "Publish").stream()
                .filter(record -> record.has("errorCode")).findFirst().orElseThrow();
        assertThat(missing.path("errorCode").asString(), equalTo("NotFoundException"));
        assertThat(missing.path("responseElements").isNull(), equalTo(true));
        assertThat(missing.path("requestParameters").path("message").asString(), equalTo(HIDDEN));
        assertThat(missing.path("resources").path(0).path("ARN").asString(), equalTo(topicArn + "-removed"));
    }

    @Test
    void publishNeedsASelectorAndStaysOutOfTheEventHistory() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-snsn-logs-" + suffix;
        String topicArn = createTopic(account, "ct-none-" + suffix);
        startTrail(account, "ct-snsn-" + suffix, logs, null);

        query(account, "Publish", "TopicArn", topicArn, "Message", "m").statusCode(200);

        assertThat(named(snsRecords(account, logs), "Publish"), hasSize(0));
        assertThat(CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), "LookupEvents", """
                {"LookupAttributes":[{"AttributeKey":"EventName","AttributeValue":"Publish"}]}""")
                .then().statusCode(200).extract().jsonPath().getList("Events"), hasSize(0));
    }

    private String createTopic(String account, String name) {
        String topicArn = json(account, "CreateTopic", "{\"Name\": \"" + name + "\"}").statusCode(200)
                .extract().path("TopicArn");
        cleanup.register(() -> json(account, "DeleteTopic", "{\"TopicArn\": \"" + topicArn + "\"}"));
        return topicArn;
    }

    private static String account() {
        return "6619" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private static ValidatableResponse json(String account, String action, String body) {
        return given().port(baseUri.getPort()).header("Authorization", auth(account, REGION, "sns"))
                .header("X-Amz-Target", "SNS_20100331." + action).contentType("application/x-amz-json-1.0")
                .body(body).when().post("/").then();
    }

    private static ValidatableResponse query(String account, String action, String... form) {
        RequestSpecification request = given().port(baseUri.getPort())
                .header("Authorization", auth(account, REGION, "sns"))
                .contentType("application/x-www-form-urlencoded").formParam("Action", action)
                .formParam("Version", "2010-03-31");
        for (int i = 0; i < form.length; i += 2) {
            request = request.formParam(form[i], form[i + 1]);
        }
        return request.when().post("/").then();
    }

    private void startTrail(String account, String trail, String bucket, String advancedSelectors) {
        given().port(baseUri.getPort()).header("Authorization", auth(account, "s3"))
                .when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth(account, "s3"), bucket));
        cloudTrail(account, "CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + bucket + "\"}");
        cleanup.register(() -> cloudTrail(account, "DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        if (advancedSelectors != null) {
            cloudTrail(account, "PutEventSelectors", "{\"TrailName\":\"" + trail + "\",\"AdvancedEventSelectors\":"
                    + advancedSelectors + "}");
        }
        cloudTrail(account, "StartLogging", "{\"Name\":\"" + trail + "\"}");
    }

    private static void cloudTrail(String account, String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), action, body).then().statusCode(200);
    }

    private List<JsonNode> snsRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> "sns.amazonaws.com".equals(record.path("eventSource").asString()))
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
