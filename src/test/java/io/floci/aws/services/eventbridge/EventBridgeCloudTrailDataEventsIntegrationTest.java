package io.floci.aws.services.eventbridge;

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
 * EventBridge's {@code PutEvents} reaches a trail's log files as a CloudTrail data event when an advanced event
 * selector selects the bus, and never the event history. The expected records follow the EventBridge guide's
 * example and records of 2026: one record for each request, each entry's {@code detail} hidden, the bus in
 * {@code resources} without an account.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class EventBridgeCloudTrailDataEventsIntegrationTest {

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
    void putEventsIsRecordedAsADataEventWithEachDetailHidden() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-eventsd-logs-" + suffix;
        String bus = "ct-bus-" + suffix;
        String busArn = "arn:aws:events:" + REGION + ":" + account + ":event-bus/" + bus;
        events(account, "CreateEventBus", "{\"Name\": \"" + bus + "\"}").statusCode(200);
        cleanup.register(() -> events(account, "DeleteEventBus", "{\"Name\": \"" + bus + "\"}"));
        startTrail(account, "ct-eventsd-" + suffix, logs, """
                [{"Name":"bus","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::Events::EventBus"]},
                  {"Field":"resources.ARN","Equals":["%s"]}]}]""".formatted(busArn));

        events(account, "PutEvents", """
                {"Entries": [
                  {"Source": "ct.test", "Resources": ["arn:aws:sqs:us-east-1:%s:queue"], "DetailType": "One",
                   "Detail": "{\\"secret\\": \\"one-%s\\"}", "EventBusName": "%s"},
                  {"Source": "ct.test", "DetailType": "Two", "Detail": "{\\"secret\\": \\"two-%s\\"}",
                   "EventBusName": "%s"}]}"""
                .formatted(account, suffix, bus, suffix, busArn)).statusCode(200);
        events(account, "PutEvents", """
                {"Entries": [
                  {"Source": "ct.test", "DetailType": "Good", "Detail": "{}", "EventBusName": "%s"},
                  {"Source": "ct.test", "DetailType": "Bad", "Detail": "not-json-%s", "EventBusName": "%s"}]}"""
                .formatted(bus, suffix, bus)).statusCode(200);

        List<JsonNode> records = eventsRecords(account, logs, "PutEvents");
        assertThat(records.toString(), not(containsString("one-" + suffix)));
        assertThat(records.toString(), not(containsString("not-json-" + suffix)));
        assertThat(records, hasSize(2));
        for (JsonNode record : records) {
            assertThat(record.path("eventCategory").asString(), equalTo("Data"));
            assertThat(record.path("managementEvent").asBoolean(true), equalTo(false));
            assertThat(record.path("readOnly").asBoolean(true), equalTo(false));
            assertThat(record.path("apiVersion").asString(), equalTo("2015-10-07"));
            // The guide's example and 2026 records name the bus once, without its account.
            assertThat(record.path("resources").toString(), equalTo("""
                    [{"type":"AWS::Events::EventBus","ARN":"%s"}]""".formatted(busArn)));
        }

        JsonNode two = records.stream()
                .filter(record -> record.path("requestParameters").path("entries").size() == 2
                        && record.path("responseElements").path("failedEntryCount").asInt() == 0)
                .findFirst().orElseThrow();
        assertThat(two.path("requestParameters").toString(), equalTo("""
                {"entries":[{"source":"ct.test","resources":["arn:aws:sqs:us-east-1:%s:queue"],"detailType":"One",\
                "detail":"%s","eventBusName":"%s"},{"source":"ct.test","detailType":"Two","detail":"%s",\
                "eventBusName":"%s"}]}""".formatted(account, HIDDEN, bus, HIDDEN, busArn)));
        assertThat(two.path("responseElements").path("entries").size(), equalTo(2));
        assertThat(two.path("responseElements").path("entries").path(0).path("eventId").asString().isEmpty(),
                equalTo(false));

        // A partial failure is answered 200: its record keeps the failed entry's error in responseElements.
        JsonNode mixed = records.stream()
                .filter(record -> record.path("responseElements").path("failedEntryCount").asInt() == 1)
                .findFirst().orElseThrow();
        assertThat(mixed.has("errorCode"), equalTo(false));
        assertThat(mixed.path("requestParameters").path("entries").path(1).path("detail").asString(),
                equalTo(HIDDEN));
        assertThat(mixed.path("responseElements").path("entries").path(1).path("errorCode").asString(),
                equalTo("MalformedDetail"));
    }

    @Test
    void putEventsNeedsASelectorAndStaysOutOfTheEventHistory() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-eventsn-logs-" + suffix;
        startTrail(account, "ct-eventsn-" + suffix, logs, null);

        events(account, "PutEvents", "{\"Entries\": [{\"Source\": \"ct.test\", \"DetailType\": \"t\", "
                + "\"Detail\": \"{}\"}]}").statusCode(200);

        assertThat(eventsRecords(account, logs, "PutEvents"), hasSize(0));
        assertThat(CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), "LookupEvents", """
                {"LookupAttributes":[{"AttributeKey":"EventName","AttributeValue":"PutEvents"}]}""")
                .then().statusCode(200).extract().jsonPath().getList("Events"), hasSize(0));
    }

    private static String account() {
        return "6617" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private static ValidatableResponse events(String account, String action, String body) {
        return given().port(baseUri.getPort())
                .header("Authorization", auth(account, REGION, "events"))
                .header("X-Amz-Target", "AWSEvents." + action)
                .contentType("application/x-amz-json-1.1")
                .body(body)
                .when().post("/")
                .then();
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

    private List<JsonNode> eventsRecords(String account, String bucket, String eventName) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> "events.amazonaws.com".equals(record.path("eventSource").asString()))
                .filter(record -> eventName.equals(record.path("eventName").asString()))
                .toList();
    }
}
