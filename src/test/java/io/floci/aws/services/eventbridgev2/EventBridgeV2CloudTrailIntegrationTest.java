package io.floci.aws.services.eventbridgev2;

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
import software.amazon.awssdk.services.eventbridgev2.EventBridgeV2Client;
import software.amazon.awssdk.services.eventbridgev2.model.EventBridgeV2Exception;
import software.amazon.awssdk.services.eventbridgev2.model.ResourceNotFoundException;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * "CloudTrail records Custom Event Bus API calls with the event source {@code eventsv2.amazonaws.com}.
 * {@code PutEvents} and {@code PutRawEvents} publish events to a bus. Every other Custom Event Bus API operation is a
 * management event" (https://docs.aws.amazon.com/eventbridge/latest/userguide/logging-using-cloudtrail.html).
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class EventBridgeV2CloudTrailIntegrationTest {

    private static final String EVENTS_V2 = "eventsv2.amazonaws.com";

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
    void customEventBusCallsAreRecordedUnderEventsV2AndPublishingIsNot() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-eventsv2-logs-" + suffix;
        String name = "ct-bus-" + suffix;
        startTrail(account, "ct-eventsv2-" + suffix, logs);

        try (EventBridgeV2Client events = AwsTestClients.create(EventBridgeV2Client.builder(), account,
                Region.US_EAST_1)) {
            String bus = events.createEventBus(request -> request.name(name).description("orders")).eventBusArn();
            events.describeEventBus(request -> request.eventBusArn(bus));
            events.putEvents(request -> request.eventBusArn(bus).entries(entry -> entry.source("ct.test")
                    .detailType("t").detail("{}")));
            assertThrows(ResourceNotFoundException.class, () -> events.describeEventBus(request -> request
                    .eventBusArn(bus.replace(name, name + "-missing"))));
            events.deleteEventBus(request -> request.eventBusArn(bus));

            List<JsonNode> records = records(account, logs);

            JsonNode created = only(records, "CreateEventBus", false);
            assertThat(created.path("eventSource").asString(), equalTo(EVENTS_V2));
            assertThat(created.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
            assertThat(created.path("userAgent").asString(), not(emptyOrNullString()));
            assertThat(created.path("readOnly").asBoolean(), equalTo(false));
            assertThat(created.path("managementEvent").asBoolean(), equalTo(true));
            assertThat(created.path("eventCategory").asString(), equalTo("Management"));
            // The guide's PutResourcePolicy record carries no apiVersion.
            assertThat(created.has("apiVersion"), equalTo(false));
            assertThat(created.path("requestParameters").path("name").asString(), equalTo(name));
            assertThat(created.path("requestParameters").path("description").asString(), equalTo("orders"));
            assertThat(created.path("responseElements").path("eventBusArn").asString(), equalTo(bus));
            assertThat(created.path("responseElements").path("creationTime").asString(),
                    matchesPattern("\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ"));

            JsonNode described = only(records, "DescribeEventBus", false);
            assertThat(described.path("eventSource").asString(), equalTo(EVENTS_V2));
            assertThat(described.path("readOnly").asBoolean(), equalTo(true));
            assertThat(described.path("requestParameters").path("eventBusArn").asString(), equalTo(bus));
            assertThat(described.path("responseElements").isNull(), equalTo(true));

            JsonNode missing = only(records, "DescribeEventBus", true);
            assertThat(missing.path("eventSource").asString(), equalTo(EVENTS_V2));
            assertThat(missing.path("errorCode").asString(), equalTo("ResourceNotFoundException"));
            assertThat(missing.path("errorMessage").asString(), not(emptyOrNullString()));

            JsonNode deleted = only(records, "DeleteEventBus", false);
            assertThat(deleted.path("eventSource").asString(), equalTo(EVENTS_V2));
            assertThat(deleted.path("requestParameters").path("eventBusArn").asString(), equalTo(bus));

            assertThat(records.stream().filter(r -> "PutEvents".equals(r.path("eventName").asString())).toList(),
                    empty());
            assertThat(records.stream().filter(r -> !EVENTS_V2.equals(r.path("eventSource").asString())).toList(),
                    empty());
        }
    }

    @Test
    void aCallIamEnforcementRefusesIsRecordedUnderEventsV2() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-eventsv2-logs-" + suffix;
        startTrail(account, "ct-eventsv2-" + suffix, logs);
        String user = "ct-user-" + suffix;
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);

        try (EventBridgeV2Client events = AwsTestClients.create(EventBridgeV2Client.builder(),
                credentials.accessKeyId(), credentials.secretAccessKey(), Region.US_EAST_1)) {
            assertThrows(EventBridgeV2Exception.class, () -> events.createEventBus(request -> request
                    .name("ct-bus-" + suffix)));
            assertThrows(EventBridgeV2Exception.class, () -> events.listEventBuses(request -> { }));
        }

        List<JsonNode> records = records(account, logs);
        JsonNode refused = only(records, "CreateEventBus", true);
        assertThat(refused.path("eventSource").asString(), equalTo(EVENTS_V2));
        assertThat(refused.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(refused.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(refused.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refused.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(refused.path("readOnly").asBoolean(), equalTo(false));
        assertThat(refused.has("apiVersion"), equalTo(false));
        JsonNode listed = only(records, "ListEventBuses", true);
        assertThat(listed.path("eventSource").asString(), equalTo(EVENTS_V2));
        assertThat(listed.path("readOnly").asBoolean(), equalTo(true));
        assertThat(records.stream().filter(r -> !EVENTS_V2.equals(r.path("eventSource").asString())).toList(),
                empty());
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

    /** The EventBridge records of {@code account}, either API's, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> records(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> record.path("eventSource").asString().startsWith("events"))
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
