package io.floci.aws.services.identitystore;

import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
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
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;

/**
 * The IAM Identity Center SCIM calls an identity provider makes with its bearer token reach a trail as management
 * events under {@code identitystore-scim.amazonaws.com}, with the users' and groups' names and attributes hidden.
 */
@QuarkusTest
class ScimCloudTrailIntegrationTest {

    private static final String ROOT = "test";
    private static final String REGION = "us-east-1";
    private static final String BEARER = "Bearer floci-scim-token";
    private static final String HIDDEN = "HIDDEN_DUE_TO_SECURITY_REASONS";
    private static final String EVENT_SOURCE = "identitystore-scim.amazonaws.com";
    private static final String USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
    private static final String PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
    private static final String RECORD_TIMESTAMP = "[A-Z][a-z]{2} \\d{1,2}, \\d{4}, \\d{1,2}:\\d{2}:\\d{2} [AP]M";

    @TestHTTPResource("/")
    static URI baseUri;

    @Inject
    CloudTrailLogWriter writer;

    @Inject
    RegionResolver regions;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void provisioningCallsAreRecordedAsTheBearerTokensCallerWithNamesHidden() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-scim-logs-" + suffix;
        startTrail("ct-scim-" + suffix, logs);
        String tenant = tenant();

        String userId = scim().body("""
                {"schemas": ["%s"], "externalId": "ext-%s", "userName": "ct-scim-%s@example.com",
                 "displayName": "Ct Scim %s", "active": true,
                 "name": {"givenName": "Ct%s", "familyName": "Scim%s"},
                 "emails": [{"value": "ct-scim-%s@example.com", "type": "work", "primary": true}]}"""
                .formatted(USER_SCHEMA, suffix, suffix, suffix, suffix, suffix, suffix))
                .post("/" + tenant + "/scim/v2/Users").then().statusCode(201).extract().path("id");
        cleanup.register(() -> scim().delete("/" + tenant + "/scim/v2/Users/" + userId));
        String groupId = scim().body("{\"displayName\": \"ct-scim-group-" + suffix + "\"}")
                .post("/" + tenant + "/scim/v2/Groups").then().statusCode(201).extract().path("id");
        cleanup.register(() -> scim().delete("/" + tenant + "/scim/v2/Groups/" + groupId));
        scim().body("""
                {"schemas": ["%s"], "Operations": [{"op": "Replace", "path": "displayName",
                 "value": "Ct Renamed %s"}]}""".formatted(PATCH_SCHEMA, suffix))
                .patch("/" + tenant + "/scim/v2/Users/" + userId).then().statusCode(200);
        scim().body("""
                {"schemas": ["%s"], "operations": [{"OP": "add", "Path": "members",
                 "Value": [{"value": "%s"}]}]}""".formatted(PATCH_SCHEMA, userId))
                .patch("/" + tenant + "/scim/v2/Groups/" + groupId).then().statusCode(204);
        scim().body("""
                {"schemas": ["%s"], "userName": "ct-scim-%s@example.com", "displayName": "Ct Put %s",
                 "active": false, "name": {"givenName": "Ct%s", "familyName": "Put%s"},
                 "emails": [{"value": "ct-scim-%s@example.com", "type": "work", "primary": true}]}"""
                .formatted(USER_SCHEMA, suffix, suffix, suffix, suffix, suffix))
                .put("/" + tenant + "/scim/v2/Users/" + userId).then().statusCode(201);
        scim().get("/" + tenant + "/scim/v2/Users/" + userId).then().statusCode(200);
        scim().queryParam("filter", "userName eq \"ct-scim-" + suffix + "@example.com\"")
                .get("/" + tenant + "/scim/v2/Users").then().statusCode(200);
        scim().get("/" + tenant + "/scim/v2/Groups/" + groupId).then().statusCode(200);
        scim().get("/" + tenant + "/scim/v2/Groups").then().statusCode(200);
        scim().get("/" + tenant + "/scim/v2/ServiceProviderConfig").then().statusCode(200);
        scim().get("/" + tenant + "/scim/v2/ResourceTypes").then().statusCode(200);
        scim().get("/" + tenant + "/scim/v2/Schemas").then().statusCode(200);
        scim().get("/" + tenant + "/scim/v2/Schemas/" + USER_SCHEMA).then().statusCode(200);
        scim().delete("/" + tenant + "/scim/v2/Groups/" + groupId).then().statusCode(204);
        scim().delete("/" + tenant + "/scim/v2/Users/" + userId).then().statusCode(204);

        List<JsonNode> records = scimRecords(logs);
        // The names and attributes the calls carried, and the filter that named one, are nowhere in their records.
        assertThat(records.toString(), not(containsString(suffix)));
        for (String event : List.of("CreateUser", "CreateGroup", "PatchUser", "PatchGroup", "PutUser", "GetUser",
                "ListUsers", "GetGroup", "ListGroups", "ServiceProviderConfig", "ListResourceTypes", "ListSchemas",
                "GetSchema", "DeleteGroup", "DeleteUser")) {
            JsonNode record = only(records, event);
            assertThat(event, record.path("eventType").asString(), equalTo("AwsApiCall"));
            assertThat(event, record.path("eventCategory").asString(), equalTo("Management"));
            assertThat(event, record.path("managementEvent").asBoolean(), equalTo(true));
            assertThat(event, record.path("awsRegion").asString(), equalTo(REGION));
            assertThat(event, record.path("userIdentity").path("type").asString(), equalTo("WebIdentityUser"));
            assertThat(event, record.path("userIdentity").path("accountId").asString(),
                    equalTo(record.path("recipientAccountId").asString()));
            assertThat(event, record.path("requestParameters").path("tenantId").asString(), equalTo(tenant));
            assertThat(event, record.has("errorCode"), equalTo(false));
            assertThat(event, record.path("readOnly").asBoolean(),
                    equalTo(event.startsWith("Get") || event.startsWith("List")
                            || "ServiceProviderConfig".equals(event)));
            if (record.path("readOnly").asBoolean()) {
                assertThat(event, record.path("responseElements").isNull(), equalTo(true));
            }
        }

        JsonNode created = only(records, "CreateUser");
        assertThat(created.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(created.path("userAgent").asString(), not(emptyOrNullString()));
        JsonNode body = created.path("requestParameters").path("httpBody");
        assertThat(body.path("schemas").path(0).asString(), equalTo(USER_SCHEMA));
        assertThat(body.path("active").asBoolean(), equalTo(true));
        assertThat(body.path("userName").asString(), equalTo(HIDDEN));
        assertThat(body.path("displayName").asString(), equalTo(HIDDEN));
        assertThat(body.path("externalId").asString(), equalTo(HIDDEN));
        assertThat(body.path("name").path("givenName").asString(), equalTo(HIDDEN));
        assertThat(body.path("name").path("familyName").asString(), equalTo(HIDDEN));
        assertThat(body.path("emails").path(0).path("value").asString(), equalTo(HIDDEN));
        JsonNode answer = created.path("responseElements");
        assertThat(answer.path("id").asString(), equalTo(userId));
        assertThat(answer.path("schemas").path(0).asString(), equalTo(USER_SCHEMA));
        assertThat(answer.path("active").asBoolean(), equalTo(true));
        assertThat(answer.path("userName").asString(), equalTo(HIDDEN));
        assertThat(answer.path("name").path("givenName").asString(), equalTo(HIDDEN));
        assertThat(answer.path("meta").path("resourceType").asString(), equalTo("User"));
        assertThat(answer.path("meta").path("created").asString(), matchesPattern(RECORD_TIMESTAMP));
        assertThat(answer.path("meta").path("lastModified").asString(), matchesPattern(RECORD_TIMESTAMP));

        JsonNode group = only(records, "CreateGroup");
        assertThat(group.path("requestParameters").path("httpBody").path("displayName").asString(), equalTo(HIDDEN));
        assertThat(group.path("responseElements").path("id").asString(), equalTo(groupId));
        assertThat(group.path("responseElements").path("displayName").asString(), equalTo(HIDDEN));

        JsonNode patchedUser = only(records, "PatchUser");
        assertThat(patchedUser.path("requestParameters").path("id").asString(), equalTo(userId));
        JsonNode userOperation = patchedUser.path("requestParameters").path("httpBody").path("operations").path(0);
        assertThat(userOperation.path("op").asString(), equalTo("REPLACE"));
        assertThat(userOperation.path("path").asString(), equalTo("displayName"));
        assertThat(userOperation.path("value").asString(), equalTo(HIDDEN));
        assertThat(patchedUser.path("requestParameters").path("httpBody").path("schemas").path(0).asString(),
                equalTo(HIDDEN));
        assertThat(patchedUser.path("responseElements").path("id").asString(), equalTo(userId));
        assertThat(patchedUser.path("responseElements").path("displayName").asString(), equalTo(HIDDEN));

        JsonNode patchedGroup = only(records, "PatchGroup");
        assertThat(patchedGroup.path("requestParameters").path("id").asString(), equalTo(groupId));
        JsonNode groupOperation = patchedGroup.path("requestParameters").path("httpBody").path("operations").path(0);
        assertThat(groupOperation.path("op").asString(), equalTo("ADD"));
        assertThat(groupOperation.path("path").asString(), equalTo("members"));
        assertThat(groupOperation.path("value").asString(), equalTo(HIDDEN));
        assertThat(groupOperation.size(), equalTo(3));
        assertThat(patchedGroup.path("responseElements").isNull(), equalTo(true));

        JsonNode put = only(records, "PutUser");
        assertThat(put.path("requestParameters").path("id").asString(), equalTo(userId));
        assertThat(put.path("requestParameters").path("httpBody").path("active").asBoolean(), equalTo(false));
        assertThat(put.path("responseElements").path("id").asString(), equalTo(userId));

        assertThat(only(records, "GetUser").path("requestParameters").path("id").asString(), equalTo(userId));
        assertThat(only(records, "GetGroup").path("requestParameters").path("id").asString(), equalTo(groupId));
        assertThat(only(records, "DeleteUser").path("requestParameters").path("id").asString(), equalTo(userId));
        assertThat(only(records, "DeleteUser").path("responseElements").isNull(), equalTo(true));
        assertThat(only(records, "DeleteGroup").path("requestParameters").path("id").asString(), equalTo(groupId));
    }

    @Test
    void aFailedScimCallIsRecordedAsAnUnknownCallerUnderItsError() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-scim-logs-" + suffix;
        startTrail("ct-scim-" + suffix, logs);
        String tenant = tenant();
        String groupId = scim().body("{\"displayName\": \"ct-scim-dup-" + suffix + "\"}")
                .post("/" + tenant + "/scim/v2/Groups").then().statusCode(201).extract().path("id");
        cleanup.register(() -> scim().delete("/" + tenant + "/scim/v2/Groups/" + groupId));

        scim().body("{\"displayName\": \"ct-scim-dup-" + suffix + "\"}")
                .post("/" + tenant + "/scim/v2/Groups").then().statusCode(409);
        String detail = scim().body("""
                {"schemas": ["%s"], "operations": [{"op": "REMOVE", "value": [{"value": "ct-%s"}]}]}"""
                .formatted(PATCH_SCHEMA, suffix))
                .patch("/" + tenant + "/scim/v2/Groups/" + groupId).then().statusCode(400).extract().path("detail");

        List<JsonNode> records = scimRecords(logs);
        JsonNode duplicate = records.stream()
                .filter(record -> "CreateGroup".equals(record.path("eventName").asString()) && record.has("errorCode"))
                .findFirst().orElseThrow();
        assertThat(duplicate.path("errorCode").asString(), equalTo("ConflictException"));
        assertThat(duplicate.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(duplicate.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(duplicate.path("errorMessage").asString(), equalTo("Duplicate GroupDisplayName"));
        assertThat(duplicate.path("userIdentity").path("type").asString(), equalTo("Unknown"));
        assertThat(duplicate.path("userIdentity").path("accountId").asString(),
                equalTo(duplicate.path("recipientAccountId").asString()));
        assertThat(duplicate.path("requestParameters").path("tenantId").asString(), equalTo(tenant));
        assertThat(duplicate.path("requestParameters").path("httpBody").path("displayName").asString(),
                equalTo(HIDDEN));
        assertThat(duplicate.path("responseElements").isNull(), equalTo(true));
        assertThat(duplicate.path("readOnly").asBoolean(), equalTo(false));
        assertThat(duplicate.toString(), not(containsString(suffix)));

        JsonNode patch = only(records, "PatchGroup");
        assertThat(patch.path("errorCode").asString(), equalTo("ValidationException"));
        assertThat(detail, equalTo("Missing path in PATCH request"));
        assertThat(patch.path("errorMessage").asString(), equalTo(detail));
        assertThat(patch.path("userIdentity").path("type").asString(), equalTo("Unknown"));
        assertThat(patch.path("requestParameters").path("id").asString(), equalTo(groupId));
        JsonNode operation = patch.path("requestParameters").path("httpBody").path("operations").path(0);
        assertThat(operation.path("op").asString(), equalTo("REMOVE"));
        assertThat(operation.path("value").asString(), equalTo(HIDDEN));
        assertThat(operation.has("path"), equalTo(false));
        assertThat(patch.path("responseElements").isNull(), equalTo(true));
        assertThat(patch.toString(), not(containsString(suffix)));
    }

    @Test
    void scimCallsAreRecordedInTheRegionOfTheScimEndpointCalled() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-scim-region-" + suffix;
        startTrail("ct-scim-region-" + suffix, logs, true);
        String tenant = tenant();

        scim().header("Host", "scim.eu-west-1.amazonaws.com")
                .get("/" + tenant + "/scim/v2/ServiceProviderConfig").then().statusCode(200);
        scim().get("/" + tenant + "/scim/v2/ResourceTypes").then().statusCode(200);

        List<JsonNode> records = scimRecords(logs);
        assertThat(only(records, "ServiceProviderConfig").path("awsRegion").asString(), equalTo("eu-west-1"));
        assertThat("an endpoint name without a Region is the default Region's",
                only(records, "ListResourceTypes").path("awsRegion").asString(),
                equalTo(regions.getDefaultRegion()));
    }

    @Test
    void aCallTheBearerTokenDoesNotAuthorizeIsNotRecorded() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-scim-logs-" + suffix;
        startTrail("ct-scim-" + suffix, logs);

        given().port(baseUri.getPort()).header("Authorization", "Bearer wrong-token")
                .contentType("application/json")
                .body("{\"displayName\": \"ct-scim-refused-" + suffix + "\"}")
                .when().post("/" + tenant() + "/scim/v2/Groups").then().statusCode(401);

        assertThat(scimRecords(logs), empty());
    }

    private String tenant() {
        String store = given().port(baseUri.getPort())
                .header("Authorization", auth(ROOT, REGION, "sso"))
                .header("X-Amz-Target", "SWBExternalService.ListInstances")
                .contentType("application/x-amz-json-1.1")
                .body("{}")
                .when().post("/")
                .then().statusCode(200).extract().path("Instances[0].IdentityStoreId");
        return store.substring("d-".length()) + "-00000000-0000-0000-0000-000000000000";
    }

    private RequestSpecification scim() {
        return given().port(baseUri.getPort()).header("Authorization", BEARER).contentType("application/json");
    }

    private void startTrail(String trail, String bucket) {
        startTrail(trail, bucket, false);
    }

    private void startTrail(String trail, String bucket, boolean multiRegion) {
        given().port(baseUri.getPort()).header("Authorization", auth(ROOT, "s3"))
                .when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth(ROOT, "s3"), bucket));
        cloudTrail("CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + bucket
                + "\",\"IsMultiRegionTrail\":" + multiRegion + "}");
        cleanup.register(() -> cloudTrail("DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        cloudTrail("StartLogging", "{\"Name\":\"" + trail + "\"}");
    }

    private static void cloudTrail(String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(ROOT, "cloudtrail"), action, body).then().statusCode(200);
    }

    /** The identitystore-scim.amazonaws.com records delivered to {@code bucket}. */
    private List<JsonNode> scimRecords(String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(ROOT, "s3")).stream()
                .filter(record -> EVENT_SOURCE.equals(record.path("eventSource").asString()))
                .toList();
    }

    private static JsonNode only(List<JsonNode> records, String eventName) {
        List<JsonNode> found = records.stream()
                .filter(record -> eventName.equals(record.path("eventName").asString()))
                .toList();
        assertThat(eventName + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}
