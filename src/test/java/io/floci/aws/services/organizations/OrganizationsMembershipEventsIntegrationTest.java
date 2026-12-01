package io.floci.aws.services.organizations;

import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.OrganizationsRequests;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.path.json.JsonPath;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;

/**
 * The membership events Organizations records in its management account when an account joins or leaves the
 * organization: {@code AccountJoinedOrganization} and {@code AccountDepartedOrganization}, recorded in us-east-1 in
 * the management account's trails that include global service events, whichever account made the call.
 *
 * <p>As on AWS, a closed account stays in its organization and the organization cannot be deleted, so each test
 * deletes its trails and ends with {@code /_floci/state/reset}. Test classes run one at a time, so the reset clears
 * only what this class and the ones before it created.
 */
@QuarkusTest
class OrganizationsMembershipEventsIntegrationTest {

    private static final String MANAGEMENT_ACCOUNT = "878787878787";
    private static final String INVITED_ACCOUNT = "898989898989";
    private static final String CALLER_REGION = "eu-west-1";
    private static final String TIMESTAMP = "[A-Z][a-z]{2} \\d{1,2}, \\d{4} \\d{1,2}:\\d{2}:\\d{2} [AP]M";
    private static final String JOINED = "AccountJoinedOrganization";
    private static final String DEPARTED = "AccountDepartedOrganization";

    @TestHTTPResource("/")
    static URI baseUri;

    @Inject
    CloudTrailLogWriter writer;

    private final List<String[]> trails = new ArrayList<>();
    private String global;
    private String regional;

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @BeforeEach
    void startTrails() {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        global = "ct-orgs-members-" + suffix;
        regional = "ct-orgs-members-regional-" + suffix;
        startTrail(MANAGEMENT_ACCOUNT, global, true);
        startTrail(MANAGEMENT_ACCOUNT, regional, false);
    }

    @AfterEach
    void deleteTrailsAndResetState() {
        for (String[] trail : trails) {
            CloudTrailRequests.invokeCloudTrail(auth(trail[0], "cloudtrail"), "DeleteTrail",
                    "{\"Name\":\"" + trail[1] + "\"}");
        }
        given().post("/_floci/state/reset").then().statusCode(200);
    }

    @Test
    void creatingTheOrganizationJoinsTheManagementAccountAsInvited() throws IOException {
        call(MANAGEMENT_ACCOUNT, "CreateOrganization", "{\"FeatureSet\":\"ALL\"}", 200);

        JsonNode joined = only(named(organizationsRecords(MANAGEMENT_ACCOUNT, global), JOINED));
        assertMembershipEvent(joined, MANAGEMENT_ACCOUNT, "joined", "INVITED");
        assertThat(organizationsRecords(MANAGEMENT_ACCOUNT, regional), empty());
    }

    @Test
    void creatingAnAccountJoinsItAsCreated() throws IOException {
        call(MANAGEMENT_ACCOUNT, "CreateOrganization", "{\"FeatureSet\":\"ALL\"}", 200);
        String email = "member-" + UUID.randomUUID() + "@example.com";
        String created = call(MANAGEMENT_ACCOUNT, "CreateAccount",
                "{\"Email\":\"" + email + "\",\"AccountName\":\"ct-member\"}", 200)
                .getString("CreateAccountStatus.AccountId");
        call(MANAGEMENT_ACCOUNT, "CreateAccount", "{\"Email\":\"" + email + "\",\"AccountName\":\"ct-again\"}", 200);
        String govCloud = call(MANAGEMENT_ACCOUNT, "CreateGovCloudAccount",
                "{\"Email\":\"gov-" + email + "\",\"AccountName\":\"ct-gov\"}", 200)
                .getString("CreateAccountStatus.AccountId");

        List<JsonNode> joined = named(organizationsRecords(MANAGEMENT_ACCOUNT, global), JOINED);
        assertThat(joined.toString(), joined, hasSize(3));
        assertMembershipEvent(about(joined, created), created, "joined", "CREATED");
        assertMembershipEvent(about(joined, govCloud), govCloud, "joined", "CREATED");
        assertThat(organizationsRecords(MANAGEMENT_ACCOUNT, regional), empty());
    }

    @Test
    void acceptingAnInvitationJoinsTheAccountAsInvited() throws IOException {
        call(MANAGEMENT_ACCOUNT, "CreateOrganization", "{\"FeatureSet\":\"ALL\"}", 200);
        invite();

        List<JsonNode> joined = named(organizationsRecords(MANAGEMENT_ACCOUNT, global), JOINED);
        assertThat(joined.toString(), joined, hasSize(2));
        assertMembershipEvent(about(joined, INVITED_ACCOUNT), INVITED_ACCOUNT, "joined", "INVITED");
    }

    @Test
    void removingAnAccountDepartsItAsRemoved() throws IOException {
        call(MANAGEMENT_ACCOUNT, "CreateOrganization", "{\"FeatureSet\":\"ALL\"}", 200);
        invite();
        call(MANAGEMENT_ACCOUNT, "RemoveAccountFromOrganization", "{\"AccountId\":\"" + INVITED_ACCOUNT + "\"}", 200);

        JsonNode departed = only(named(organizationsRecords(MANAGEMENT_ACCOUNT, global), DEPARTED));
        assertMembershipEvent(departed, INVITED_ACCOUNT, "departure", "REMOVED");
        assertThat(organizationsRecords(MANAGEMENT_ACCOUNT, regional), empty());
    }

    @Test
    void leavingDepartsTheAccountAsLeftInTheManagementAccountOnly() throws IOException {
        call(MANAGEMENT_ACCOUNT, "CreateOrganization", "{\"FeatureSet\":\"ALL\"}", 200);
        invite();
        String memberTrail = "ct-orgs-member-own-" + UUID.randomUUID().toString().substring(0, 8);
        startTrail(INVITED_ACCOUNT, memberTrail, true);
        call(INVITED_ACCOUNT, "LeaveOrganization", "{}", 200);

        JsonNode departed = only(named(organizationsRecords(MANAGEMENT_ACCOUNT, global), DEPARTED));
        assertMembershipEvent(departed, INVITED_ACCOUNT, "departure", "LEFT");
        List<JsonNode> memberRecords = organizationsRecords(INVITED_ACCOUNT, memberTrail);
        assertThat(memberRecords.toString(), named(memberRecords, DEPARTED), empty());
        assertThat(named(memberRecords, "LeaveOrganization"), hasSize(1));
    }

    @Test
    void closingAnAccountDoesNotDepartIt() throws IOException {
        call(MANAGEMENT_ACCOUNT, "CreateOrganization", "{\"FeatureSet\":\"ALL\"}", 200);
        String member = call(MANAGEMENT_ACCOUNT, "CreateAccount",
                "{\"Email\":\"closed-" + UUID.randomUUID() + "@example.com\",\"AccountName\":\"ct-closed\"}", 200)
                .getString("CreateAccountStatus.AccountId");
        call(MANAGEMENT_ACCOUNT, "CloseAccount", "{\"AccountId\":\"" + member + "\"}", 200);

        List<JsonNode> records = organizationsRecords(MANAGEMENT_ACCOUNT, global);
        assertThat(named(records, "CloseAccountResult"), hasSize(1));
        assertThat(records.toString(), named(records, DEPARTED), empty());
    }

    @Test
    void deletingTheOrganizationDepartsTheManagementAccountAsLeft() throws IOException {
        call(MANAGEMENT_ACCOUNT, "CreateOrganization", "{\"FeatureSet\":\"ALL\"}", 200);
        call(MANAGEMENT_ACCOUNT, "DeleteOrganization", "{}", 200);

        JsonNode departed = only(named(organizationsRecords(MANAGEMENT_ACCOUNT, global), DEPARTED));
        assertMembershipEvent(departed, MANAGEMENT_ACCOUNT, "departure", "LEFT");
    }

    /** Invites {@link #INVITED_ACCOUNT}, which accepts. */
    private static void invite() {
        String handshake = call(MANAGEMENT_ACCOUNT, "InviteAccountToOrganization",
                "{\"Target\":{\"Type\":\"ACCOUNT\",\"Id\":\"" + INVITED_ACCOUNT + "\"}}", 200)
                .getString("Handshake.Id");
        call(INVITED_ACCOUNT, "AcceptHandshake", "{\"HandshakeId\":\"" + handshake + "\"}", 200);
    }

    /**
     * A membership event as the 2026 records show it: an {@code AwsServiceEvent} of the management account,
     * invoked by Organizations, whose {@code serviceEventDetails} name the account, how ({@code joinedMethod} or
     * {@code departureMethod}) and when ({@code joinedTime} or {@code departureTime}).
     */
    private static void assertMembershipEvent(JsonNode record, String accountId, String kind, String method) {
        String invokedBy = "organizations.amazonaws.com";
        assertThat(record.toString(), record.path("eventType").asString(), equalTo("AwsServiceEvent"));
        assertThat(record.path("eventSource").asString(), equalTo("organizations.amazonaws.com"));
        assertThat(record.path("awsRegion").asString(), equalTo("us-east-1"));
        assertThat(record.path("recipientAccountId").asString(), equalTo(MANAGEMENT_ACCOUNT));
        assertThat(record.path("userIdentity").path("accountId").asString(), equalTo(MANAGEMENT_ACCOUNT));
        assertThat(record.path("userIdentity").path("invokedBy").asString(), equalTo(invokedBy));
        assertThat(record.path("userIdentity").has("type"), equalTo(false));
        assertThat(record.path("sourceIPAddress").asString(), equalTo(invokedBy));
        assertThat(record.path("userAgent").asString(), equalTo(invokedBy));
        assertThat(record.path("requestParameters").isNull(), equalTo(true));
        assertThat(record.path("responseElements").isNull(), equalTo(true));
        assertThat(record.has("requestID"), equalTo(false));
        assertThat(record.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(record.path("managementEvent").asBoolean(), equalTo(true));
        assertThat(record.path("eventCategory").asString(), equalTo("Management"));
        JsonNode details = record.path("serviceEventDetails");
        assertThat(details.size(), equalTo(3));
        assertThat(details.path("accountId").asString(), equalTo(accountId));
        assertThat(details.path(kind + "Method").asString(), equalTo(method));
        assertThat(details.path(kind + "Time").asString(), matchesPattern(TIMESTAMP));
    }

    /** The one record of {@code records} about {@code accountId}. */
    private static JsonNode about(List<JsonNode> records, String accountId) {
        return only(records.stream()
                .filter(record -> accountId.equals(record.path("serviceEventDetails").path("accountId").asString()))
                .toList());
    }

    private static JsonNode only(List<JsonNode> records) {
        assertThat(records.toString(), records, hasSize(1));
        return records.getFirst();
    }

    private static JsonPath call(String account, String action, String body, int status) {
        return OrganizationsRequests.request(account, CALLER_REGION, action, body).when().post("/")
                .then().statusCode(status).extract().jsonPath();
    }

    private void startTrail(String account, String name, boolean globalServiceEvents) {
        given().port(baseUri.getPort()).header("Authorization", auth(account, "s3"))
                .when().put("/" + name).then().statusCode(200);
        cloudTrail(account, "CreateTrail", "{\"Name\":\"" + name + "\",\"S3BucketName\":\"" + name
                + "\",\"IncludeGlobalServiceEvents\":" + globalServiceEvents + "}");
        trails.add(new String[] {account, name});
        cloudTrail(account, "StartLogging", "{\"Name\":\"" + name + "\"}");
    }

    private static void cloudTrail(String account, String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), action, body).then().statusCode(200);
    }

    /** The Organizations records delivered to the bucket {@code account} named after {@code trail}. */
    private List<JsonNode> organizationsRecords(String account, String trail) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(trail, auth(account, "s3")).stream()
                .filter(record -> "organizations.amazonaws.com".equals(record.path("eventSource").asString()))
                .toList();
    }

    private static List<JsonNode> named(List<JsonNode> records, String eventName) {
        return records.stream().filter(record -> eventName.equals(record.path("eventName").asString())).toList();
    }
}
