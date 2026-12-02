package io.floci.aws.services.organizations;

import com.fasterxml.jackson.databind.JsonNode;
import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.OrganizationsRequests;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.path.json.JsonPath;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.awaitility.Awaitility.await;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;

/**
 * The service events Organizations records once an account creation or closure it started ends:
 * {@code CreateAccountResult} and {@code CloseAccountResult}, recorded in us-east-1 in the management account's
 * trails that include global service events, as the Organizations guide's examples show them.
 *
 * <p>As on AWS, a closed account stays in its organization and the organization cannot be deleted, so each test
 * deletes its trails and ends with {@code /_floci/state/reset}. Test classes run one at a time, so the reset clears
 * only what this class and the ones before it created.
 */
@QuarkusTest
class OrganizationsServiceEventsIntegrationTest {

    private static final String MANAGEMENT_ACCOUNT = "868686868686";
    private static final String CALLER_REGION = "eu-west-1";
    /** As 2026 CreateAccountResult and CloseAccountResult records write their timestamps: no comma after the year. */
    private static final String TIMESTAMP = "[A-Z][a-z]{2} \\d{1,2}, \\d{4} \\d{1,2}:\\d{2}:\\d{2} [AP]M";
    private static final String CREATE_ACCOUNT_REQUEST_ID = "car-[a-z0-9]{8,32}";

    @TestHTTPResource("/")
    static URI baseUri;

    @Inject
    CloudTrailLogWriter writer;

    private final List<String> trails = new ArrayList<>();
    private String global;
    private String regional;

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @BeforeEach
    void startTrailsAndCreateOrganization() {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        global = "ct-orgs-events-" + suffix;
        regional = "ct-orgs-events-regional-" + suffix;
        startTrail(global, true);
        startTrail(regional, false);
        call("CreateOrganization", "{\"FeatureSet\":\"ALL\"}", 200);
    }

    @AfterEach
    void deleteTrailsAndResetState() {
        for (String trail : trails) {
            CloudTrailRequests.invokeCloudTrail(auth(MANAGEMENT_ACCOUNT, "cloudtrail"), "DeleteTrail",
                    "{\"Name\":\"" + trail + "\"}");
        }
        given().post("/_floci/state/reset").then().statusCode(200);
    }

    @Test
    void anAccountCreationEndsWithACreateAccountResultInTheManagementAccount() throws IOException {
        String email = "do-not-log-" + UUID.randomUUID() + "@example.com";
        JsonPath created = call("CreateAccount", "{\"Email\":\"" + email + "\",\"AccountName\":\"ct-member\"}", 200);
        JsonPath failed = call("CreateAccount", "{\"Email\":\"" + email + "\",\"AccountName\":\"ct-again\"}", 200);
        JsonPath govCloud = call("CreateGovCloudAccount",
                "{\"Email\":\"gov-" + email + "\",\"AccountName\":\"ct-gov\"}", 200);

        List<JsonNode> records = organizationsRecords(global);
        assertThat(records.toString(), not(containsString(email)));
        List<JsonNode> results = named(records, "CreateAccountResult");
        assertThat(results.toString(), results, hasSize(3));
        for (JsonNode result : results) {
            assertServiceEvent(result, "AWS Internal");
            JsonNode status = result.path("serviceEventDetails").path("createAccountStatus");
            assertThat(status.path("id").asText(), matchesPattern(CREATE_ACCOUNT_REQUEST_ID));
            assertThat(status.path("accountName").asText(), equalTo("****"));
            assertThat(status.path("requestedTimestamp").asText(), matchesPattern(TIMESTAMP));
            assertThat(status.path("completedTimestamp").asText(), matchesPattern(TIMESTAMP));
        }

        JsonNode succeeded = status(results, created.getString("CreateAccountStatus.Id"));
        assertThat(succeeded.path("state").asText(), equalTo("SUCCEEDED"));
        assertThat(succeeded.path("accountId").asText(), equalTo(created.getString("CreateAccountStatus.AccountId")));
        assertThat(succeeded.has("failureReason"), equalTo(false));

        JsonNode refused = status(results, failed.getString("CreateAccountStatus.Id"));
        assertThat(refused.path("state").asText(), equalTo("FAILED"));
        assertThat(refused.path("failureReason").asText(), equalTo("EMAIL_ALREADY_EXISTS"));
        assertThat(refused.has("accountId"), equalTo(false));

        JsonNode gov = status(results, govCloud.getString("CreateAccountStatus.Id"));
        assertThat(gov.path("state").asText(), equalTo("SUCCEEDED"));
        assertThat(gov.path("accountId").asText(), equalTo(govCloud.getString("CreateAccountStatus.AccountId")));
        assertThat(gov.path("govCloudAccountId").asText(),
                equalTo(govCloud.getString("CreateAccountStatus.GovCloudAccountId")));

        assertThat(organizationsRecords(regional), empty());
    }

    @Test
    void anAccountCloudFormationCreatesEndsWithACreateAccountResult() throws IOException {
        String email = "cfn-" + UUID.randomUUID() + "@example.com";
        String template = """
            {
              "Resources": {
                "Member": {
                  "Type": "AWS::Organizations::Account",
                  "Properties": { "AccountName": "ct-cfn-member", "Email": "%s" }
                }
              },
              "Outputs": { "AccountId": { "Value": { "Ref": "Member" } } }
            }
            """.formatted(email);
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String created = "ct-orgs-cfn-" + suffix;
        String duplicate = "ct-orgs-cfn-again-" + suffix;
        cloudFormation("CreateStack", "StackName", created, "TemplateBody", template);
        awaitStackStatus(created, Set.of("CREATE_COMPLETE"));
        String member = cloudFormation("DescribeStacks", "StackName", created).xmlPath().getString(
                "DescribeStacksResponse.DescribeStacksResult.Stacks.member.Outputs.member"
                        + ".find { it.OutputKey == 'AccountId' }.OutputValue");
        // The resource handler looks for the email among the organization's accounts before it calls
        // CreateAccount, and fails without calling it when one has it: no creation, so no result.
        cloudFormation("CreateStack", "StackName", duplicate, "TemplateBody", template);
        awaitStackStatus(duplicate, Set.of("CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"));

        List<JsonNode> records = organizationsRecords(global);
        assertThat(records.toString(), not(containsString(email)));
        List<JsonNode> results = named(records, "CreateAccountResult");
        assertThat(results.toString(), results, hasSize(1));
        JsonNode result = results.getFirst();
        assertServiceEvent(result, "AWS Internal");
        JsonNode status = result.path("serviceEventDetails").path("createAccountStatus");
        assertThat(status.path("id").asText(), matchesPattern(CREATE_ACCOUNT_REQUEST_ID));
        assertThat(status.path("state").asText(), equalTo("SUCCEEDED"));
        assertThat(status.path("accountId").asText(), equalTo(member));
        assertThat(status.path("accountName").asText(), equalTo("****"));
        assertThat(status.path("requestedTimestamp").asText(), matchesPattern(TIMESTAMP));
        assertThat(status.path("completedTimestamp").asText(), matchesPattern(TIMESTAMP));

        assertThat(organizationsRecords(regional), empty());
    }

    @Test
    void aStackDeleteKeepsTheAccountItCreatedByDefault() throws IOException {
        String stack = "ct-orgs-cfn-retain-" + UUID.randomUUID().toString().substring(0, 8);
        AccountStack created = createAccountStack(stack, null);
        String member = created.accountId();

        assertThat(deleteStack(created.stackId()), equalTo("DELETE_COMPLETE"));
        assertThat(call("DescribeAccount", "{\"AccountId\":\"" + member + "\"}", 200).getString("Account.Status"),
                equalTo("ACTIVE"));
        List<JsonNode> records = organizationsRecords(global);
        assertThat(named(records, "CloseAccountResult"), empty());
        assertThat(named(records, "AccountDepartedOrganization"), empty());
    }

    @Test
    void aStackDeleteClosesTheAccountUnderDeletionPolicyDelete() throws IOException {
        String stack = "ct-orgs-cfn-delete-" + UUID.randomUUID().toString().substring(0, 8);
        AccountStack created = createAccountStack(stack, "Delete");
        String member = created.accountId();

        assertThat(deleteStack(created.stackId()), equalTo("DELETE_COMPLETE"));
        // The handler calls CloseAccount: the account stays in the organization, closed, and the CLEANED departure
        // comes only after the 90-day waiting period.
        assertThat(call("DescribeAccount", "{\"AccountId\":\"" + member + "\"}", 200).getString("Account.State"),
                equalTo("CLOSED"));
        List<JsonNode> records = organizationsRecords(global);
        assertThat(named(records, "AccountDepartedOrganization"), empty());
        List<JsonNode> results = named(records, "CloseAccountResult");
        assertThat(results.toString(), results, hasSize(1));
        assertServiceEvent(results.getFirst(), "organizations.amazonaws.com");
        assertThat(results.getFirst().path("serviceEventDetails").path("closeAccountStatus").path("accountId").asText(),
                equalTo(member));
    }

    @Test
    void anAccountClosureEndsWithACloseAccountResultInTheManagementAccount() throws IOException {
        String member = call("CreateAccount",
                "{\"Email\":\"closed-" + UUID.randomUUID() + "@example.com\",\"AccountName\":\"ct-closed\"}", 200)
                .getString("CreateAccountStatus.AccountId");

        call("CloseAccount", "{\"AccountId\":\"" + member + "\"}", 200);
        call("CloseAccount", "{\"AccountId\":\"" + member + "\"}", 400);

        List<JsonNode> results = named(organizationsRecords(global), "CloseAccountResult");
        assertThat(results.toString(), results, hasSize(1));
        JsonNode result = results.getFirst();
        assertServiceEvent(result, "organizations.amazonaws.com");
        JsonNode status = result.path("serviceEventDetails").path("closeAccountStatus");
        assertThat(status.path("accountId").asText(), equalTo(member));
        assertThat(status.path("state").asText(), equalTo("SUCCEEDED"));
        assertThat(status.path("requestedTimestamp").asText(), matchesPattern(TIMESTAMP));
        assertThat(status.path("completedTimestamp").asText(), matchesPattern(TIMESTAMP));

        assertThat(organizationsRecords(regional), empty());
    }

    /** The members every Organizations service event example in the guide carries, invoked by {@code invokedBy}. */
    private static void assertServiceEvent(JsonNode record, String invokedBy) {
        assertThat(record.toString(), record.path("eventType").asText(), equalTo("AwsServiceEvent"));
        assertThat(record.path("eventSource").asText(), equalTo("organizations.amazonaws.com"));
        assertThat(record.path("awsRegion").asText(), equalTo("us-east-1"));
        assertThat(record.path("recipientAccountId").asText(), equalTo(MANAGEMENT_ACCOUNT));
        assertThat(record.path("userIdentity").path("accountId").asText(), equalTo(MANAGEMENT_ACCOUNT));
        assertThat(record.path("userIdentity").path("invokedBy").asText(), equalTo(invokedBy));
        assertThat(record.path("userIdentity").has("type"), equalTo(false));
        assertThat(record.path("sourceIPAddress").asText(), equalTo(invokedBy));
        assertThat(record.path("userAgent").asText(), equalTo(invokedBy));
        assertThat(record.path("requestParameters").isNull(), equalTo(true));
        assertThat(record.path("responseElements").isNull(), equalTo(true));
        assertThat(record.has("requestID"), equalTo(false));
        assertThat(record.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(record.path("managementEvent").asBoolean(), equalTo(true));
        assertThat(record.path("eventCategory").asText(), equalTo("Management"));
    }

    private static JsonNode status(List<JsonNode> results, String requestId) {
        List<JsonNode> found = results.stream()
                .map(result -> result.path("serviceEventDetails").path("createAccountStatus"))
                .filter(status -> requestId.equals(status.path("id").asText()))
                .toList();
        assertThat(requestId + " in " + results, found, hasSize(1));
        return found.getFirst();
    }

    private static JsonPath call(String action, String body, int status) {
        return OrganizationsRequests.request(MANAGEMENT_ACCOUNT, CALLER_REGION, action, body).when().post("/")
                .then().statusCode(status).extract().jsonPath();
    }

    private static Response cloudFormation(String action, String... formParams) {
        RequestSpecification request = given()
                .header("Authorization", auth(MANAGEMENT_ACCOUNT, CALLER_REGION, "cloudformation"))
                .contentType("application/x-www-form-urlencoded")
                .formParam("Action", action);
        for (int i = 0; i < formParams.length; i += 2) {
            request = request.formParam(formParams[i], formParams[i + 1]);
        }
        return request.when().post("/");
    }

    private record AccountStack(String stackId, String accountId) {
    }

    /** Creates a stack of one account, under {@code deletionPolicy} when it is not null. */
    private static AccountStack createAccountStack(String stackName, String deletionPolicy) {
        String policy = deletionPolicy == null ? "" : "\"DeletionPolicy\": \"" + deletionPolicy + "\",";
        String template = """
            {
              "Resources": {
                "Member": {
                  "Type": "AWS::Organizations::Account",
                  %s
                  "Properties": { "AccountName": "ct-cfn-member", "Email": "%s" }
                }
              },
              "Outputs": { "AccountId": { "Value": { "Ref": "Member" } } }
            }
            """.formatted(policy, "cfn-" + UUID.randomUUID() + "@example.com");
        String stackId = cloudFormation("CreateStack", "StackName", stackName, "TemplateBody", template).xmlPath()
                .getString("CreateStackResponse.CreateStackResult.StackId");
        awaitStackStatus(stackId, Set.of("CREATE_COMPLETE"));
        return new AccountStack(stackId, cloudFormation("DescribeStacks", "StackName", stackId).xmlPath().getString(
                "DescribeStacksResponse.DescribeStacksResult.Stacks.member.Outputs.member"
                        + ".find { it.OutputKey == 'AccountId' }.OutputValue"));
    }

    /** Deletes the stack, addressed by id since a deleted stack no longer answers to its name, and returns its end. */
    private static String deleteStack(String stackId) {
        cloudFormation("DeleteStack", "StackName", stackId);
        awaitStackStatus(stackId, Set.of("DELETE_COMPLETE", "DELETE_FAILED"));
        return cloudFormation("DescribeStacks", "StackName", stackId).xmlPath().getString(
                "DescribeStacksResponse.DescribeStacksResult.Stacks.member.StackStatus");
    }

    private static void awaitStackStatus(String stackName, Set<String> expected) {
        await().atMost(Duration.ofSeconds(30)).pollInterval(200, TimeUnit.MILLISECONDS).until(() ->
                expected.contains(cloudFormation("DescribeStacks", "StackName", stackName).xmlPath().getString(
                        "DescribeStacksResponse.DescribeStacksResult.Stacks.member.StackStatus")));
    }

    private void startTrail(String name, boolean globalServiceEvents) {
        given().port(baseUri.getPort()).header("Authorization", auth(MANAGEMENT_ACCOUNT, "s3"))
                .when().put("/" + name).then().statusCode(200);
        cloudTrail("CreateTrail", "{\"Name\":\"" + name + "\",\"S3BucketName\":\"" + name
                + "\",\"IncludeGlobalServiceEvents\":" + globalServiceEvents + "}");
        trails.add(name);
        cloudTrail("StartLogging", "{\"Name\":\"" + name + "\"}");
    }

    private static void cloudTrail(String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(MANAGEMENT_ACCOUNT, "cloudtrail"), action, body).then()
                .statusCode(200);
    }

    /** The Organizations records delivered to the bucket named after {@code trail}. */
    private List<JsonNode> organizationsRecords(String trail) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(trail, auth(MANAGEMENT_ACCOUNT, "s3")).stream()
                .filter(record -> "organizations.amazonaws.com".equals(record.path("eventSource").asText()))
                .toList();
    }

    private static List<JsonNode> named(List<JsonNode> records, String eventName) {
        return records.stream().filter(record -> eventName.equals(record.path("eventName").asText())).toList();
    }
}
