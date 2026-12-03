package io.floci.aws.services.cloudformation;

import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.CfnRequests;
import io.floci.aws.testing.CfnStackWaits;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.Session;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.OrganizationsRequests;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.path.xml.XmlPath;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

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
 * The Organizations calls CloudFormation makes for a stack's {@code AWS::Organizations::*} resources are recorded as
 * the calls of the stack operation's caller, made through CloudFormation: "By default, CloudFormation uses a
 * temporary session that it generates from your user credentials for stack operations" (CloudFormation service role
 * guide), and {@code invokedBy} is "the name of the AWS service that made the request [...] This includes requests
 * made by services using forward access sessions (FAS)" (CloudTrail userIdentity reference). Such a record carries
 * {@code cloudformation.amazonaws.com} as its {@code sourceIPAddress} and {@code userAgent}, no {@code tlsDetails}
 * ("not present if the API call was made by an AWS service on your behalf") and no {@code accessKeyId}, as a 2025
 * record of a call CloudFormation made shows it.
 *
 * <p>Each test runs as its own management account, so it never contends for an organization with other classes.
 */
@QuarkusTest
class OrganizationsCfnInvokedCallsIntegrationTest {

    private static final String CLOUDFORMATION = "cloudformation.amazonaws.com";
    private static final String STACK_REGION = "eu-west-1";
    private static final String RECORDED_REGION = "us-east-1";
    private static final String ACCESS_ROLE = "OrganizationAccountAccessRole";
    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();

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
    void theStackCallerMakesTheAccountsCallsThroughCloudFormation() throws IOException {
        String account = account();
        String bucket = startTrail(account);
        createOrganization(account);
        String user = "cfn-caller-" + suffix();
        UserCredentials caller = user(account, user);
        String email = "do-not-log-" + UUID.randomUUID() + "@example.com";
        String stack = "orgs-invoked-" + suffix();

        createStack(new Caller(caller.accessKeyId(), null), stack, """
            {
              "Resources": {
                "Unit": {"Type": "AWS::Organizations::OrganizationalUnit",
                         "Properties": {"Name": "invoked-unit", "ParentId": "%s"}},
                "Member": {"Type": "AWS::Organizations::Account",
                           "Properties": {"AccountName": "invoked-member", "Email": "%s",
                                          "ParentIds": [{"Ref": "Unit"}]}}
              },
              "Outputs": {"AccountId": {"Value": {"Ref": "Member"}}, "UnitId": {"Value": {"Ref": "Unit"}}}
            }
            """.formatted(root(account), email), "CREATE_COMPLETE");
        String member = CfnRequests.output(stackXml(caller.accessKeyId(), stack), "AccountId");
        String unit = CfnRequests.output(stackXml(caller.accessKeyId(), stack), "UnitId");
        cleanup.register(() -> EnforcementFixtures.removeRole(baseUri.getPort(), auth(member, "iam"), ACCESS_ROLE));
        organizations(caller.accessKeyId(), null, "DescribeOrganization", "{}");

        List<JsonNode> records = organizationsRecords(account, bucket);
        JsonNode direct = only(records, "DescribeOrganization");
        assertDirect(direct, caller.accessKeyId());

        JsonNode createdUnit = only(records, "CreateOrganizationalUnit");
        assertInvoked(createdUnit, account, direct);
        assertThat(createdUnit.path("userIdentity").path("type").asString(), equalTo("IAMUser"));
        assertThat(createdUnit.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(createdUnit.path("requestParameters").path("name").asString(), equalTo("invoked-unit"));
        assertThat(createdUnit.path("responseElements").path("organizationalUnit").path("id").asString(),
                equalTo(unit));

        JsonNode createdAccount = only(records, "CreateAccount");
        assertInvoked(createdAccount, account, direct);
        assertThat(createdAccount.path("requestParameters").path("email").asString(), equalTo("****"));
        assertThat(createdAccount.path("requestParameters").path("accountName").asString(), equalTo("****"));
        assertThat(createdAccount.path("responseElements").path("createAccountStatus").path("accountId").asString(),
                equalTo(member));
        assertThat(records.toString(), not(containsString(email)));

        JsonNode moved = only(records, "MoveAccount");
        assertInvoked(moved, account, direct);
        assertThat(moved.path("requestParameters").path("accountId").asString(), equalTo(member));
        assertThat(moved.path("requestParameters").path("destinationParentId").asString(), equalTo(unit));

        // The service event that ends the creation is AWS's own, not the caller's call.
        JsonNode result = only(records, "CreateAccountResult");
        assertThat(result.path("userIdentity").path("invokedBy").asString(), equalTo("AWS Internal"));
        assertThat(result.path("sourceIPAddress").asString(), equalTo("AWS Internal"));

        List<String> history = CloudTrailRequests.invokeCloudTrail(auth(account, RECORDED_REGION, "cloudtrail"),
                "LookupEvents", "{\"LookupAttributes\":[{\"AttributeKey\":\"EventName\","
                        + "\"AttributeValue\":\"CreateAccount\"}]}")
                .then().statusCode(200).extract().jsonPath().getList("Events.CloudTrailEvent", String.class);
        assertThat(history, hasSize(1));
        JsonNode looked = MAPPER.readTree(history.getFirst());
        assertThat(looked.path("userIdentity").path("invokedBy").asString(), equalTo(CLOUDFORMATION));
        assertThat(looked.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(looked.path("sourceIPAddress").asString(), equalTo(CLOUDFORMATION));
    }

    @Test
    void anotherUsersDeleteStackIsRecordedAsThatUser() throws IOException {
        String account = account();
        String bucket = startTrail(account);
        createOrganization(account);
        UserCredentials creator = user(account, "cfn-creator-" + suffix());
        String deleterName = "cfn-deleter-" + suffix();
        UserCredentials deleter = user(account, deleterName);
        String stack = "orgs-deleted-" + suffix();
        createStack(new Caller(creator.accessKeyId(), null), stack, unitTemplate(root(account), "deleted-unit"),
                "CREATE_COMPLETE");

        CfnStackWaits.deleteStack(stack, auth(deleter.accessKeyId(), STACK_REGION, "cloudformation"));
        organizations(deleter.accessKeyId(), null, "DescribeOrganization", "{}");

        List<JsonNode> records = organizationsRecords(account, bucket);
        JsonNode deleted = only(records, "DeleteOrganizationalUnit");
        assertInvoked(deleted, account, only(records, "DescribeOrganization"));
        assertThat(deleted.path("userIdentity").path("userName").asString(), equalTo(deleterName));
        assertThat(only(records, "CreateOrganizationalUnit").path("userIdentity").path("userName").asString(),
                not(equalTo(deleterName)));
    }

    @Test
    void aRollbackIsRecordedAsTheCreateStackCaller() throws IOException {
        String account = account();
        String bucket = startTrail(account);
        createOrganization(account);
        String user = "cfn-rolled-back-" + suffix();
        UserCredentials caller = user(account, user);
        String stack = "orgs-rolled-back-" + suffix();
        String template = """
            {
              "Resources": {
                "Unit": {"Type": "AWS::Organizations::OrganizationalUnit",
                         "Properties": {"Name": "rolled-back-unit", "ParentId": "%s"}}%s
              }
            }
            """.formatted(root(account), CfnStackWaits.failingResourceAfter("Unit"));

        createStack(new Caller(caller.accessKeyId(), null), stack, template, "ROLLBACK_COMPLETE");
        organizations(caller.accessKeyId(), null, "DescribeOrganization", "{}");

        List<JsonNode> records = organizationsRecords(account, bucket);
        JsonNode direct = only(records, "DescribeOrganization");
        JsonNode created = only(records, "CreateOrganizationalUnit");
        JsonNode deleted = only(records, "DeleteOrganizationalUnit");
        assertInvoked(created, account, direct);
        assertInvoked(deleted, account, direct);
        assertThat(deleted.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(deleted.path("requestParameters").path("organizationalUnitId").asString(),
                equalTo(created.path("responseElements").path("organizationalUnit").path("id").asString()));
    }

    @Test
    void theAccountItselfAndARoleSessionAreRecordedAsTheyAreWhenTheyCallDirectly() throws IOException {
        String account = account();
        String bucket = startTrail(account);
        createOrganization(account);
        String role = EnforcementFixtures.createRole(cleanup, baseUri.getPort(), account, "/",
                "cfn-session-" + suffix(), "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\","
                        + "\"Resource\":\"*\"}]}");
        Session session = EnforcementFixtures.assumeRole(baseUri.getPort(), account, role);
        Caller accountCaller = new Caller(account, null);
        Caller sessionCaller = new Caller(session.accessKeyId(), session.sessionToken());

        createStack(accountCaller, "orgs-account-" + suffix(), unitTemplate(root(account), "account-unit"),
                "CREATE_COMPLETE");
        organizations(account, null, "ListRoots", "{}");
        createStack(sessionCaller, "orgs-session-" + suffix(), unitTemplate(root(account), "session-unit"),
                "CREATE_COMPLETE");
        organizations(session.accessKeyId(), session.sessionToken(), "DescribeOrganization", "{}");

        List<JsonNode> records = organizationsRecords(account, bucket);
        List<JsonNode> units = named(records, "CreateOrganizationalUnit");
        assertThat(units, hasSize(2));
        JsonNode byAccount = unitNamed(units, "account-unit");
        JsonNode bySession = unitNamed(units, "session-unit");
        JsonNode accountDirect = named(records, "ListRoots").stream()
                .filter(record -> account.equals(record.path("userIdentity").path("accessKeyId").asString()))
                .findFirst().orElseThrow();
        assertDirect(accountDirect, account);
        assertInvoked(byAccount, account, accountDirect);
        JsonNode sessionDirect = only(records, "DescribeOrganization");
        assertDirect(sessionDirect, session.accessKeyId());
        assertInvoked(bySession, account, sessionDirect);
    }

    @Test
    void stacksTwoCallersRunAtOnceAreEachRecordedAsTheirOwnCaller() throws IOException {
        String account = account();
        String bucket = startTrail(account);
        createOrganization(account);
        String root = root(account);
        String firstName = "cfn-first-" + suffix();
        String secondName = "cfn-second-" + suffix();
        UserCredentials first = user(account, firstName);
        UserCredentials second = user(account, secondName);
        String firstStack = "orgs-first-" + suffix();
        String secondStack = "orgs-second-" + suffix();

        sendCreateStack(new Caller(first.accessKeyId(), null), firstStack, unitsTemplate(root, "first"));
        sendCreateStack(new Caller(second.accessKeyId(), null), secondStack, unitsTemplate(root, "second"));
        CfnStackWaits.awaitStatus(firstStack, "CREATE_COMPLETE",
                auth(first.accessKeyId(), STACK_REGION, "cloudformation"));
        CfnStackWaits.awaitStatus(secondStack, "CREATE_COMPLETE",
                auth(second.accessKeyId(), STACK_REGION, "cloudformation"));

        List<JsonNode> units = named(organizationsRecords(account, bucket), "CreateOrganizationalUnit");
        assertThat(units, hasSize(8));
        for (JsonNode unit : units) {
            String name = unit.path("requestParameters").path("name").asString();
            String expected = name.startsWith("first-") ? firstName : secondName;
            assertThat(unit.toString(), unit.path("userIdentity").path("userName").asString(), equalTo(expected));
            assertThat(unit.path("userIdentity").path("invokedBy").asString(), equalTo(CLOUDFORMATION));
        }
    }

    /** A call the caller made directly: its own address and agent, its key, no {@code invokedBy}. */
    private static void assertDirect(JsonNode record, String accessKeyId) {
        assertThat(record.toString(), record.path("userIdentity").has("invokedBy"), equalTo(false));
        assertThat(record.path("userIdentity").path("accessKeyId").asString(), equalTo(accessKeyId));
        assertThat(record.path("sourceIPAddress").asString(), not(equalTo(CLOUDFORMATION)));
        assertThat(record.path("userAgent").asString(), not(equalTo(CLOUDFORMATION)));
    }

    /**
     * A call CloudFormation made for the caller of {@code direct}: that caller's identity without its key, invoked by
     * CloudFormation, which is also its address and agent, and no TLS details.
     */
    private static void assertInvoked(JsonNode record, String account, JsonNode direct) {
        ObjectNode expected = ((ObjectNode) direct.path("userIdentity")).deepCopy();
        expected.remove("accessKeyId");
        expected.put("invokedBy", CLOUDFORMATION);
        assertThat(record.toString(), record.path("userIdentity"), equalTo(expected));
        assertThat(record.path("sourceIPAddress").asString(), equalTo(CLOUDFORMATION));
        assertThat(record.path("userAgent").asString(), equalTo(CLOUDFORMATION));
        assertThat(record.has("tlsDetails"), equalTo(false));
        assertThat(record.path("eventType").asString(), equalTo("AwsApiCall"));
        assertThat(record.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(record.path("awsRegion").asString(), equalTo(RECORDED_REGION));
        assertThat(record.path("recipientAccountId").asString(), equalTo(account));
        assertThat(record.has("errorCode"), equalTo(false));
    }

    private static String unitTemplate(String root, String name) {
        return """
            {"Resources": {"Unit": {"Type": "AWS::Organizations::OrganizationalUnit",
                                    "Properties": {"Name": "%s", "ParentId": "%s"}}}}
            """.formatted(name, root);
    }

    /** Four units, so the two stacks' provisioning overlaps. */
    private static String unitsTemplate(String root, String prefix) {
        StringBuilder resources = new StringBuilder();
        for (int i = 1; i <= 4; i++) {
            if (i > 1) {
                resources.append(',');
            }
            resources.append("\"Unit").append(i).append("\": {\"Type\": \"AWS::Organizations::OrganizationalUnit\","
                    + " \"Properties\": {\"Name\": \"").append(prefix).append('-').append(i)
                    .append("\", \"ParentId\": \"").append(root).append("\"}}");
        }
        return "{\"Resources\": {" + resources + "}}";
    }

    private static JsonNode unitNamed(List<JsonNode> units, String name) {
        return units.stream().filter(unit -> name.equals(unit.path("requestParameters").path("name").asString()))
                .findFirst().orElseThrow(() -> new AssertionError(name + " in " + units));
    }

    /** A credential a request signs with: an access key and, for a role session, its token. */
    private record Caller(String accessKeyId, String sessionToken) {
        RequestSpecification sign(RequestSpecification request, String service) {
            request.header("Authorization", auth(accessKeyId, STACK_REGION, service));
            return sessionToken == null ? request : request.header("X-Amz-Security-Token", sessionToken);
        }
    }

    private void createStack(Caller caller, String stack, String template, String expectedStatus) {
        sendCreateStack(caller, stack, template);
        CfnStackWaits.awaitStatus(stack, expectedStatus, auth(caller.accessKeyId(), STACK_REGION, "cloudformation"));
    }

    private void sendCreateStack(Caller caller, String stack, String template) {
        caller.sign(given().contentType("application/x-www-form-urlencoded"), "cloudformation")
                .formParam("Action", "CreateStack")
                .formParam("StackName", stack)
                .formParam("TemplateBody", template)
                .when().post("/").then().statusCode(200);
        String authorization = auth(caller.accessKeyId(), STACK_REGION, "cloudformation");
        cleanup.register(() -> CfnStackWaits.deleteStack(stack, authorization));
    }

    private static XmlPath stackXml(String accessKeyId, String stack) {
        return given().contentType("application/x-www-form-urlencoded")
                .header("Authorization", auth(accessKeyId, STACK_REGION, "cloudformation"))
                .formParam("Action", "DescribeStacks").formParam("StackName", stack)
                .when().post("/").then().statusCode(200).extract().xmlPath();
    }

    private UserCredentials user(String account, String name) {
        return EnforcementFixtures.createUser(cleanup, baseUri.getPort(), auth(account, "iam"), name);
    }

    private void createOrganization(String account) {
        organizations(account, null, "CreateOrganization", "{\"FeatureSet\":\"ALL\"}");
        cleanup.register(() -> OrganizationsRequests.request(account, "DeleteOrganization", "{}").when().post("/"));
    }

    private static String root(String account) {
        return OrganizationsRequests.request(account, "ListRoots", "{}").when().post("/").then().statusCode(200)
                .extract().jsonPath().getString("Roots[0].Id");
    }

    private static void organizations(String accessKeyId, String sessionToken, String action, String body) {
        RequestSpecification request = OrganizationsRequests.request(accessKeyId, STACK_REGION, action, body);
        if (sessionToken != null) {
            request.header("X-Amz-Security-Token", sessionToken);
        }
        request.when().post("/").then().statusCode(200);
    }

    private String startTrail(String account) {
        String bucket = "ct-orgs-invoked-" + suffix();
        given().port(baseUri.getPort()).header("Authorization", auth(account, "s3"))
                .when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth(account, "s3"), bucket));
        cloudTrail(account, "CreateTrail", "{\"Name\":\"" + bucket + "\",\"S3BucketName\":\"" + bucket
                + "\",\"IncludeGlobalServiceEvents\":true}");
        cleanup.register(() -> cloudTrail(account, "DeleteTrail", "{\"Name\":\"" + bucket + "\"}"));
        cloudTrail(account, "StartLogging", "{\"Name\":\"" + bucket + "\"}");
        return bucket;
    }

    private static void cloudTrail(String account, String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), action, body).then().statusCode(200);
    }

    /** The Organizations records of {@code account}, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> organizationsRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> "organizations.amazonaws.com".equals(record.path("eventSource").asString()))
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

    private static String account() {
        return "6616" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private static String suffix() {
        return UUID.randomUUID().toString().substring(0, 8);
    }
}
