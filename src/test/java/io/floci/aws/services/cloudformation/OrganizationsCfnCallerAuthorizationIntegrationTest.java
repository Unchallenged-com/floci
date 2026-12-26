package io.floci.aws.services.cloudformation;

import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.RequestScopes;
import io.floci.aws.core.common.RequestScopes.OnBehalf;
import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.services.organizations.OrganizationsJsonHandler;
import io.floci.aws.testing.CfnStackWaits;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.OrganizationsRequests;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.path.json.JsonPath;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * With IAM enforcement on, each Organizations call CloudFormation makes for a stack's {@code AWS::Organizations::*}
 * resources is authorized as the stack operation's caller: "By default, CloudFormation uses a temporary session that
 * it generates from your user credentials for stack operations" (CloudFormation service role guide), a forward access
 * session, for which "the service that receives a subsequent FAS request also checks the permissions of the same IAM
 * principal" (IAM User Guide, forward access sessions). The request carries {@code aws:ViaAWSService} true and
 * {@code aws:CalledVia}, {@code aws:CalledViaFirst} and {@code aws:CalledViaLast} naming
 * {@code cloudformation.amazonaws.com} (IAM global condition keys). A refused call fails its resource with the
 * refusal the same call gets from a client, and the stack rolls back.
 *
 * <p>Each test runs as its own management account, so it never contends for an organization with other classes.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class OrganizationsCfnCallerAuthorizationIntegrationTest {

    private static final String CLOUDFORMATION = "cloudformation.amazonaws.com";
    private static final String STACK_REGION = "eu-west-1";
    private static final String ALLOW_CLOUDFORMATION =
            "{\"Effect\":\"Allow\",\"Action\":\"cloudformation:*\",\"Resource\":\"*\"}";

    @TestHTTPResource("/")
    static URI baseUri;

    @Inject
    CloudTrailLogWriter writer;

    @Inject
    OrganizationsJsonHandler organizationsHandler;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void aCallerWithoutThePermissionFailsTheUnitWithTheRefusalAndTheStackRollsBack() throws IOException {
        String account = account();
        String bucket = startTrail(account);
        createOrganization(account);
        String root = root(account);
        String user = "cfn-refused-" + suffix();
        UserCredentials caller = user(account, user, ALLOW_CLOUDFORMATION);
        String stack = "orgs-refused-" + suffix();

        createStack(account, caller, stack, unitTemplate(root, "refused-unit"), "ROLLBACK_COMPLETE");
        String reason = CfnStackWaits.failedResourceReason(stack, auth(account, STACK_REGION, "cloudformation"));
        String direct = organizations(caller, "CreateOrganizationalUnit", unitRequest(root, "direct-unit"), 400)
                .getString("message");

        assertThat(reason, equalTo(direct));
        assertThat(reason, containsString("arn:aws:iam::" + account + ":user/" + user));
        assertThat(reason, containsString("is not authorized to perform: organizations:CreateOrganizationalUnit"));
        assertThat(reason, containsString("because no identity-based policy allows"));
        assertThat(units(account, root), empty());

        List<JsonNode> refusals = named(organizationsRecords(account, bucket), "CreateOrganizationalUnit");
        assertThat(refusals, hasSize(2));
        JsonNode invoked = refusals.stream()
                .filter(record -> record.path("userIdentity").has("invokedBy")).findFirst().orElseThrow();
        assertThat(invoked.toString(), invoked.path("userIdentity").path("invokedBy").asString(),
                equalTo(CLOUDFORMATION));
        assertThat(invoked.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(invoked.path("userIdentity").has("accessKeyId"), equalTo(false));
        assertThat(invoked.path("sourceIPAddress").asString(), equalTo(CLOUDFORMATION));
        assertThat(invoked.path("userAgent").asString(), equalTo(CLOUDFORMATION));
        assertThat(invoked.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(invoked.path("errorMessage").asString(), equalTo(reason));
        assertThat(invoked.path("requestParameters").isNull(), equalTo(true));
        assertThat(invoked.path("responseElements").isNull(), equalTo(true));
    }

    @Test
    void aCallerWithThePermissionCreatesTheUnitAndOneWithoutTheDeleteCannotRemoveIt() {
        String account = account();
        createOrganization(account);
        String root = root(account);
        UserCredentials creator = user(account, "cfn-creator-" + suffix(), ALLOW_CLOUDFORMATION + ","
                + "{\"Effect\":\"Allow\",\"Action\":\"organizations:CreateOrganizationalUnit\",\"Resource\":\"*\"}");
        String deleterName = "cfn-deleter-" + suffix();
        UserCredentials deleter = user(account, deleterName, ALLOW_CLOUDFORMATION);
        String stack = "orgs-allowed-" + suffix();

        createStack(account, creator, stack, unitTemplate(root, "allowed-unit"), "CREATE_COMPLETE");
        assertThat(units(account, root), hasSize(1));

        given().contentType("application/x-www-form-urlencoded")
                .header("Authorization", auth(deleter.accessKeyId(), STACK_REGION, "cloudformation"))
                .formParam("Action", "DeleteStack").formParam("StackName", stack)
                .when().post("/").then().statusCode(200);
        CfnStackWaits.awaitStatus(stack, "DELETE_FAILED", auth(account, STACK_REGION, "cloudformation"));
        assertThat(units(account, root), hasSize(1));
        String events = given().contentType("application/x-www-form-urlencoded")
                .header("Authorization", auth(account, STACK_REGION, "cloudformation"))
                .formParam("Action", "DescribeStackEvents").formParam("StackName", stack)
                .when().post("/").then().statusCode(200).extract().asString();
        assertThat(events, containsString("arn:aws:iam::" + account + ":user/" + deleterName
                + " is not authorized to perform: organizations:DeleteOrganizationalUnit"));
    }

    @Test
    void aDenyOnCallsMadeThroughCloudFormationRefusesTheStackButNotTheSameCallMadeDirectly() {
        String account = account();
        createOrganization(account);
        String root = root(account);
        UserCredentials caller = user(account, "cfn-called-via-" + suffix(), ALLOW_CLOUDFORMATION + ","
                + "{\"Effect\":\"Allow\",\"Action\":\"organizations:*\",\"Resource\":\"*\"},"
                + "{\"Effect\":\"Deny\",\"Action\":\"organizations:CreateOrganizationalUnit\",\"Resource\":\"*\","
                + "\"Condition\":{\"ForAnyValue:StringEquals\":{\"aws:CalledVia\":[\"" + CLOUDFORMATION + "\"]}}}");
        String stack = "orgs-called-via-" + suffix();

        createStack(account, caller, stack, unitTemplate(root, "called-via-unit"), "ROLLBACK_COMPLETE");
        assertThat(CfnStackWaits.failedResourceReason(stack, auth(account, STACK_REGION, "cloudformation")),
                containsString("with an explicit deny in an identity-based policy"));
        assertThat(units(account, root), empty());

        organizations(caller, "CreateOrganizationalUnit", unitRequest(root, "direct-unit"), 200);
        assertThat(units(account, root), hasSize(1));
    }

    @Test
    void anAllowOnlyForCallsMadeThroughCloudFormationLetsTheStackButNotTheSameCallMadeDirectly() {
        String account = account();
        createOrganization(account);
        String root = root(account);
        UserCredentials caller = user(account, "cfn-via-service-" + suffix(), ALLOW_CLOUDFORMATION + ","
                + "{\"Effect\":\"Allow\",\"Action\":\"organizations:CreateOrganizationalUnit\",\"Resource\":\"*\","
                + "\"Condition\":{\"Bool\":{\"aws:ViaAWSService\":\"true\"},\"StringEquals\":{"
                + "\"aws:CalledViaFirst\":\"" + CLOUDFORMATION + "\",\"aws:CalledViaLast\":\"" + CLOUDFORMATION
                + "\"}}}");
        String stack = "orgs-via-service-" + suffix();

        createStack(account, caller, stack, unitTemplate(root, "via-service-unit"), "CREATE_COMPLETE");
        assertThat(units(account, root), hasSize(1));

        assertThat(organizations(caller, "CreateOrganizationalUnit", unitRequest(root, "direct-unit"), 400)
                .getString("__type"), equalTo("AccessDeniedException"));
        assertThat(units(account, root), hasSize(1));
    }

    @Test
    void aDenyOnTheUnitsTagRefusesTheStacksDeleteAsItRefusesTheSameCallMadeDirectly() {
        String account = account();
        createOrganization(account);
        String root = root(account);
        UserCredentials creator = user(account, "cfn-tagger-" + suffix(), ALLOW_CLOUDFORMATION + ","
                + "{\"Effect\":\"Allow\",\"Action\":\"organizations:*\",\"Resource\":\"*\"}");
        String deleterName = "cfn-guarded-" + suffix();
        UserCredentials deleter = user(account, deleterName, ALLOW_CLOUDFORMATION + ","
                + "{\"Effect\":\"Allow\",\"Action\":\"organizations:*\",\"Resource\":\"*\"},"
                + "{\"Effect\":\"Deny\",\"Action\":\"organizations:DeleteOrganizationalUnit\",\"Resource\":\"*\","
                + "\"Condition\":{\"StringEquals\":{\"aws:ResourceTag/guard\":\"locked\"}}}");
        String stack = "orgs-resource-tag-" + suffix();

        createStack(account, creator, stack, """
            {"Resources": {"Unit": {"Type": "AWS::Organizations::OrganizationalUnit",
                                    "Properties": {"Name": "guarded-unit", "ParentId": "%s",
                                                   "Tags": [{"Key": "guard", "Value": "locked"}]}}}}
            """.formatted(root), "CREATE_COMPLETE");
        List<String> units = units(account, root);
        assertThat(units, hasSize(1));

        given().contentType("application/x-www-form-urlencoded")
                .header("Authorization", auth(deleter.accessKeyId(), STACK_REGION, "cloudformation"))
                .formParam("Action", "DeleteStack").formParam("StackName", stack)
                .when().post("/").then().statusCode(200);
        CfnStackWaits.awaitStatus(stack, "DELETE_FAILED", auth(account, STACK_REGION, "cloudformation"));
        assertThat(units(account, root), hasSize(1));
        String events = given().contentType("application/x-www-form-urlencoded")
                .header("Authorization", auth(account, STACK_REGION, "cloudformation"))
                .formParam("Action", "DescribeStackEvents").formParam("StackName", stack)
                .when().post("/").then().statusCode(200).extract().asString();
        assertThat(events, containsString("arn:aws:iam::" + account + ":user/" + deleterName
                + " is not authorized to perform: organizations:DeleteOrganizationalUnit"));
        assertThat(events, containsString("with an explicit deny in an identity-based policy"));

        assertThat(organizations(deleter, "DeleteOrganizationalUnit",
                "{\"OrganizationalUnitId\":\"" + units.get(0) + "\"}", 400).getString("message"),
                containsString("with an explicit deny in an identity-based policy"));
    }

    @Test
    void aDenyOnTheRequestsPolicyTypeRefusesTheCallCloudFormationMakesAsTheSameCallMadeDirectly() {
        String account = account();
        createOrganization(account);
        String root = root(account);
        UserCredentials caller = user(account, "cfn-policy-type-" + suffix(), ALLOW_CLOUDFORMATION + ","
                + "{\"Effect\":\"Allow\",\"Action\":\"organizations:*\",\"Resource\":\"*\"},"
                + "{\"Effect\":\"Deny\",\"Action\":\"organizations:EnablePolicyType\",\"Resource\":\"*\","
                + "\"Condition\":{\"StringEquals\":{\"organizations:PolicyType\":\"SERVICE_CONTROL_POLICY\"}}}");
        OnBehalf throughStack = new OnBehalf(caller.accessKeyId(), null, CLOUDFORMATION);

        AwsException refused = assertThrows(AwsException.class, () -> RequestScopes.runOnBehalf(account,
                STACK_REGION, throughStack, () -> organizationsHandler.call("EnablePolicyType",
                        policyTypeRequest(root, "SERVICE_CONTROL_POLICY"), STACK_REGION, account)));
        String direct = organizations(caller, "EnablePolicyType", policyTypeRequest(root, "SERVICE_CONTROL_POLICY")
                .toString(), 400).getString("message");

        assertThat(refused.getMessage(), equalTo(direct));
        assertThat(direct, containsString("is not authorized to perform: organizations:EnablePolicyType"));
        assertThat(direct, containsString("with an explicit deny in an identity-based policy"));
        RequestScopes.runOnBehalf(account, STACK_REGION, throughStack, () -> organizationsHandler.call(
                "EnablePolicyType", policyTypeRequest(root, "TAG_POLICY"), STACK_REGION, account));
    }

    private static JsonNode policyTypeRequest(String root, String policyType) {
        ObjectNode request = JsonNodeFactory.instance.objectNode();
        request.put("RootId", root);
        request.put("PolicyType", policyType);
        return request;
    }

    private static String unitTemplate(String root, String name) {
        return """
            {"Resources": {"Unit": {"Type": "AWS::Organizations::OrganizationalUnit",
                                    "Properties": {"Name": "%s", "ParentId": "%s"}}}}
            """.formatted(name, root);
    }

    private static String unitRequest(String root, String name) {
        return "{\"ParentId\":\"" + root + "\",\"Name\":\"" + name + "\"}";
    }

    /** Creates the stack as {@code caller}, registering its removal as the account's root, and awaits a status. */
    private void createStack(String account, UserCredentials caller, String stack, String template,
                             String expectedStatus) {
        given().contentType("application/x-www-form-urlencoded")
                .header("Authorization", auth(caller.accessKeyId(), STACK_REGION, "cloudformation"))
                .formParam("Action", "CreateStack")
                .formParam("StackName", stack)
                .formParam("TemplateBody", template)
                .when().post("/").then().statusCode(200);
        cleanup.register(() -> CfnStackWaits.deleteStack(stack, auth(account, STACK_REGION, "cloudformation")));
        CfnStackWaits.awaitStatus(stack, expectedStatus, auth(account, STACK_REGION, "cloudformation"));
    }

    /** A user of {@code account} holding the given statements inline. */
    private UserCredentials user(String account, String name, String statements) {
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(), auth(account, "iam"),
                name);
        EnforcementFixtures.putUserPolicy(baseUri.getPort(), auth(account, "iam"), name, "stack-caller",
                "{\"Version\":\"2012-10-17\",\"Statement\":[" + statements + "]}");
        return credentials;
    }

    private void createOrganization(String account) {
        OrganizationsRequests.request(account, "CreateOrganization", "{\"FeatureSet\":\"ALL\"}").when().post("/")
                .then().statusCode(200);
        cleanup.register(() -> OrganizationsRequests.request(account, "DeleteOrganization", "{}").when().post("/"));
    }

    private static String root(String account) {
        return OrganizationsRequests.request(account, "ListRoots", "{}").when().post("/").then().statusCode(200)
                .extract().jsonPath().getString("Roots[0].Id");
    }

    /** The units under {@code parent}, read as the account's root, deleting each when the test ends. */
    private List<String> units(String account, String parent) {
        List<String> ids = OrganizationsRequests.request(account, "ListOrganizationalUnitsForParent",
                        "{\"ParentId\":\"" + parent + "\"}").when().post("/").then().statusCode(200)
                .extract().jsonPath().getList("OrganizationalUnits.Id", String.class);
        for (String id : ids) {
            cleanup.register(() -> OrganizationsRequests.request(account, "DeleteOrganizationalUnit",
                    "{\"OrganizationalUnitId\":\"" + id + "\"}").when().post("/"));
        }
        return ids;
    }

    private static JsonPath organizations(UserCredentials caller, String action, String body, int status) {
        return OrganizationsRequests.request(caller.accessKeyId(), STACK_REGION, action, body).when().post("/")
                .then().statusCode(status).extract().jsonPath();
    }

    private String startTrail(String account) {
        String bucket = "ct-orgs-authz-" + suffix();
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

    private static String account() {
        return "6617" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private static String suffix() {
        return UUID.randomUUID().toString().substring(0, 8);
    }
}
