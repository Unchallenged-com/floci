package io.floci.aws.services.organizations;

import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.Session;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.OrganizationsFixture;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.ValidatableResponse;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.net.URI;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;

/**
 * Under IAM enforcement an Organizations request carries {@code organizations:PolicyType}, as the Organizations user
 * guide gives it: the type a CreatePolicy creates ({@code Type}) or a ListPolicies or ListPoliciesForTarget lists
 * ({@code Filter}), and, on an operation taking a policy as its argument, the type of that policy.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class OrganizationsPolicyTypeConditionKeyIntegrationTest {

    private static final String OWNER = "310000000071";
    private static final String TAG_POLICY_CONTENT =
            "{\\\"tags\\\":{\\\"team\\\":{\\\"tag_key\\\":{\\\"@@assign\\\":\\\"Team\\\"}}}}";
    private static final String SCP_CONTENT = "{\\\"Version\\\":\\\"2012-10-17\\\",\\\"Statement\\\":"
            + "[{\\\"Effect\\\":\\\"Allow\\\",\\\"Action\\\":\\\"*\\\",\\\"Resource\\\":\\\"*\\\"}]}";
    /** The user guide's example: any Organizations operation, on tag policies alone. */
    private static final String TAG_POLICIES_ONLY = """
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"organizations:*","Resource":"*",
              "Condition":{"StringEquals":{"organizations:PolicyType":"TAG_POLICY"}}}]}""";

    @TestHTTPResource("/")
    static URI baseUri;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void aRequestCarriesTheTypeItNamesOrOfThePolicyItTakes() {
        OrganizationsFixture organizations = new OrganizationsFixture();
        organizations.request(OWNER, "CreateOrganization", "{\"FeatureSet\":\"ALL\"}").post("/").then()
                .statusCode(200);
        cleanup.register(organizations::cleanup);
        String root = organizations.request(OWNER, "ListRoots", "{}").post("/").then().statusCode(200)
                .extract().path("Roots[0].Id");
        for (String type : new String[] {"TAG_POLICY", "SERVICE_CONTROL_POLICY"}) {
            organizations.request(OWNER, "EnablePolicyType",
                    "{\"RootId\":\"" + root + "\",\"PolicyType\":\"" + type + "\"}").post("/").then().statusCode(200);
        }
        String scp = createPolicy(organizations, "scp", "SERVICE_CONTROL_POLICY", SCP_CONTENT);
        String roleArn = EnforcementFixtures.createRole(cleanup, baseUri.getPort(), OWNER, "/",
                "policy-type-" + Long.toString(System.nanoTime(), 36), TAG_POLICIES_ONLY);
        Session session = EnforcementFixtures.assumeRole(baseUri.getPort(), OWNER, roleArn);

        refused(call(session, "CreatePolicy", creation("denied", "SERVICE_CONTROL_POLICY", SCP_CONTENT)),
                "CreatePolicy");
        String tag = call(session, "CreatePolicy", creation("tags", "TAG_POLICY", TAG_POLICY_CONTENT))
                .statusCode(200).extract().path("Policy.PolicySummary.Id");
        cleanup.register(() -> organizations.request(OWNER, "DeletePolicy", policy(tag)).post("/"));

        call(session, "ListPolicies", "{\"Filter\":\"TAG_POLICY\"}").statusCode(200)
                .body("Policies[0].Id", equalTo(tag));
        refused(call(session, "ListPolicies", "{\"Filter\":\"SERVICE_CONTROL_POLICY\"}"), "ListPolicies");
        call(session, "ListPoliciesForTarget", "{\"TargetId\":\"" + root + "\",\"Filter\":\"TAG_POLICY\"}")
                .statusCode(200);
        refused(call(session, "ListPoliciesForTarget",
                "{\"TargetId\":\"" + root + "\",\"Filter\":\"SERVICE_CONTROL_POLICY\"}"), "ListPoliciesForTarget");

        call(session, "DescribePolicy", policy(tag)).statusCode(200)
                .body("Policy.PolicySummary.Type", equalTo("TAG_POLICY"));
        refused(call(session, "DescribePolicy", policy(scp)), "DescribePolicy");
        refused(call(session, "DescribePolicy", policy("p-FullAWSAccess")), "DescribePolicy");
        call(session, "UpdatePolicy", "{\"PolicyId\":\"" + tag + "\",\"Description\":\"updated\"}").statusCode(200);
        refused(call(session, "UpdatePolicy", "{\"PolicyId\":\"" + scp + "\",\"Description\":\"updated\"}"),
                "UpdatePolicy");

        call(session, "AttachPolicy", attachment(tag, root)).statusCode(200);
        refused(call(session, "AttachPolicy", attachment(scp, root)), "AttachPolicy");
        call(session, "ListTargetsForPolicy", policy(tag)).statusCode(200).body("Targets[0].TargetId", equalTo(root));
        refused(call(session, "ListTargetsForPolicy", policy(scp)), "ListTargetsForPolicy");
        call(session, "DetachPolicy", attachment(tag, root)).statusCode(200);
        call(session, "DeletePolicy", policy(tag)).statusCode(200);
        refused(call(session, "DeletePolicy", policy(scp)), "DeletePolicy");
    }

    @Test
    void aTaggingRequestCarriesTheTypeOfThePolicyItNames() {
        OrganizationsFixture organizations = new OrganizationsFixture();
        organizations.request(OWNER, "CreateOrganization", "{\"FeatureSet\":\"ALL\"}").post("/").then()
                .statusCode(200);
        cleanup.register(organizations::cleanup);
        String root = organizations.request(OWNER, "ListRoots", "{}").post("/").then().statusCode(200)
                .extract().path("Roots[0].Id");
        for (String type : new String[] {"TAG_POLICY", "SERVICE_CONTROL_POLICY"}) {
            organizations.request(OWNER, "EnablePolicyType",
                    "{\"RootId\":\"" + root + "\",\"PolicyType\":\"" + type + "\"}").post("/").then().statusCode(200);
        }
        String tag = createPolicy(organizations, "tags", "TAG_POLICY", TAG_POLICY_CONTENT);
        String scp = createPolicy(organizations, "scp", "SERVICE_CONTROL_POLICY", SCP_CONTENT);
        String roleArn = EnforcementFixtures.createRole(cleanup, baseUri.getPort(), OWNER, "/",
                "policy-type-tags-" + Long.toString(System.nanoTime(), 36), TAG_POLICIES_ONLY);
        Session session = EnforcementFixtures.assumeRole(baseUri.getPort(), OWNER, roleArn);

        call(session, "TagResource", tagging(tag)).statusCode(200);
        refused(call(session, "TagResource", tagging(scp)), "TagResource");
        refused(call(session, "TagResource", tagging(root)), "TagResource");
        call(session, "ListTagsForResource", resource(tag)).statusCode(200).body("Tags[0].Key", equalTo("team"));
        refused(call(session, "ListTagsForResource", resource(scp)), "ListTagsForResource");
        refused(call(session, "ListTagsForResource", resource("p-FullAWSAccess")), "ListTagsForResource");
        call(session, "UntagResource", "{\"ResourceId\":\"" + tag + "\",\"TagKeys\":[\"team\"]}").statusCode(200);
        refused(call(session, "UntagResource", "{\"ResourceId\":\"" + scp + "\",\"TagKeys\":[\"team\"]}"),
                "UntagResource");
    }

    private String createPolicy(OrganizationsFixture organizations, String name, String type, String content) {
        String id = organizations.request(OWNER, "CreatePolicy", creation(name, type, content)).post("/").then()
                .statusCode(200).extract().path("Policy.PolicySummary.Id");
        cleanup.register(() -> organizations.request(OWNER, "DeletePolicy", policy(id)).post("/"));
        return id;
    }

    private static String creation(String name, String type, String content) {
        return "{\"Name\":\"" + name + "\",\"Description\":\"d\",\"Type\":\"" + type + "\",\"Content\":\"" + content
                + "\"}";
    }

    private static String policy(String id) {
        return "{\"PolicyId\":\"" + id + "\"}";
    }

    private static String resource(String id) {
        return "{\"ResourceId\":\"" + id + "\"}";
    }

    private static String tagging(String id) {
        return "{\"ResourceId\":\"" + id + "\",\"Tags\":[{\"Key\":\"team\",\"Value\":\"blue\"}]}";
    }

    private static String attachment(String policy, String target) {
        return "{\"PolicyId\":\"" + policy + "\",\"TargetId\":\"" + target + "\"}";
    }

    private static ValidatableResponse call(Session session, String action, String body) {
        return given().header("Authorization", auth(session.accessKeyId(), "organizations"))
                .header("X-Amz-Security-Token", session.sessionToken())
                .header("X-Amz-Target", "AWSOrganizationsV20161128." + action)
                .contentType("application/x-amz-json-1.1")
                .body(body)
                .when().post("/")
                .then();
    }

    private static void refused(ValidatableResponse response, String action) {
        response.statusCode(400).body(containsString("AccessDeniedException"))
                .body(containsString("not authorized to perform: organizations:" + action));
    }
}
