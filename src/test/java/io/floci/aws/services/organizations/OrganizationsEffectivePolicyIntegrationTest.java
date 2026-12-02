package io.floci.aws.services.organizations;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestMethodOrder;

import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.List;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * DescribeEffectivePolicy computes the effective policy the way the Organizations guide's
 * inheritance examples do (https://docs.aws.amazon.com/organizations/latest/userguide/inheritance-examples.html),
 * with the operators of https://docs.aws.amazon.com/organizations/latest/userguide/policy-operators.html applied
 * and left out of the result. The organization is the examples' own: OU1 holds one account, OU2 another.
 * Uses its own management account so it never contends with the other Organizations classes.
 */
@QuarkusTest
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class OrganizationsEffectivePolicyIntegrationTest {

    private static final String CONTENT_TYPE = "application/x-amz-json-1.1";
    private static final String TARGET_PREFIX = "AWSOrganizationsV20161128.";
    private static final String MANAGEMENT_ACCOUNT = "292929292929";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final String POLICY_A = """
            {"tags":{"costcenter":{"tag_key":{"@@assign":"CostCenter"},
              "tag_value":{"@@assign":["Development","Support"]}}}}""";

    private String rootId;
    private String ou1Id;
    private String ou2Id;
    private String ou1AccountId;
    private String ou2AccountId;
    private final List<String[]> attachments = new ArrayList<>();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    @Order(1)
    void createTheExamplesOrganization() {
        call("CreateOrganization", "{\"FeatureSet\":\"ALL\"}");
        rootId = call("ListRoots", "{}").path("Roots").get(0).path("Id").asText();
        call("EnablePolicyType", "{\"RootId\":\"" + rootId + "\",\"PolicyType\":\"TAG_POLICY\"}");
        ou1Id = createOrganizationalUnit("OU1");
        ou2Id = createOrganizationalUnit("OU2");
        ou1AccountId = createAccountIn(ou1Id, "ou1");
        ou2AccountId = createAccountIn(ou2Id, "ou2");
    }

    @AfterEach
    void detachEveryPolicy() {
        for (String[] attachment : attachments) {
            call("DetachPolicy", "{\"PolicyId\":\"" + attachment[0] + "\",\"TargetId\":\"" + attachment[1] + "\"}");
        }
        attachments.clear();
    }

    /** Example 1: @@assign overwrites the inherited values and adds what is not inherited. */
    @Test
    @Order(2)
    void childAssignOverwritesInheritedValuesAndAddsNewSettings() {
        attach(POLICY_A, rootId);
        attach("""
                {"tags":{"costcenter":{"tag_key":{"@@assign":"CostCenter"},
                  "tag_value":{"@@assign":["Sandbox"]},
                  "enforced_for":{"@@assign":["redshift:*","dynamodb:table"]}}}}""", ou1Id);

        assertEffective(ou1AccountId, """
                {"tags":{"costcenter":{"tag_key":"CostCenter","tag_value":["Sandbox"],
                  "enforced_for":["redshift:*","dynamodb:table"]}}}""");
    }

    /** Example 2: @@append adds to the inherited values, and adds a setting that is not inherited. */
    @Test
    @Order(3)
    void childAppendAddsToInheritedValues() {
        attach(POLICY_A, rootId);
        attach(policyC(), ou2Id);

        assertEffective(ou2AccountId, """
                {"tags":{"costcenter":{"tag_key":"CostCenter","tag_value":["Development","Support","Marketing"],
                  "enforced_for":["redshift:*","dynamodb:table"]}}}""");
    }

    /**
     * Example 3: @@remove takes the named values out of the inherited ones, and a setting left with
     * no value is no longer in the effective policy ("Compliance is not enforced for the CostCenter
     * tag key"). The guide's policy D nests enforced_for inside tag_value; it is written here beside
     * tag_value, the only reading that gives the guide's effective policy.
     */
    @Test
    @Order(4)
    void childRemoveTakesValuesOutOfInheritedOnes() {
        attach(POLICY_A, rootId);
        attach(policyC(), ou2Id);
        attach("""
                {"tags":{"costcenter":{"tag_key":{"@@assign":"CostCenter"},
                  "tag_value":{"@@remove":["Development","Marketing"]},
                  "enforced_for":{"@@remove":["redshift:*","dynamodb:table"]}}}}""", ou2AccountId);

        assertEffective(ou2AccountId, """
                {"tags":{"costcenter":{"tag_key":"CostCenter","tag_value":["Support"]}}}""");
    }

    /** Example 4: an operator the parent's child control operator does not allow is ignored. */
    @Test
    @Order(5)
    void childControlOperatorsIgnoreDisallowedOperators() {
        attach("""
                {"tags":{"project":{
                  "tag_key":{"@@operators_allowed_for_child_policies":["@@none"],"@@assign":"Project"},
                  "tag_value":{"@@operators_allowed_for_child_policies":["@@append"],
                    "@@assign":["Maintenance","Escalations"]}}}}""", rootId);
        attach("""
                {"tags":{"project":{"tag_key":{"@@assign":"PROJECT"},
                  "tag_value":{"@@append":["Escalations - research"]}}}}""", ou1Id);

        assertEffective(ou1AccountId, """
                {"tags":{"project":{"tag_key":"Project",
                  "tag_value":["Maintenance","Escalations","Escalations - research"]}}}""");
    }

    /**
     * Example 5: child control operators of policies attached at the same level intersect, so a
     * child policy "can append a value to the list of tag values but can't remove the Maintenance
     * value".
     */
    @Test
    @Order(6)
    void childControlOperatorsAtTheSameLevelIntersect() {
        attach("""
                {"tags":{"project":{"tag_value":{"@@operators_allowed_for_child_policies":["@@append"],
                  "@@assign":["Maintenance"]}}}}""", rootId);
        attach("""
                {"tags":{"project":{"tag_value":{
                  "@@operators_allowed_for_child_policies":["@@append","@@remove"]}}}}""", rootId);
        attach("""
                {"tags":{"project":{"tag_value":{"@@append":["Escalations"]}}}}""", ou1Id);
        attach("""
                {"tags":{"project":{"tag_value":{"@@remove":["Maintenance"]}}}}""", ou1Id);

        assertEffective(ou1AccountId, """
                {"tags":{"project":{"tag_value":["Maintenance","Escalations"]}}}""");
    }

    /**
     * Example 6: at the same level the policy attached first wins, and detaching and reattaching a
     * policy changes which one is evaluated first.
     */
    @Test
    @Order(7)
    void policiesAtTheSameLevelApplyInAttachmentOrder() {
        String policyJ = createPolicy("""
                {"tags":{"project":{"tag_key":{"@@assign":"PROJECT"},"tag_value":{"@@append":["Maintenance"]}}}}""");
        String policyK = createPolicy("""
                {"tags":{"project":{"tag_key":{"@@assign":"project"}}}}""");
        attachPolicy(policyJ, rootId);
        attachPolicy(policyK, rootId);

        assertEffective(ou1AccountId, """
                {"tags":{"project":{"tag_key":"PROJECT","tag_value":["Maintenance"]}}}""");

        call("DetachPolicy", "{\"PolicyId\":\"" + policyJ + "\",\"TargetId\":\"" + rootId + "\"}");
        attachments.removeIf(attachment -> attachment[0].equals(policyJ));
        attachPolicy(policyJ, rootId);

        assertEffective(ou1AccountId, """
                {"tags":{"project":{"tag_key":"project","tag_value":["Maintenance"]}}}""");
    }

    private static String policyC() {
        return """
                {"tags":{"costcenter":{"tag_key":{"@@assign":"CostCenter"},
                  "tag_value":{"@@append":["Marketing"]},
                  "enforced_for":{"@@append":["redshift:*","dynamodb:table"]}}}}""";
    }

    private void assertEffective(String accountId, String expected) {
        JsonNode response = call("DescribeEffectivePolicy",
                "{\"PolicyType\":\"TAG_POLICY\",\"TargetId\":\"" + accountId + "\"}");
        JsonNode effective = readTree(response.path("EffectivePolicy").path("PolicyContent").asText());
        assertEquals(readTree(expected), effective);
    }

    private void attach(String content, String targetId) {
        attachPolicy(createPolicy(content), targetId);
    }

    private String createPolicy(String content) {
        ObjectNode request = MAPPER.createObjectNode()
                .put("Name", "Tags" + System.nanoTime())
                .put("Type", "TAG_POLICY")
                .put("Content", content);
        return call("CreatePolicy", request.toString()).path("Policy").path("PolicySummary").path("Id").asText();
    }

    private void attachPolicy(String policyId, String targetId) {
        call("AttachPolicy", "{\"PolicyId\":\"" + policyId + "\",\"TargetId\":\"" + targetId + "\"}");
        attachments.add(new String[] {policyId, targetId});
    }

    private String createOrganizationalUnit(String name) {
        return call("CreateOrganizationalUnit", "{\"ParentId\":\"" + rootId + "\",\"Name\":\"" + name + "\"}")
                .path("OrganizationalUnit").path("Id").asText();
    }

    private String createAccountIn(String parentId, String name) {
        String accountId = call("CreateAccount",
                "{\"Email\":\"" + name + "@example.com\",\"AccountName\":\"" + name + "\"}")
                .path("CreateAccountStatus").path("AccountId").asText();
        call("MoveAccount", "{\"AccountId\":\"" + accountId + "\",\"SourceParentId\":\"" + rootId
                + "\",\"DestinationParentId\":\"" + parentId + "\"}");
        return accountId;
    }

    private JsonNode call(String action, String body) {
        String response = organizations(action, body)
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .extract().asString();
        return readTree(response.isEmpty() ? "{}" : response);
    }

    private static JsonNode readTree(String json) {
        try {
            return MAPPER.readTree(json);
        } catch (JsonProcessingException e) {
            throw new UncheckedIOException(e);
        }
    }

    private RequestSpecification organizations(String action, String body) {
        return given()
                .header("Authorization", "AWS4-HMAC-SHA256 Credential=" + MANAGEMENT_ACCOUNT
                        + "/20260822/us-east-1/organizations/aws4_request, SignedHeaders=host, Signature=abc")
                .header("X-Amz-Target", TARGET_PREFIX + action)
                .contentType(CONTENT_TYPE)
                .body(body);
    }
}
