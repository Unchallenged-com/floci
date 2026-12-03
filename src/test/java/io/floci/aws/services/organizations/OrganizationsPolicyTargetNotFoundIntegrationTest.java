package io.floci.aws.services.organizations;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.http.urlconnection.UrlConnectionHttpClient;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.organizations.OrganizationsClient;
import software.amazon.awssdk.services.organizations.model.OrganizationsException;

import java.net.URI;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * AttachPolicy, DetachPolicy, ListPoliciesForTarget and DescribeEffectivePolicy list
 * TargetNotFoundException, "We can't find a root, OU, account, or policy with the TargetId that you
 * specified", and none of OrganizationalUnitNotFoundException, AccountNotFoundException or
 * RootNotFoundException:
 * https://docs.aws.amazon.com/organizations/latest/APIReference/API_AttachPolicy.html,
 * https://docs.aws.amazon.com/organizations/latest/APIReference/API_DetachPolicy.html,
 * https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListPoliciesForTarget.html,
 * https://docs.aws.amazon.com/organizations/latest/APIReference/API_DescribeEffectivePolicy.html
 */
@QuarkusTest
class OrganizationsPolicyTargetNotFoundIntegrationTest {

    @ParameterizedTest
    @CsvSource({"582917000001,ou-abcd-99999999", "582917000002,999999999999", "582917000003,r-zzzz"})
    void policyCallsNamingAMissingTargetAnswerTargetNotFound(String account, String missingTarget) {
        try (OrganizationsClient client = client(account)) {
            client.createOrganization(request -> request.featureSet("ALL"));
            try {
                String root = client.listRoots().roots().getFirst().id();
                client.enablePolicyType(request -> request.rootId(root).policyType("TAG_POLICY"));
                String policyId = client.createPolicy(request -> request.name("Tags").description("tags")
                        .type("TAG_POLICY").content("{}")).policy().policySummary().id();
                try {
                    assertTargetNotFound(() -> client.attachPolicy(request -> request
                            .policyId(policyId).targetId(missingTarget)));
                    assertTargetNotFound(() -> client.detachPolicy(request -> request
                            .policyId(policyId).targetId(missingTarget)));
                    assertTargetNotFound(() -> client.listPoliciesForTarget(request -> request
                            .targetId(missingTarget).filter("TAG_POLICY")));
                } finally {
                    client.deletePolicy(request -> request.policyId(policyId));
                }
            } finally {
                client.deleteOrganization();
            }
        }
    }

    /**
     * Only an account: DescribeEffectivePolicy "Specifying an organization root or organizational unit
     * (OU) as the target is not supported", and the reference does not say which error a missing one gets.
     */
    @Test
    void describeEffectivePolicyForAMissingAccountAnswersTargetNotFound() {
        try (OrganizationsClient client = client("582917000004")) {
            client.createOrganization(request -> request.featureSet("ALL"));
            try {
                String root = client.listRoots().roots().getFirst().id();
                client.enablePolicyType(request -> request.rootId(root).policyType("TAG_POLICY"));
                assertTargetNotFound(() -> client.describeEffectivePolicy(request -> request
                        .policyType("TAG_POLICY").targetId("999999999999")));
            } finally {
                client.deleteOrganization();
            }
        }
    }

    private static void assertTargetNotFound(Executable call) {
        OrganizationsException error = assertThrows(OrganizationsException.class, call);
        assertEquals("TargetNotFoundException", error.awsErrorDetails().errorCode());
        assertEquals(400, error.statusCode());
    }

    private static OrganizationsClient client(String account) {
        return OrganizationsClient.builder()
                .endpointOverride(URI.create("http://localhost:" + RestAssured.port))
                .httpClientBuilder(UrlConnectionHttpClient.builder())
                .region(Region.US_EAST_1)
                .credentialsProvider(StaticCredentialsProvider.create(AwsBasicCredentials.create(account, "test")))
                .build();
    }
}
