package io.floci.aws.services.organizations;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.RestAssured;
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
 * TagResource, UntagResource and ListTagsForResource list TargetNotFoundException, "We can't find a
 * root, OU, account, or policy with the TargetId that you specified", and none of
 * OrganizationalUnitNotFoundException, AccountNotFoundException, RootNotFoundException or
 * PolicyNotFoundException:
 * https://docs.aws.amazon.com/organizations/latest/APIReference/API_TagResource.html,
 * https://docs.aws.amazon.com/organizations/latest/APIReference/API_UntagResource.html,
 * https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListTagsForResource.html
 */
@QuarkusTest
class OrganizationsTagTargetNotFoundIntegrationTest {

    @ParameterizedTest
    @CsvSource({
        "582917100001,ou-abcd-99999999",
        "582917100002,999999999999",
        "582917100003,r-zzzz",
        "582917100004,p-zzzzzzzzzz"
    })
    void tagCallsNamingAMissingResourceAnswerTargetNotFound(String account, String missingResource) {
        try (OrganizationsClient client = client(account)) {
            client.createOrganization(request -> request.featureSet("ALL"));
            try {
                assertTargetNotFound(() -> client.tagResource(request -> request
                        .resourceId(missingResource).tags(tag -> tag.key("env").value("test"))));
                assertTargetNotFound(() -> client.untagResource(request -> request
                        .resourceId(missingResource).tagKeys("env")));
                assertTargetNotFound(() -> client.listTagsForResource(request -> request
                        .resourceId(missingResource)));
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
