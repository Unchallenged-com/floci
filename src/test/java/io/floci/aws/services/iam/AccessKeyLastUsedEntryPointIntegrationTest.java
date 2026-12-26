package io.floci.aws.services.iam;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testutil.AppSyncRequestSigner;
import io.floci.aws.testutil.BedrockApiKeyTokens;
import io.floci.aws.testutil.SigV4TokenTestHelper;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.RestAssured;
import io.restassured.response.ValidatableResponse;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.identity.spi.AwsCredentialsIdentity;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.appsync.AppSyncClient;
import software.amazon.awssdk.services.appsync.model.AuthenticationType;
import software.amazon.awssdk.services.iam.IamClient;
import software.amazon.awssdk.services.iam.model.AccessKeyLastUsed;

import java.net.URI;
import java.time.Instant;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * A request that an entry point authenticates itself, outside the request filters, is a use of the key it was
 * signed with once its signature verifies, as a request the filters authenticate is: the credential report
 * documents the column as the date the key "was most recently used to sign an AWS API request". The service
 * recorded is the namespace the request is authorized under, the Region the one it was signed for.
 */
@QuarkusTest
class AccessKeyLastUsedEntryPointIntegrationTest {

    private static final String ADMIN = "test";
    private static final String GRAPHQL_BODY = "{\"query\":\"{ hello }\"}";

    @TestHTTPResource("/")
    URI baseUri;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void onlyAnAppSyncRequestWhoseSignatureVerifiesIsAUseOfItsKey() throws Exception {
        UserCredentials user = user();
        String apiId = iamApi();

        graphql(apiId, user.accessKeyId(), "not-the-secret-of-this-key").statusCode(400);
        assertNull(lastUsed(user.accessKeyId()).lastUsedDate());

        graphql(apiId, user.accessKeyId(), user.secretAccessKey());

        AccessKeyLastUsed used = lastUsed(user.accessKeyId());
        assertNotNull(used.lastUsedDate());
        assertEquals("appsync", used.serviceName());
        assertEquals("us-east-1", used.region());
    }

    @Test
    void onlyAnIamAuthenticationTokenWhoseSignatureVerifiesIsAUseOfItsKey() throws Exception {
        UserCredentials user = user();

        validateIamAuthToken(SigV4TokenTestHelper.createElastiCacheToken("used-cache", "alice", user.accessKeyId(),
                "not-the-secret-of-this-key", Instant.now(), 900)).statusCode(403);
        assertNull(lastUsed(user.accessKeyId()).lastUsedDate());

        validateIamAuthToken(SigV4TokenTestHelper.createElastiCacheToken("used-cache", "alice", user.accessKeyId(),
                user.secretAccessKey(), Instant.now(), 900)).statusCode(200);

        AccessKeyLastUsed used = lastUsed(user.accessKeyId());
        assertNotNull(used.lastUsedDate());
        assertEquals("elasticache", used.serviceName());
        assertEquals("us-east-1", used.region());
    }

    @Test
    void aShortTermBedrockApiKeyIsAUseOfTheKeyThatSignedItForBedrock() {
        UserCredentials user = user();
        String apiKey = BedrockApiKeyTokens.shortTermKey(
                AwsCredentialsIdentity.create(user.accessKeyId(), user.secretAccessKey()), "eu-west-1");

        given()
                .header("Authorization", "Bearer " + apiKey)
                .contentType("application/json")
                .body("{\"messages\":[{\"role\":\"user\",\"content\":[{\"text\":\"hi\"}]}]}")
        .when()
                .post("/model/anthropic.claude-3-haiku-20240307-v1:0/converse")
        .then()
                .statusCode(200);

        AccessKeyLastUsed used = lastUsed(user.accessKeyId());
        assertNotNull(used.lastUsedDate());
        assertEquals("bedrock", used.serviceName());
        assertEquals("eu-west-1", used.region());
    }

    private UserCredentials user() {
        return EnforcementFixtures.createUser(cleanup, baseUri.getPort(), auth(ADMIN, "iam"),
                "entry-point-" + UUID.randomUUID().toString().substring(0, 8));
    }

    private String iamApi() {
        try (AppSyncClient appSync = AwsTestClients.create(AppSyncClient.builder(), ADMIN, ADMIN, Region.US_EAST_1)) {
            String apiId = appSync.createGraphqlApi(request -> request
                    .name("entry-point-" + UUID.randomUUID().toString().substring(0, 8))
                    .authenticationType(AuthenticationType.AWS_IAM)).graphqlApi().apiId();
            cleanup.register(() -> {
                try (AppSyncClient remover = AwsTestClients.create(AppSyncClient.builder(), ADMIN, ADMIN,
                        Region.US_EAST_1, baseUri)) {
                    remover.deleteGraphqlApi(request -> request.apiId(apiId));
                }
            });
            return apiId;
        }
    }

    private static ValidatableResponse graphql(String apiId, String accessKeyId, String secretKey)
            throws Exception {
        return given()
                .headers(AppSyncRequestSigner.signedHeaders(apiId, "localhost:" + RestAssured.port, GRAPHQL_BODY,
                        accessKeyId, secretKey, "us-east-1", Instant.now()))
                .contentType("application/json")
                .body(GRAPHQL_BODY)
        .when()
                .post("/v1/apis/" + apiId + "/graphql")
        .then();
    }

    private static ValidatableResponse validateIamAuthToken(String token) {
        return given()
                .header("Authorization", auth(ADMIN, "elasticache"))
                .contentType("application/x-www-form-urlencoded")
                .formParam("Action", "ValidateIamAuthToken")
                .formParam("Version", "2015-02-02")
                .formParam("Token", token)
        .when()
                .post("/")
        .then();
    }

    private static AccessKeyLastUsed lastUsed(String accessKeyId) {
        try (IamClient iam = AwsTestClients.create(IamClient.builder(), ADMIN, ADMIN, Region.US_EAST_1)) {
            return iam.getAccessKeyLastUsed(request -> request.accessKeyId(accessKeyId)).accessKeyLastUsed();
        }
    }
}
