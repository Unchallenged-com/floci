package io.floci.aws.services.cloudfront;

import io.floci.aws.services.iam.IamService;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.net.URI;
import java.time.Instant;
import java.util.Locale;
import java.util.UUID;

import static io.floci.aws.services.cloudfront.CloudFrontErrorResponseIntegrationTest.assertCloudFrontError;
import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;

/**
 * A CloudFront request refused before CloudFront serves it is answered in CloudFront's error document too, as
 * CloudFront's own errors are, rather than in JSON or in an {@code ErrorResponse} without CloudFront's namespace.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class CloudFrontErrorResponseIamEnforcementIntegrationTest {

    private static final String ACCOUNT = "741686000032";
    private static final String DISTRIBUTION = "/2020-05-31/distribution/E0000000000000";

    @TestHTTPResource("/")
    URI baseUri;

    @Inject
    IamService iamService;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void anUnsignedRequestIsRefusedInCloudFrontsErrorDocument() {
        assertCloudFrontError(given().get(DISTRIBUTION), 403, "MissingAuthenticationToken");
    }

    @Test
    void anUnknownAccessKeyIsRefusedInCloudFrontsErrorDocument() {
        String authorization = "AWS4-HMAC-SHA256 Credential=AKIADOESNOTEXIST0000/20260101/us-east-1/cloudfront/"
                + "aws4_request, SignedHeaders=host, Signature=not-a-real-signature";

        assertCloudFrontError(given().header("Authorization", authorization).get(DISTRIBUTION), 403,
                "InvalidClientTokenId");
    }

    @Test
    void anExpiredSessionIsRefusedInCloudFrontsErrorDocument() {
        String accessKeyId = "ASIASESSION"
                + UUID.randomUUID().toString().replace("-", "").substring(0, 9).toUpperCase(Locale.ROOT);
        cleanup.register(() -> iamService.unregisterSession(ACCOUNT, accessKeyId));
        iamService.registerSessionForAccount(ACCOUNT, accessKeyId, "secret",
                "arn:aws:iam::" + ACCOUNT + ":role/expired-session-role", Instant.parse("2020-01-01T00:00:00Z"), null);

        assertCloudFrontError(given().header("Authorization", auth(accessKeyId, "cloudfront")).get(DISTRIBUTION), 403,
                "ExpiredTokenException");
    }

    @Test
    void aBearerTokenIsRefusedInCloudFrontsErrorDocument() {
        assertCloudFrontError(given().header("Authorization", "Bearer not-an-aws-credential").get(DISTRIBUTION), 400,
                "IncompleteSignature");
    }

    @Test
    void aCallerWithoutPermissionIsRefusedInCloudFrontsErrorDocument() {
        String user = "cf-error-" + UUID.randomUUID();
        String key = EnforcementFixtures.createUser(cleanup, baseUri.getPort(), auth(ACCOUNT, "iam"), user)
                .accessKeyId();

        assertCloudFrontError(given().header("Authorization", auth(key, "cloudfront")).get(DISTRIBUTION), 403,
                "AccessDenied");
    }
}
