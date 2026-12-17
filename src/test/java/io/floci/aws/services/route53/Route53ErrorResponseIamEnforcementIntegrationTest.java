package io.floci.aws.services.route53;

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

import static io.floci.aws.services.route53.Route53ErrorResponseIntegrationTest.ERROR_RESPONSE;
import static io.floci.aws.services.route53.Route53ErrorResponseIntegrationTest.assertRoute53Error;
import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;

/**
 * A Route 53 request refused before Route 53 serves it is answered in Route 53's error document too, as every failed
 * REST request is ("REST Responses", Route 53 API Reference). Route 53 answers a request it cannot authenticate with
 * an XML declaration before the document, {@code <?xml version="1.0"?>}, as recorded for an unsigned request
 * ({@code MissingAuthenticationToken}) and for a signature that does not match ({@code SignatureDoesNotMatch}).
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class Route53ErrorResponseIamEnforcementIntegrationTest {

    private static final String ACCOUNT = "741686000031";
    private static final String DECLARED = "<?xml version=\"1.0\"?>\n" + ERROR_RESPONSE;
    private static final String ZONE = "/2013-04-01/hostedzone/Z0000000000000000000";

    @TestHTTPResource("/")
    URI baseUri;

    @Inject
    IamService iamService;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void anUnsignedRequestIsRefusedInRoute53sErrorDocument() {
        assertRoute53Error(given().get(ZONE), 403, "MissingAuthenticationToken", DECLARED);
    }

    @Test
    void anUnknownAccessKeyIsRefusedInRoute53sErrorDocument() {
        String authorization = "AWS4-HMAC-SHA256 Credential=AKIADOESNOTEXIST0000/20260101/us-east-1/route53/"
                + "aws4_request, SignedHeaders=host, Signature=not-a-real-signature";

        assertRoute53Error(given().header("Authorization", authorization).get(ZONE), 403, "InvalidClientTokenId",
                DECLARED);
    }

    @Test
    void anExpiredSessionIsRefusedInRoute53sErrorDocument() {
        String accessKeyId = "ASIASESSION"
                + UUID.randomUUID().toString().replace("-", "").substring(0, 9).toUpperCase(Locale.ROOT);
        cleanup.register(() -> iamService.unregisterSession(ACCOUNT, accessKeyId));
        iamService.registerSessionForAccount(ACCOUNT, accessKeyId, "secret",
                "arn:aws:iam::" + ACCOUNT + ":role/expired-session-role", Instant.parse("2020-01-01T00:00:00Z"), null);

        assertRoute53Error(given().header("Authorization", auth(accessKeyId, "route53")).get(ZONE), 403,
                "ExpiredTokenException", DECLARED);
    }

    @Test
    void aBearerTokenIsRefusedInRoute53sErrorDocument() {
        assertRoute53Error(given().header("Authorization", "Bearer not-an-aws-credential").get(ZONE), 400,
                "IncompleteSignature", DECLARED);
    }

    @Test
    void aCallerWithoutPermissionIsRefusedInRoute53sErrorDocument() {
        String user = "r53-error-" + UUID.randomUUID();
        String key = EnforcementFixtures.createUser(cleanup, baseUri.getPort(), auth(ACCOUNT, "iam"), user)
                .accessKeyId();

        assertRoute53Error(given().header("Authorization", auth(key, "route53")).get(ZONE), 403, "AccessDenied");
    }
}
