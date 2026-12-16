package io.floci.aws.services.ecr.registry;

import io.floci.aws.services.cloudtrail.CloudTrailService;
import io.floci.aws.services.ecr.registry.EcrRegistryTokens.RegistryCaller;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.SidecarServiceSettingsProfile;
import io.floci.aws.testing.SignedIamUsers;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.RestAssured;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ecr.EcrClient;
import tools.jackson.databind.JsonNode;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * The registry's side of a token: it expires after the 12 hours AWS documents, with ECR's {@code DENIED} answer and no
 * challenge, and it stands for the IAM caller it was issued to, which a CloudTrail record of a registry call names.
 */
@QuarkusTest
@TestProfile(SidecarServiceSettingsProfile.class)
class EcrRegistryTokensIntegrationTest {

    private static final String REGISTRY_PATH = "/v2/000000000000/us-east-1/any-repository/tags/list";

    @Inject
    EcrRegistryTokens tokens;

    @Inject
    CloudTrailService cloudTrail;

    @AfterEach
    void restoreClock() {
        tokens.setClock(Clock.systemUTC());
    }

    @Test
    void anExpiredTokenIsDeniedWithoutAChallenge() throws Exception {
        try (SignedIamUsers.User user = SignedIamUsers.createUser(endpoint(), "ecr-expiring-")) {
            String token = tokenOf(user);
            tokens.setClock(Clock.fixed(Instant.now().plus(Duration.ofHours(12)).plusSeconds(1), ZoneOffset.UTC));

            Response response = given().header("Authorization", "Basic " + token).get(REGISTRY_PATH);

            assertEquals(403, response.statusCode());
            assertNull(response.header("WWW-Authenticate"));
            assertEquals("application/json; charset=utf-8", response.header("Content-Type"));
            assertEquals("registry/2.0", response.header("Docker-Distribution-API-Version"));
            assertEquals("{\"errors\":[{\"code\":\"DENIED\",\"message\":\"Your authorization token has expired. "
                    + "Reauthenticate and try again.\"}]}", response.asString());
        }
    }

    @Test
    void aLayerUrlPastItsHourIsRefusedAsAnExpiredPresignedRequest() {
        URI url = URI.create(tokens.presignLayerUrl("http://localhost:" + RestAssured.port
                + "/v2/000000000000/us-east-1/any-repository/blobs/sha256:" + "0".repeat(64)));
        tokens.setClock(Clock.fixed(Instant.now().plus(Duration.ofHours(1)).plusSeconds(1), ZoneOffset.UTC));

        Response response = given().urlEncodingEnabled(false).get(url.getRawPath() + "?" + url.getRawQuery());

        assertEquals(403, response.statusCode());
        assertEquals("application/xml", response.header("Content-Type"));
        assertEquals("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>AccessDenied</Code>"
                + "<Message>Request has expired.</Message></Error>", response.asString());
    }

    @Test
    void aTokenStandsForTheCallerItWasIssuedToAsCloudTrailNamesIt() throws Exception {
        try (SignedIamUsers.User user = SignedIamUsers.createUser(endpoint(), "ecr-caller-")) {
            String token = tokenOf(user);

            EcrRegistryTokens.Check check = tokens.check("Basic " + token, "us-east-1");

            RegistryCaller caller = assertInstanceOf(EcrRegistryTokens.Valid.class, check).caller();
            assertEquals(user.accessKeyId(), caller.accessKeyId());
            assertEquals("000000000000", caller.accountId());
            assertEquals("us-east-1", caller.region());
            JsonNode identity = cloudTrail.userIdentity(caller.accessKeyId());
            assertEquals("IAMUser", identity.path("type").asText());
            assertEquals("arn:aws:iam::000000000000:user/" + user.name(), identity.path("arn").asText());
            assertEquals(user.accessKeyId(), identity.path("accessKeyId").asText());
        }
    }

    private static String tokenOf(SignedIamUsers.User user) {
        try (EcrClient ecr = AwsTestClients.create(EcrClient.builder(), user.accessKeyId(), user.secretAccessKey(),
                Region.US_EAST_1)) {
            return ecr.getAuthorizationToken().authorizationData().getFirst().authorizationToken();
        }
    }

    private static URI endpoint() {
        return URI.create("http://localhost:" + RestAssured.port + "/");
    }
}
