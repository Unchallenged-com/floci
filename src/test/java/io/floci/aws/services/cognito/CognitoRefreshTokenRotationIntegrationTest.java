package io.floci.aws.services.cognito;

import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.MutableClock;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cognitoidentityprovider.CognitoIdentityProviderClient;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AuthFlowType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AuthenticationResultType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.CognitoIdentityProviderException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.ExplicitAuthFlowsType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.FeatureType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.RefreshTokenReuseException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.RefreshTokenRotationType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserPoolClientType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserPoolTierType;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Refresh token rotation, from the caller's side with the AWS SDK. With rotation enabled on the app
 * client, "each successful request in all forms of token refresh returns a new ID, access, and refresh
 * token", the original "is invalidated after the request is complete and after an optional grace period",
 * and a token invalidated by rotation is refused with {@code RefreshTokenReuseException}
 * (amazon-cognito-user-pools-using-the-refresh-token.html, API_GetTokensFromRefreshToken.html,
 * API_RefreshTokenRotationType.html). What the pages leave open follows calls made on a real user pool.
 */
@QuarkusTest
class CognitoRefreshTokenRotationIntegrationTest {

    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();
    private static final String USERNAME = "rotation-user";
    private static final String PASSWORD = "Rotation-Passw0rd!";
    private static final String LITE_REFUSAL =
            "The following features need to be disabled for the LITE pricing tier configured: Refresh Token Rotation";
    private static final List<ExplicitAuthFlowsType> ROTATION_FLOWS =
            List.of(ExplicitAuthFlowsType.ALLOW_USER_PASSWORD_AUTH, ExplicitAuthFlowsType.ALLOW_USER_SRP_AUTH);

    /** The emulator's clock, which a grace period is measured on. */
    @Inject
    MutableClock clock;

    private CognitoIdentityProviderClient cognito;
    private String poolId;

    @BeforeEach
    void createPoolAndUser() {
        cognito = AwsTestClients.create(CognitoIdentityProviderClient.builder(), "000000000000", Region.US_EAST_1);
        poolId = cognito.createUserPool(r -> r.poolName("rotation-" + UUID.randomUUID())).userPool().id();
        cognito.adminCreateUser(r -> r.userPoolId(poolId).username(USERNAME).messageAction("SUPPRESS"));
        cognito.adminSetUserPassword(r -> r.userPoolId(poolId).username(USERNAME).password(PASSWORD)
                .permanent(true));
    }

    @AfterEach
    void deletePool() {
        cognito.deleteUserPool(r -> r.userPoolId(poolId));
        cognito.close();
    }

    @Test
    void rotationIssuesANewRefreshTokenAndRefusesTheOldOne() {
        String clientId = rotatingClient(0);
        String original = signIn(clientId).refreshToken();

        AuthenticationResultType rotated = refresh(clientId, original);

        assertNotNull(rotated.refreshToken(), "a rotating client returns a new refresh token");
        assertNotEquals(original, rotated.refreshToken());
        assertNotNull(rotated.accessToken());
        assertNotNull(rotated.idToken());
        CognitoIdentityProviderException reuse = assertRefused("RefreshTokenReuseException",
                "Refresh token reuse detected", () -> refresh(clientId, original));
        assertInstanceOf(RefreshTokenReuseException.class, reuse);
    }

    @Test
    void reuseOfAnOldTokenLeavesTheCurrentOneValid() {
        String clientId = rotatingClient(0);
        String original = signIn(clientId).refreshToken();
        String current = refresh(clientId, original).refreshToken();

        assertRefused("RefreshTokenReuseException", "Refresh token reuse detected", () -> refresh(clientId, original));

        assertNotNull(refresh(clientId, current).refreshToken(), "the current token still rotates after a reuse");
    }

    @Test
    void rotatedTokensKeepTheSessionsOriginSignInTimeAndEvent() throws Exception {
        String clientId = rotatingClient(0);
        AuthenticationResultType signedIn = signIn(clientId);

        AuthenticationResultType first = refresh(clientId, signedIn.refreshToken());
        AuthenticationResultType second = refresh(clientId, first.refreshToken());

        JsonNode original = claims(signedIn.accessToken());
        for (AuthenticationResultType rotated : List.of(first, second)) {
            JsonNode access = claims(rotated.accessToken());
            assertEquals(original.path("origin_jti").asString(), access.path("origin_jti").asString());
            assertEquals(original.path("auth_time").asLong(), access.path("auth_time").asLong());
            assertEquals(original.path("origin_jti").asString(), claims(rotated.idToken()).path("origin_jti").asString());
            assertEquals(original.path("event_id").asString(), access.path("event_id").asString());
            assertEquals(original.path("event_id").asString(), claims(rotated.idToken()).path("event_id").asString());
        }
    }

    @Test
    void revokingARotatedOutTokenRevokesItsSuccessors() {
        String clientId = rotatingClient(0);
        AuthenticationResultType signedIn = signIn(clientId);
        AuthenticationResultType rotated = refresh(clientId, signedIn.refreshToken());

        cognito.revokeToken(r -> r.clientId(clientId).token(signedIn.refreshToken()));

        assertRefused("NotAuthorizedException", "Access Token has been revoked",
                () -> cognito.getUser(r -> r.accessToken(rotated.accessToken())));
        assertRefused("NotAuthorizedException", null, () -> refresh(clientId, rotated.refreshToken()));
    }

    @Test
    void retryWithinTheGracePeriodIsAcceptedAndDisplacesTheFirstSuccessor() {
        String clientId = rotatingClient(2);
        String original = signIn(clientId).refreshToken();

        String first = refresh(clientId, original).refreshToken();
        String retried = refresh(clientId, original).refreshToken();

        assertNotNull(retried, "a retry within the grace period answers with new tokens");
        assertNotEquals(first, retried);
        assertRefused("RefreshTokenReuseException", "Refresh token reuse detected", () -> refresh(clientId, first));

        clock.advance(Duration.ofSeconds(3));
        assertRefused("RefreshTokenReuseException", "Refresh token reuse detected", () -> refresh(clientId, original));
        assertNotNull(refresh(clientId, retried).refreshToken(), "the retry's token is the current one");
    }

    @Test
    void onlyTheLastRotatedOutTokenHasAGracePeriod() {
        String clientId = rotatingClient(60);
        String original = signIn(clientId).refreshToken();
        String first = refresh(clientId, original).refreshToken();
        refresh(clientId, first);

        assertRefused("RefreshTokenReuseException", "Refresh token reuse detected", () -> refresh(clientId, original));
        assertNotNull(refresh(clientId, first).refreshToken(), "the token rotated out last is still in its grace");
    }

    @Test
    void refreshTokenAuthIsRefusedOnARotatingClient() {
        String clientId = rotatingClient(0);
        String refreshToken = signIn(clientId).refreshToken();

        assertRefused("UnsupportedOperationException", "This API does not support refresh token rotation",
                () -> cognito.initiateAuth(r -> r.clientId(clientId).authFlow(AuthFlowType.REFRESH_TOKEN_AUTH)
                        .authParameters(Map.of("REFRESH_TOKEN", refreshToken))));
        assertRefused("UnsupportedOperationException", null,
                () -> cognito.adminInitiateAuth(r -> r.userPoolId(poolId).clientId(clientId)
                        .authFlow(AuthFlowType.REFRESH_TOKEN_AUTH).authParameters(Map.of("REFRESH_TOKEN", refreshToken))));
    }

    @Test
    void aRotatingClientCannotAllowRefreshTokenAuth() {
        String message = "ALLOW_REFRESH_TOKEN_AUTH is not a permitted ExplicitAuthFlow when refresh token rotation "
                + "is enabled.";
        RefreshTokenRotationType enabled = RefreshTokenRotationType.builder().feature(FeatureType.ENABLED).build();

        assertRefused("InvalidParameterException", message,
                () -> cognito.createUserPoolClient(r -> r.userPoolId(poolId).clientName("conflicting")
                        .explicitAuthFlows(ExplicitAuthFlowsType.ALLOW_USER_PASSWORD_AUTH,
                                ExplicitAuthFlowsType.ALLOW_REFRESH_TOKEN_AUTH)
                        .refreshTokenRotation(enabled)));
        String clientId = rotatingClient(0);
        assertRefused("InvalidParameterException", message,
                () -> cognito.updateUserPoolClient(r -> r.userPoolId(poolId).clientId(clientId)
                        .explicitAuthFlows(ExplicitAuthFlowsType.ALLOW_USER_PASSWORD_AUTH,
                                ExplicitAuthFlowsType.ALLOW_REFRESH_TOKEN_AUTH)
                        .refreshTokenRotation(enabled)));
        assertEquals(ROTATION_FLOWS, cognito.describeUserPoolClient(r -> r.userPoolId(poolId).clientId(clientId))
                .userPoolClient().explicitAuthFlows(), "a refused update leaves the client as it was");
    }

    @Test
    void aRotatingClientWithoutExplicitAuthFlowsIsAccepted() {
        String clientId = cognito.createUserPoolClient(r -> r.userPoolId(poolId).clientName("default-flows")
                .refreshTokenRotation(RefreshTokenRotationType.builder().feature(FeatureType.ENABLED).build()))
                .userPoolClient().clientId();

        assertEquals(FeatureType.ENABLED, cognito.describeUserPoolClient(r -> r.userPoolId(poolId).clientId(clientId))
                .userPoolClient().refreshTokenRotation().feature());
    }

    @Test
    void turningRotationOffKeepsTheCurrentTokenAndRefusesRotatedOutOnes() {
        String clientId = rotatingClient(0);
        String original = signIn(clientId).refreshToken();
        String current = refresh(clientId, original).refreshToken();

        cognito.updateUserPoolClient(r -> r.userPoolId(poolId).clientId(clientId)
                .explicitAuthFlows(ExplicitAuthFlowsType.ALLOW_USER_PASSWORD_AUTH,
                        ExplicitAuthFlowsType.ALLOW_USER_SRP_AUTH, ExplicitAuthFlowsType.ALLOW_REFRESH_TOKEN_AUTH)
                .refreshTokenRotation(RefreshTokenRotationType.builder().feature(FeatureType.DISABLED).build()));

        AuthenticationResultType refreshed = refresh(clientId, current);
        assertNull(refreshed.refreshToken(), "without rotation, refresh issues no refresh token");
        assertNotNull(refresh(clientId, current).accessToken(), "and the token stays valid");
        assertRefused("NotAuthorizedException", "Refresh Token has been revoked", () -> refresh(clientId, original));
        assertRefused("NotAuthorizedException", "Refresh Token has been revoked",
                () -> cognito.initiateAuth(r -> r.clientId(clientId).authFlow(AuthFlowType.REFRESH_TOKEN_AUTH)
                        .authParameters(Map.of("REFRESH_TOKEN", original))));
    }

    @Test
    void retryGracePeriodIsDescribedAsZeroWhenUnsetOrRotationIsDisabled() {
        UserPoolClientType unset = cognito.createUserPoolClient(r -> r.userPoolId(poolId).clientName("unset")
                .explicitAuthFlows(ROTATION_FLOWS)
                .refreshTokenRotation(RefreshTokenRotationType.builder().feature(FeatureType.ENABLED).build()))
                .userPoolClient();
        UserPoolClientType disabled = cognito.createUserPoolClient(r -> r.userPoolId(poolId).clientName("disabled")
                .explicitAuthFlows(ROTATION_FLOWS)
                .refreshTokenRotation(RefreshTokenRotationType.builder().feature(FeatureType.DISABLED)
                        .retryGracePeriodSeconds(4).build()))
                .userPoolClient();

        for (UserPoolClientType created : List.of(unset, disabled)) {
            assertEquals(0, created.refreshTokenRotation().retryGracePeriodSeconds());
            assertEquals(0, cognito.describeUserPoolClient(r -> r.userPoolId(poolId).clientId(created.clientId()))
                    .userPoolClient().refreshTokenRotation().retryGracePeriodSeconds());
        }
        assertEquals(FeatureType.DISABLED, disabled.refreshTokenRotation().feature());
        assertEquals(4, cognito.describeUserPoolClient(r -> r.userPoolId(poolId).clientId(rotatingClient(4)))
                .userPoolClient().refreshTokenRotation().retryGracePeriodSeconds());
    }

    @Test
    void theLiteTierRefusesRotationUntilThePoolIsUpgraded() {
        String litePoolId = cognito.createUserPool(r -> r.poolName("lite-" + UUID.randomUUID())
                .userPoolTier(UserPoolTierType.LITE)).userPool().id();
        try {
            assertRefused("FeatureUnavailableInTierException", LITE_REFUSAL,
                    () -> cognito.createUserPoolClient(r -> r.userPoolId(litePoolId).clientName("lite")
                            .explicitAuthFlows(ROTATION_FLOWS)
                            .refreshTokenRotation(RefreshTokenRotationType.builder().feature(FeatureType.ENABLED)
                                    .build())));
            String plain = cognito.createUserPoolClient(r -> r.userPoolId(litePoolId).clientName("plain")
                    .explicitAuthFlows(ROTATION_FLOWS)).userPoolClient().clientId();
            assertRefused("FeatureUnavailableInTierException", null,
                    () -> cognito.updateUserPoolClient(r -> r.userPoolId(litePoolId).clientId(plain)
                            .explicitAuthFlows(ROTATION_FLOWS)
                            .refreshTokenRotation(RefreshTokenRotationType.builder().feature(FeatureType.ENABLED)
                                    .build())));

            cognito.updateUserPool(r -> r.userPoolId(litePoolId).userPoolTier(UserPoolTierType.ESSENTIALS));

            assertEquals(FeatureType.ENABLED, cognito.createUserPoolClient(r -> r.userPoolId(litePoolId)
                    .clientName("upgraded").explicitAuthFlows(ROTATION_FLOWS)
                    .refreshTokenRotation(RefreshTokenRotationType.builder().feature(FeatureType.ENABLED).build()))
                    .userPoolClient().refreshTokenRotation().feature());
        } finally {
            cognito.deleteUserPool(r -> r.userPoolId(litePoolId));
        }
    }

    @Test
    void aPoolWithARotatingClientCannotMoveToTheLiteTier() {
        String clientId = rotatingClient(0);
        String refreshToken = signIn(clientId).refreshToken();

        assertRefused("TierChangeNotAllowedException", LITE_REFUSAL,
                () -> cognito.updateUserPool(r -> r.userPoolId(poolId).userPoolTier(UserPoolTierType.LITE)));

        assertEquals(UserPoolTierType.ESSENTIALS,
                cognito.describeUserPool(r -> r.userPoolId(poolId)).userPool().userPoolTier());
        assertNotNull(refresh(clientId, refreshToken).refreshToken(), "the client still rotates");
    }

    @Test
    void aClientWithASecretRequiresItToRefresh() {
        UserPoolClientType created = cognito.createUserPoolClient(r -> r.userPoolId(poolId).clientName("private")
                .generateSecret(true).explicitAuthFlows(ROTATION_FLOWS)
                .refreshTokenRotation(RefreshTokenRotationType.builder().feature(FeatureType.ENABLED).build()))
                .userPoolClient();
        String clientId = created.clientId();
        String refreshToken = cognito.initiateAuth(r -> r.clientId(clientId).authFlow(AuthFlowType.USER_PASSWORD_AUTH)
                .authParameters(Map.of("USERNAME", USERNAME, "PASSWORD", PASSWORD,
                        "SECRET_HASH", CognitoSecretHashTestHelper.secretHash(clientId, created.clientSecret(),
                                USERNAME))))
                .authenticationResult().refreshToken();

        assertRefused("NotAuthorizedException",
                "Client " + clientId + " is configured for secret but secret was not received",
                () -> refresh(clientId, refreshToken));
        assertRefused("NotAuthorizedException", "Unable to verify secret hash for client " + clientId,
                () -> cognito.getTokensFromRefreshToken(r -> r.clientId(clientId).refreshToken(refreshToken)
                        .clientSecret("wrongwrongwrongwrongwrongwrong")));

        assertNotNull(cognito.getTokensFromRefreshToken(r -> r.clientId(clientId).refreshToken(refreshToken)
                .clientSecret(created.clientSecret())).authenticationResult().refreshToken(),
                "the refused requests did not rotate the token");
    }

    @Test
    void aClientWithoutASecretIgnoresOneSent() {
        String clientId = rotatingClient(0);
        String refreshToken = signIn(clientId).refreshToken();

        assertNotNull(cognito.getTokensFromRefreshToken(r -> r.clientId(clientId).refreshToken(refreshToken)
                .clientSecret("unusedunusedunusedunusedunused")).authenticationResult().refreshToken());
    }

    @Test
    void tokensRefreshedOnceRotationIsOffOutliveTheRevocationOfTheirSession() throws Exception {
        String clientId = rotatingClient(0);
        AuthenticationResultType signedIn = signIn(clientId);
        AuthenticationResultType rotated = refresh(clientId, signedIn.refreshToken());
        stopRotating(clientId);

        AuthenticationResultType unrotated = refresh(clientId, rotated.refreshToken());
        String unrotatedOrigin = claims(unrotated.accessToken()).path("origin_jti").asString();
        assertNotEquals(claims(signedIn.accessToken()).path("origin_jti").asString(), unrotatedOrigin,
                "a refresh without rotation of a token rotation issued starts an origin of its own");
        assertEquals(unrotatedOrigin, claims(refresh(clientId, rotated.refreshToken()).accessToken())
                .path("origin_jti").asString(), "the same for every refresh with that token");
        assertEquals(unrotatedOrigin, claims(unrotated.idToken()).path("origin_jti").asString());

        cognito.revokeToken(r -> r.clientId(clientId).token(rotated.refreshToken()));

        assertRefused("NotAuthorizedException", "Access Token has been revoked",
                () -> cognito.getUser(r -> r.accessToken(signedIn.accessToken())));
        assertRefused("NotAuthorizedException", "Access Token has been revoked",
                () -> cognito.getUser(r -> r.accessToken(rotated.accessToken())));
        assertEquals(USERNAME, cognito.getUser(r -> r.accessToken(unrotated.accessToken())).username(),
                "the tokens refreshed without rotation stay valid");
        assertRefused("NotAuthorizedException", "Refresh Token has been revoked",
                () -> refresh(clientId, rotated.refreshToken()));
    }

    @Test
    void revokingARotatedOutAncestorOnceRotationIsOffEndsTheSessionOnly() {
        String clientId = rotatingClient(0);
        String original = signIn(clientId).refreshToken();
        String current = refresh(clientId, original).refreshToken();
        stopRotating(clientId);
        AuthenticationResultType unrotated = refresh(clientId, current);

        cognito.revokeToken(r -> r.clientId(clientId).token(original));

        assertEquals(USERNAME, cognito.getUser(r -> r.accessToken(unrotated.accessToken())).username());
        assertRefused("NotAuthorizedException", "Refresh Token has been revoked", () -> refresh(clientId, current));
    }

    @Test
    void aClientWithoutRotationIssuesNoRefreshTokenAndKeepsTheOriginal() {
        String clientId = cognito.createUserPoolClient(r -> r.userPoolId(poolId).clientName("plain")
                .explicitAuthFlows(ExplicitAuthFlowsType.ALLOW_USER_PASSWORD_AUTH,
                        ExplicitAuthFlowsType.ALLOW_REFRESH_TOKEN_AUTH)).userPoolClient().clientId();
        String original = signIn(clientId).refreshToken();

        assertNull(refresh(clientId, original).refreshToken());
        assertNull(refresh(clientId, original).refreshToken());
    }

    @Test
    void theTokenEndpointRotatesAsWell() throws Exception {
        String clientId = rotatingClient(0);
        String original = signIn(clientId).refreshToken();

        Response rotated = refreshGrant(clientId, original);
        rotated.then().statusCode(200);
        String next = MAPPER.readTree(rotated.asString()).path("refresh_token").asString(null);

        assertNotNull(next, "the refresh_token grant returns a new refresh token when rotation is active");
        assertNotEquals(original, next);
        refreshGrant(clientId, original).then().statusCode(400);
        assertNotNull(refresh(clientId, next).refreshToken(), "the grant's token is the current one");
    }

    @Test
    void withoutRevocationOnlyTheIdTokenCarriesTheOriginUntilTheSessionRotates() throws Exception {
        String clientId = cognito.createUserPoolClient(r -> r.userPoolId(poolId).clientName("no-revocation")
                .explicitAuthFlows(ROTATION_FLOWS).enableTokenRevocation(false)
                .refreshTokenRotation(RefreshTokenRotationType.builder().feature(FeatureType.ENABLED).build()))
                .userPoolClient().clientId();
        AuthenticationResultType signedIn = signIn(clientId);

        assertTrue(claims(signedIn.accessToken()).path("origin_jti").isMissingNode(),
                "the sign-in's access token carries no origin_jti");
        String origin = claims(signedIn.idToken()).path("origin_jti").asString(null);
        assertNotNull(origin, "the sign-in's ID token carries the session's origin_jti");

        AuthenticationResultType rotated = refresh(clientId, signedIn.refreshToken());
        assertEquals(origin, claims(rotated.accessToken()).path("origin_jti").asString(null));
        assertEquals(origin, claims(rotated.idToken()).path("origin_jti").asString(null));
        for (AuthenticationResultType result : List.of(signedIn, rotated)) {
            assertNotNull(claims(result.idToken()).path("jti").asString(null), "a rotating client's ID token has a jti");
        }

        assertRefused("UnsupportedOperationException", "This feature is not enabled for this client",
                () -> cognito.revokeToken(r -> r.clientId(clientId).token(rotated.refreshToken())));
        assertEquals(USERNAME, cognito.getUser(r -> r.accessToken(rotated.accessToken())).username());
    }

    @Test
    void withoutRevocationOrRotationNoTokenCarriesAnOriginAndTheIdTokenNoJti() throws Exception {
        String clientId = cognito.createUserPoolClient(r -> r.userPoolId(poolId).clientName("no-revocation-plain")
                .explicitAuthFlows(ExplicitAuthFlowsType.ALLOW_USER_PASSWORD_AUTH,
                        ExplicitAuthFlowsType.ALLOW_REFRESH_TOKEN_AUTH)
                .enableTokenRevocation(false)).userPoolClient().clientId();
        AuthenticationResultType signedIn = signIn(clientId);
        AuthenticationResultType refreshed = refresh(clientId, signedIn.refreshToken());

        for (AuthenticationResultType result : List.of(signedIn, refreshed)) {
            assertTrue(claims(result.accessToken()).path("origin_jti").isMissingNode());
            assertTrue(claims(result.idToken()).path("origin_jti").isMissingNode());
            assertNotNull(claims(result.accessToken()).path("jti").asString(null), "an access token always has a jti");
            assertTrue(claims(result.idToken()).path("jti").isMissingNode(), "the ID token has no jti");
        }
    }

    /**
     * A real user pool gives a sign-in's two tokens one {@code event_id}, which every token refreshed from it keeps.
     * Without revocation or rotation its ID token has no {@code jti}, so a refresh's ID token differs from the
     * sign-in's by its {@code iat} and {@code exp} alone, and two refreshes within one second answer the same ID token,
     * through {@code REFRESH_TOKEN_AUTH} and {@code GetTokensFromRefreshToken} alike, each with a new access token.
     */
    @Test
    void withoutRevocationOrRotationARefreshesIdTokenIsTheSignInsReissued() throws Exception {
        String clientId = cognito.createUserPoolClient(r -> r.userPoolId(poolId).clientName("no-revocation-plain")
                .explicitAuthFlows(ExplicitAuthFlowsType.ALLOW_USER_PASSWORD_AUTH,
                        ExplicitAuthFlowsType.ALLOW_REFRESH_TOKEN_AUTH)
                .enableTokenRevocation(false)).userPoolClient().clientId();
        AuthenticationResultType signedIn = signIn(clientId);
        JsonNode signedInId = claims(signedIn.idToken());
        String event = signedInId.path("event_id").asString(null);
        assertNotNull(event);
        assertEquals(event, claims(signedIn.accessToken()).path("event_id").asString(null));

        for (int attempt = 0; attempt < 10; attempt++) {
            AuthenticationResultType legacy = legacyRefresh(clientId, signedIn.refreshToken());
            AuthenticationResultType refreshed = refresh(clientId, signedIn.refreshToken());
            for (AuthenticationResultType result : List.of(legacy, refreshed)) {
                assertEquals(event, claims(result.accessToken()).path("event_id").asString(null));
                assertEquals(withoutTimes(signedInId), withoutTimes(claims(result.idToken())));
            }
            assertNotEquals(legacy.accessToken(), refreshed.accessToken());
            if (claims(legacy.idToken()).path("iat").asLong() == claims(refreshed.idToken()).path("iat").asLong()) {
                assertEquals(legacy.idToken(), refreshed.idToken());
                return;
            }
        }
        throw new AssertionError("no two refreshes within one second in ten attempts");
    }

    private String rotatingClient(int graceSeconds) {
        return cognito.createUserPoolClient(r -> r.userPoolId(poolId).clientName("rotating")
                .explicitAuthFlows(ROTATION_FLOWS)
                .refreshTokenRotation(RefreshTokenRotationType.builder().feature(FeatureType.ENABLED)
                        .retryGracePeriodSeconds(graceSeconds).build()))
                .userPoolClient().clientId();
    }

    private void stopRotating(String clientId) {
        cognito.updateUserPoolClient(r -> r.userPoolId(poolId).clientId(clientId)
                .explicitAuthFlows(ExplicitAuthFlowsType.ALLOW_USER_PASSWORD_AUTH,
                        ExplicitAuthFlowsType.ALLOW_USER_SRP_AUTH, ExplicitAuthFlowsType.ALLOW_REFRESH_TOKEN_AUTH)
                .refreshTokenRotation(RefreshTokenRotationType.builder().feature(FeatureType.DISABLED).build()));
    }

    private AuthenticationResultType signIn(String clientId) {
        return cognito.initiateAuth(r -> r.clientId(clientId).authFlow(AuthFlowType.USER_PASSWORD_AUTH)
                .authParameters(Map.of("USERNAME", USERNAME, "PASSWORD", PASSWORD))).authenticationResult();
    }

    private AuthenticationResultType refresh(String clientId, String refreshToken) {
        return cognito.getTokensFromRefreshToken(r -> r.clientId(clientId).refreshToken(refreshToken))
                .authenticationResult();
    }

    private AuthenticationResultType legacyRefresh(String clientId, String refreshToken) {
        return cognito.initiateAuth(r -> r.clientId(clientId).authFlow(AuthFlowType.REFRESH_TOKEN_AUTH)
                .authParameters(Map.of("REFRESH_TOKEN", refreshToken))).authenticationResult();
    }

    /** A token's claims but {@code iat} and {@code exp}. */
    private static JsonNode withoutTimes(JsonNode claims) {
        ObjectNode copy = (ObjectNode) claims.deepCopy();
        copy.remove("iat");
        copy.remove("exp");
        return copy;
    }

    private static Response refreshGrant(String clientId, String refreshToken) {
        return given().formParam("grant_type", "refresh_token").formParam("client_id", clientId)
                .formParam("refresh_token", refreshToken).when().post("/cognito-idp/oauth2/token");
    }

    private static CognitoIdentityProviderException assertRefused(String code, String message, Executable call) {
        CognitoIdentityProviderException refused = assertThrows(CognitoIdentityProviderException.class, call);
        assertEquals(400, refused.statusCode());
        assertEquals(code, refused.awsErrorDetails().errorCode());
        if (message != null) {
            assertEquals(message, refused.awsErrorDetails().errorMessage());
        }
        return refused;
    }

    private static JsonNode claims(String jwt) throws Exception {
        return MAPPER.readTree(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]));
    }
}
