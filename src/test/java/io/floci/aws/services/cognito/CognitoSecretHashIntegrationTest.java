package io.floci.aws.services.cognito;

import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cognitoidentityprovider.CognitoIdentityProviderClient;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AttributeType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AuthFlowType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AuthenticationResultType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.CognitoIdentityProviderException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.ExplicitAuthFlowsType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserPoolClientType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UsernameAttributeType;

import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Requests to an app client with a secret, refused as a real user pool refuses them when the request's
 * {@code SECRET_HASH} or client secret is missing or does not verify.
 */
@QuarkusTest
class CognitoSecretHashIntegrationTest {

    private static final String USERNAME = "secret-user";
    private static final String PASSWORD = "Secret-Passw0rd!";

    private CognitoIdentityProviderClient cognito;
    private String poolId;
    private UserPoolClientType client;

    @BeforeEach
    void createPoolUserAndClient() {
        cognito = AwsTestClients.create(CognitoIdentityProviderClient.builder(), "000000000000", Region.US_EAST_1);
        poolId = cognito.createUserPool(r -> r.poolName("secret-" + UUID.randomUUID())).userPool().id();
        cognito.adminCreateUser(r -> r.userPoolId(poolId).username(USERNAME).messageAction("SUPPRESS"));
        cognito.adminSetUserPassword(r -> r.userPoolId(poolId).username(USERNAME).password(PASSWORD)
                .permanent(true));
        client = createSecretClient(poolId);
    }

    @AfterEach
    void deletePool() {
        cognito.deleteUserPool(r -> r.userPoolId(poolId));
        cognito.close();
    }

    @Test
    void aMissingSecretHashIsRefusedAsNotAuthorized() {
        assertRefused("Client " + client.clientId() + " is configured with secret but SECRET_HASH was not received",
                () -> signIn(Map.of("USERNAME", USERNAME, "PASSWORD", PASSWORD)));
    }

    @Test
    void aSecretHashThatDoesNotVerifyIsRefusedAsNotAuthorized() {
        String wrong = CognitoSecretHashTestHelper.secretHash(client.clientId(), "not-the-client-secret", USERNAME);

        assertRefused("Unable to verify secret hash for client " + client.clientId(),
                () -> signIn(Map.of("USERNAME", USERNAME, "PASSWORD", PASSWORD, "SECRET_HASH", wrong)));
    }

    @Test
    void aSecretHashThatVerifiesSignsIn() {
        assertNotNull(signIn(Map.of("USERNAME", USERNAME, "PASSWORD", PASSWORD, "SECRET_HASH", hash(USERNAME)))
                .accessToken());
    }

    @Test
    void aRefreshWithoutSecretHashIsRefusedAsNotAuthorized() {
        String refreshToken = signedInRefreshToken();
        String message = "Client " + client.clientId() + " is configured with secret but SECRET_HASH was not received";

        assertRefused(message, () -> refresh(client.clientId(), Map.of("REFRESH_TOKEN", refreshToken)));
        assertRefused(message, () -> cognito.adminInitiateAuth(r -> r.userPoolId(poolId).clientId(client.clientId())
                .authFlow(AuthFlowType.REFRESH_TOKEN_AUTH).authParameters(Map.of("REFRESH_TOKEN", refreshToken))));
    }

    @Test
    void aRefreshWhoseSecretHashDoesNotVerifyIsRefusedAsNotAuthorized() {
        String refreshToken = signedInRefreshToken();
        String wrong = CognitoSecretHashTestHelper.secretHash(client.clientId(), "not-the-client-secret", USERNAME);

        assertRefused("Unable to verify secret hash for client " + client.clientId(),
                () -> refresh(client.clientId(), Map.of("REFRESH_TOKEN", refreshToken, "SECRET_HASH", wrong)));
    }

    @Test
    void aRefreshWithTheUsernamesSecretHashIssuesTokens() {
        String refreshToken = signedInRefreshToken();

        assertNotNull(refresh(client.clientId(), Map.of("REFRESH_TOKEN", refreshToken,
                "SECRET_HASH", hash(USERNAME))).accessToken());
    }

    @Test
    void aRefreshInAPoolSignedInByEmailTakesTheSubsSecretHash() {
        String emailPoolId = cognito.createUserPool(r -> r.poolName("secret-email-" + UUID.randomUUID())
                .usernameAttributes(UsernameAttributeType.EMAIL)).userPool().id();
        try {
            String email = "secret-" + UUID.randomUUID() + "@example.com";
            cognito.adminCreateUser(r -> r.userPoolId(emailPoolId).username(email).messageAction("SUPPRESS")
                    .userAttributes(AttributeType.builder().name("email").value(email).build()));
            cognito.adminSetUserPassword(r -> r.userPoolId(emailPoolId).username(email).password(PASSWORD)
                    .permanent(true));
            String sub = cognito.adminGetUser(r -> r.userPoolId(emailPoolId).username(email)).userAttributes()
                    .stream().filter(a -> "sub".equals(a.name())).findFirst().orElseThrow().value();
            UserPoolClientType emailClient = createSecretClient(emailPoolId);
            String refreshToken = cognito.initiateAuth(r -> r.clientId(emailClient.clientId())
                    .authFlow(AuthFlowType.USER_PASSWORD_AUTH).authParameters(Map.of("USERNAME", email,
                            "PASSWORD", PASSWORD, "SECRET_HASH", CognitoSecretHashTestHelper.secretHash(
                                    emailClient.clientId(), emailClient.clientSecret(), email))))
                    .authenticationResult().refreshToken();

            assertNotNull(refresh(emailClient.clientId(), Map.of("REFRESH_TOKEN", refreshToken,
                    "SECRET_HASH", CognitoSecretHashTestHelper.secretHash(emailClient.clientId(),
                            emailClient.clientSecret(), sub))).accessToken());
        } finally {
            cognito.deleteUserPool(r -> r.userPoolId(emailPoolId));
        }
    }

    @Test
    void aRevocationWithoutTheClientSecretIsRefusedAsUnauthorized() {
        String refreshToken = signedInRefreshToken();

        CognitoIdentityProviderException refused = assertThrows(CognitoIdentityProviderException.class,
                () -> cognito.revokeToken(r -> r.clientId(client.clientId()).token(refreshToken)));
        assertEquals(400, refused.statusCode());
        assertEquals("UnauthorizedException", refused.awsErrorDetails().errorCode());
        assertEquals("Invalid client or secret", refused.awsErrorDetails().errorMessage());
    }

    private UserPoolClientType createSecretClient(String userPoolId) {
        return cognito.createUserPoolClient(r -> r.userPoolId(userPoolId).clientName("private").generateSecret(true)
                .explicitAuthFlows(ExplicitAuthFlowsType.ALLOW_USER_PASSWORD_AUTH,
                        ExplicitAuthFlowsType.ALLOW_ADMIN_USER_PASSWORD_AUTH,
                        ExplicitAuthFlowsType.ALLOW_REFRESH_TOKEN_AUTH)).userPoolClient();
    }

    private String hash(String username) {
        return CognitoSecretHashTestHelper.secretHash(client.clientId(), client.clientSecret(), username);
    }

    private String signedInRefreshToken() {
        return signIn(Map.of("USERNAME", USERNAME, "PASSWORD", PASSWORD, "SECRET_HASH", hash(USERNAME)))
                .refreshToken();
    }

    private AuthenticationResultType signIn(Map<String, String> parameters) {
        return cognito.initiateAuth(r -> r.clientId(client.clientId()).authFlow(AuthFlowType.USER_PASSWORD_AUTH)
                .authParameters(parameters)).authenticationResult();
    }

    private AuthenticationResultType refresh(String clientId, Map<String, String> parameters) {
        return cognito.initiateAuth(r -> r.clientId(clientId).authFlow(AuthFlowType.REFRESH_TOKEN_AUTH)
                .authParameters(parameters)).authenticationResult();
    }

    private static void assertRefused(String message, Executable call) {
        CognitoIdentityProviderException refused = assertThrows(CognitoIdentityProviderException.class, call);
        assertEquals(400, refused.statusCode());
        assertEquals("NotAuthorizedException", refused.awsErrorDetails().errorCode());
        assertEquals(message, refused.awsErrorDetails().errorMessage());
    }
}
