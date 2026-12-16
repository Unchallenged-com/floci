package io.floci.aws.services.cognito;

import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cognitoidentityprovider.CognitoIdentityProviderClient;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AuthFlowType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.CognitoIdentityProviderException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.ExplicitAuthFlowsType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserPoolClientType;

import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * InitiateAuth on an app client with a secret, refused as a real user pool refuses it when the request's
 * {@code SECRET_HASH} is missing or does not verify.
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
        client = cognito.createUserPoolClient(r -> r.userPoolId(poolId).clientName("private").generateSecret(true)
                .explicitAuthFlows(ExplicitAuthFlowsType.ALLOW_USER_PASSWORD_AUTH,
                        ExplicitAuthFlowsType.ALLOW_REFRESH_TOKEN_AUTH)).userPoolClient();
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
        String hash = CognitoSecretHashTestHelper.secretHash(client.clientId(), client.clientSecret(), USERNAME);

        assertNotNull(signIn(Map.of("USERNAME", USERNAME, "PASSWORD", PASSWORD, "SECRET_HASH", hash)));
    }

    private String signIn(Map<String, String> parameters) {
        return cognito.initiateAuth(r -> r.clientId(client.clientId()).authFlow(AuthFlowType.USER_PASSWORD_AUTH)
                .authParameters(parameters)).authenticationResult().accessToken();
    }

    private static void assertRefused(String message, Executable call) {
        CognitoIdentityProviderException refused = assertThrows(CognitoIdentityProviderException.class, call);
        assertEquals(400, refused.statusCode());
        assertEquals("NotAuthorizedException", refused.awsErrorDetails().errorCode());
        assertEquals(message, refused.awsErrorDetails().errorMessage());
    }
}
