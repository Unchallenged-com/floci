package io.floci.aws.services.cognito;

import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.path.json.JsonPath;
import io.restassured.response.ValidatableResponse;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;

/**
 * Cognito user pools calls reach a trail's log files as the records of 2026 write them
 * (https://docs.aws.amazon.com/cognito/latest/developerguide/logging-using-cloudtrail.html): private members
 * written as {@code HIDDEN_DUE_TO_SECURITY_REASONS}, each structure's timestamps in its own form, the user's sub in
 * {@code additionalEventData}, and a call made without credentials as an anonymous caller's.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class CognitoCloudTrailIntegrationTest {

    /** The account an unsigned call is served in, so that a sign-in reaches the pool an administrator made. */
    private static final String ACCOUNT = "000000000000";
    private static final String HIDDEN = "HIDDEN_DUE_TO_SECURITY_REASONS";
    private static final String COMMA_TIMESTAMP = "[A-Z][a-z]{2} \\d{1,2}, \\d{4}, \\d{1,2}:\\d{2}:\\d{2} [AP]M";
    private static final String ISO_TIMESTAMP = "\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z";
    private static final String PASSWORD = "Correct-Horse-9";

    @TestHTTPResource("/")
    static URI baseUri;

    @Inject
    CloudTrailLogWriter writer;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void administrationAndSignInAreRecordedAsTheirRecordsWriteThem() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-cognito-logs-" + suffix;
        startTrail(ACCOUNT, "ct-cognito-" + suffix, logs);
        String pool = cognito(ACCOUNT, "CreateUserPool", "{\"PoolName\": \"ct-pool-" + suffix + "\"}")
                .statusCode(200).extract().jsonPath().getString("UserPool.Id");
        cleanup.register(() -> cognito(ACCOUNT, "DeleteUserPool", "{\"UserPoolId\": \"" + pool + "\"}"));
        String client = cognito(ACCOUNT, "CreateUserPoolClient", "{\"UserPoolId\": \"" + pool
                + "\", \"ClientName\": \"app\", \"ExplicitAuthFlows\": [\"ALLOW_USER_PASSWORD_AUTH\", "
                + "\"ALLOW_REFRESH_TOKEN_AUTH\"]}").statusCode(200).extract().jsonPath()
                .getString("UserPoolClient.ClientId");
        String user = "ct-user-" + suffix;
        cognito(ACCOUNT, "AdminCreateUser", "{\"UserPoolId\": \"" + pool + "\", \"Username\": \"" + user
                + "\", \"TemporaryPassword\": \"Temporary-Pass-1\", \"MessageAction\": \"SUPPRESS\"}").statusCode(200);
        cognito(ACCOUNT, "AdminSetUserPassword", "{\"UserPoolId\": \"" + pool + "\", \"Username\": \"" + user
                + "\", \"Password\": \"" + PASSWORD + "\", \"Permanent\": true}").statusCode(200);
        cognito(ACCOUNT, "CreateGroup", "{\"UserPoolId\": \"" + pool + "\", \"GroupName\": \"members\"}")
                .statusCode(200);
        cognito(ACCOUNT, "AdminGetUser", "{\"UserPoolId\": \"" + pool + "\", \"Username\": \"" + user + "-missing\"}")
                .statusCode(400);
        String sub = cognito(ACCOUNT, "AdminGetUser", "{\"UserPoolId\": \"" + pool + "\", \"Username\": \"" + user
                + "\"}").statusCode(200).extract().jsonPath().getString("UserAttributes.find { it.Name == 'sub' }.Value");
        String accessToken = unsigned("InitiateAuth", "{\"AuthFlow\": \"USER_PASSWORD_AUTH\", \"ClientId\": \""
                + client + "\", \"AuthParameters\": {\"USERNAME\": \"" + user + "\", \"PASSWORD\": \"" + PASSWORD
                + "\"}}").statusCode(200).extract().jsonPath().getString("AuthenticationResult.AccessToken");
        unsigned("InitiateAuth", "{\"AuthFlow\": \"USER_PASSWORD_AUTH\", \"ClientId\": \"" + client
                + "\", \"AuthParameters\": {\"USERNAME\": \"" + user + "\", \"PASSWORD\": \"wrong-Pass-1\"}}")
                .statusCode(400);
        unsigned("GetUser", "{\"AccessToken\": \"" + accessToken + "\"}").statusCode(200);

        List<JsonNode> records = cognitoRecords(ACCOUNT, logs, pool, client, sub);

        JsonNode createdPool = only(records, "CreateUserPool", false);
        assertThat(createdPool.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(createdPool.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(createdPool.path("eventSource").asString(), equalTo("cognito-idp.amazonaws.com"));
        assertThat(createdPool.path("responseElements").path("userPool").path("creationDate").asString(),
                matchesPattern(ISO_TIMESTAMP));

        JsonNode createdClient = only(records, "CreateUserPoolClient", false).path("responseElements")
                .path("userPoolClient");
        assertThat(createdClient.path("clientId").asString(), equalTo(client));
        assertThat(createdClient.path("creationDate").asString(), matchesPattern(COMMA_TIMESTAMP));

        JsonNode createdUser = only(records, "AdminCreateUser", false);
        assertThat(createdUser.path("requestParameters").path("username").asString(), equalTo(HIDDEN));
        assertThat(createdUser.path("requestParameters").path("temporaryPassword").asString(), equalTo(HIDDEN));
        assertThat(createdUser.path("requestParameters").path("messageAction").asString(), equalTo("SUPPRESS"));
        assertThat(createdUser.path("responseElements").path("user").path("username").asString(), equalTo(HIDDEN));
        assertThat(createdUser.path("responseElements").path("user").path("attributes").asString(), equalTo(HIDDEN));
        assertThat(createdUser.path("responseElements").path("user").path("userCreateDate").asString(),
                matchesPattern(COMMA_TIMESTAMP));
        assertThat(createdUser.path("additionalEventData").path("sub").asString(), equalTo(sub));

        JsonNode password = only(records, "AdminSetUserPassword", false);
        assertThat(password.path("requestParameters").path("password").asString(), equalTo(HIDDEN));
        assertThat(password.path("requestParameters").path("permanent").asBoolean(), equalTo(true));
        assertThat(password.path("additionalEventData").path("sub").asString(), equalTo(sub));

        assertThat(only(records, "CreateGroup", false).path("responseElements").path("group").path("creationDate")
                .asString(), matchesPattern(ISO_TIMESTAMP));

        JsonNode missing = only(records, "AdminGetUser", true);
        assertThat(missing.path("errorCode").asString(), equalTo("UserNotFoundException"));
        assertThat(missing.has("additionalEventData"), equalTo(false));

        JsonNode signedIn = only(records, "InitiateAuth", false);
        assertThat(signedIn.path("userIdentity").toString(),
                equalTo("{\"type\":\"Unknown\",\"principalId\":\"Anonymous\"}"));
        assertThat(signedIn.path("requestParameters").path("authParameters").asString(), equalTo(HIDDEN));
        assertThat(signedIn.path("requestParameters").path("clientId").asString(), equalTo(client));
        JsonNode result = signedIn.path("responseElements").path("authenticationResult");
        assertThat(result.path("accessToken").asString(), equalTo(HIDDEN));
        assertThat(result.path("refreshToken").asString(), equalTo(HIDDEN));
        assertThat(result.path("tokenType").asString(), equalTo("Bearer"));
        assertThat(signedIn.path("additionalEventData").path("sub").asString(), equalTo(sub));

        JsonNode refusedSignIn = only(records, "InitiateAuth", true);
        assertThat(refusedSignIn.path("errorCode").asString(), equalTo("NotAuthorizedException"));
        assertThat(refusedSignIn.path("additionalEventData").path("sub").asString(), equalTo(sub));

        JsonNode read = only(records, "GetUser", false);
        assertThat(read.path("readOnly").asBoolean(), equalTo(true));
        assertThat(read.path("userIdentity").path("type").asString(), equalTo("Unknown"));
        assertThat(read.path("requestParameters").path("accessToken").asString(), equalTo(HIDDEN));
        assertThat(read.path("responseElements").isNull(), equalTo(true));
        assertThat(read.path("additionalEventData").path("sub").asString(), equalTo(sub));
    }

    /**
     * As 2026 records of GetTokensFromRefreshToken on an app client that rotates refresh tokens: a retry within
     * the grace period carries {@code "refreshTokenRotationRetry": "true"}, and a token refused as reused
     * {@code "refreshTokenReuseDetected": "true"}, each beside the user's sub.
     */
    @Test
    void refreshTokenRotationRetriesAndReusesAreRecordedAsTheirRecordsWriteThem() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-cognito-logs-" + suffix;
        startTrail(ACCOUNT, "ct-cognito-" + suffix, logs);
        String pool = cognito(ACCOUNT, "CreateUserPool", "{\"PoolName\": \"ct-pool-" + suffix + "\"}")
                .statusCode(200).extract().jsonPath().getString("UserPool.Id");
        cleanup.register(() -> cognito(ACCOUNT, "DeleteUserPool", "{\"UserPoolId\": \"" + pool + "\"}"));
        String client = cognito(ACCOUNT, "CreateUserPoolClient", "{\"UserPoolId\": \"" + pool
                + "\", \"ClientName\": \"rotating\", \"ExplicitAuthFlows\": [\"ALLOW_USER_PASSWORD_AUTH\"], "
                + "\"RefreshTokenRotation\": {\"Feature\": \"ENABLED\", \"RetryGracePeriodSeconds\": 60}}")
                .statusCode(200).extract().jsonPath().getString("UserPoolClient.ClientId");
        String user = "ct-user-" + suffix;
        cognito(ACCOUNT, "AdminCreateUser", "{\"UserPoolId\": \"" + pool + "\", \"Username\": \"" + user
                + "\", \"MessageAction\": \"SUPPRESS\"}").statusCode(200);
        cognito(ACCOUNT, "AdminSetUserPassword", "{\"UserPoolId\": \"" + pool + "\", \"Username\": \"" + user
                + "\", \"Password\": \"" + PASSWORD + "\", \"Permanent\": true}").statusCode(200);
        String sub = cognito(ACCOUNT, "AdminGetUser", "{\"UserPoolId\": \"" + pool + "\", \"Username\": \"" + user
                + "\"}").statusCode(200).extract().jsonPath().getString("UserAttributes.find { it.Name == 'sub' }.Value");
        String original = unsigned("InitiateAuth", "{\"AuthFlow\": \"USER_PASSWORD_AUTH\", \"ClientId\": \""
                + client + "\", \"AuthParameters\": {\"USERNAME\": \"" + user + "\", \"PASSWORD\": \"" + PASSWORD
                + "\"}}").statusCode(200).extract().jsonPath().getString("AuthenticationResult.RefreshToken");

        String first = refresh(client, original).statusCode(200).extract().jsonPath()
                .getString("AuthenticationResult.RefreshToken");
        refresh(client, original).statusCode(200);
        refresh(client, first).statusCode(400);

        List<JsonNode> refreshes = cognitoRecords(ACCOUNT, logs, pool, client, sub).stream()
                .filter(record -> "GetTokensFromRefreshToken".equals(record.path("eventName").asString()))
                .toList();
        assertThat(refreshes.stream().filter(record -> !record.has("errorCode"))
                        .map(record -> record.path("additionalEventData").toString()).toList(),
                containsInAnyOrder("{\"sub\":\"" + sub + "\"}",
                        "{\"sub\":\"" + sub + "\",\"refreshTokenRotationRetry\":\"true\"}"));
        JsonNode reused = only(refreshes, "GetTokensFromRefreshToken", true);
        assertThat(reused.path("errorCode").asString(), equalTo("RefreshTokenReuseException"));
        assertThat(reused.path("errorMessage").asString(), equalTo("Refresh token reuse detected"));
        assertThat(reused.path("additionalEventData").toString(),
                equalTo("{\"sub\":\"" + sub + "\",\"refreshTokenReuseDetected\":\"true\"}"));
    }

    /**
     * As 2026 records of RevokeToken write them: the user's sub only when the token revoked was live, the current
     * token of a session not revoked yet; none for a token rotation had replaced, for one already revoked, and
     * for a refused call.
     */
    @Test
    void revokeTokenNamesTheUserOnlyWhenTheTokenWasLive() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-cognito-logs-" + suffix;
        startTrail(ACCOUNT, "ct-cognito-" + suffix, logs);
        String pool = cognito(ACCOUNT, "CreateUserPool", "{\"PoolName\": \"ct-pool-" + suffix + "\"}")
                .statusCode(200).extract().jsonPath().getString("UserPool.Id");
        cleanup.register(() -> cognito(ACCOUNT, "DeleteUserPool", "{\"UserPoolId\": \"" + pool + "\"}"));
        String rotating = client(pool, "rotating", "\"RefreshTokenRotation\": {\"Feature\": \"ENABLED\"}");
        String plain = client(pool, "plain", "\"EnableTokenRevocation\": true");
        String unrevocable = client(pool, "unrevocable", "\"EnableTokenRevocation\": false");
        String user = "ct-user-" + suffix;
        cognito(ACCOUNT, "AdminCreateUser", "{\"UserPoolId\": \"" + pool + "\", \"Username\": \"" + user
                + "\", \"MessageAction\": \"SUPPRESS\"}").statusCode(200);
        cognito(ACCOUNT, "AdminSetUserPassword", "{\"UserPoolId\": \"" + pool + "\", \"Username\": \"" + user
                + "\", \"Password\": \"" + PASSWORD + "\", \"Permanent\": true}").statusCode(200);
        String sub = cognito(ACCOUNT, "AdminGetUser", "{\"UserPoolId\": \"" + pool + "\", \"Username\": \"" + user
                + "\"}").statusCode(200).extract().jsonPath().getString("UserAttributes.find { it.Name == 'sub' }.Value");

        String rotatedOut = signIn(rotating, user);
        refresh(rotating, rotatedOut).statusCode(200);
        revoke(rotating, rotatedOut).statusCode(200);
        String live = signIn(plain, user);
        revoke(plain, live).statusCode(200);
        revoke(plain, live).statusCode(200);
        revoke(unrevocable, signIn(unrevocable, user)).statusCode(400);

        List<JsonNode> revokes = cognitoRecords(ACCOUNT, logs, null, null, null).stream()
                .filter(record -> "RevokeToken".equals(record.path("eventName").asString()))
                .toList();
        assertThat(subsOf(revokes, rotating), equalTo(List.of("")));
        assertThat(subsOf(revokes, plain), containsInAnyOrder(sub, ""));
        assertThat(subsOf(revokes, unrevocable), equalTo(List.of("")));
    }

    @Test
    void aCallIamEnforcementRefusesIsRecordedWithoutItsParameters() throws IOException {
        String account = "6614" + String.format("%08d", (int) (Math.random() * 100_000_000));
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-cognito-logs-" + suffix;
        startTrail(account, "ct-cognito-" + suffix, logs);
        String pool = cognito(account, "CreateUserPool", "{\"PoolName\": \"ct-pool-" + suffix + "\"}")
                .statusCode(200).extract().jsonPath().getString("UserPool.Id");
        cleanup.register(() -> cognito(account, "DeleteUserPool", "{\"UserPoolId\": \"" + pool + "\"}"));
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), "ct-user-" + suffix);

        JsonPath answer = cognito(credentials.accessKeyId(), "CreateGroup", "{\"UserPoolId\": \"" + pool
                + "\", \"GroupName\": \"control\"}").statusCode(400).extract().jsonPath();

        // As 2026 records of refused CreateGroup calls: AccessDenied, without the request's members.
        JsonNode refused = only(cognitoRecords(account, logs, null, null, null), "CreateGroup", true);
        assertThat(refused.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refused.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(refused.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(refused.path("errorMessage").asString(), equalTo(answer.getString("message")));
        assertThat(refused.path("requestParameters").isNull(), equalTo(true));
    }

    private void startTrail(String account, String trail, String bucket) {
        given().port(baseUri.getPort()).header("Authorization", auth(account, "s3"))
                .when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth(account, "s3"), bucket));
        cloudTrail(account, "CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + bucket + "\"}");
        cleanup.register(() -> cloudTrail(account, "DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        cloudTrail(account, "StartLogging", "{\"Name\":\"" + trail + "\"}");
    }

    private static void cloudTrail(String account, String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), action, body).then().statusCode(200);
    }

    private ValidatableResponse cognito(String accessKeyId, String action, String body) {
        return send(given().header("Authorization", auth(accessKeyId, "cognito-idp")), action, body);
    }

    private String client(String pool, String name, String settings) {
        return cognito(ACCOUNT, "CreateUserPoolClient", "{\"UserPoolId\": \"" + pool + "\", \"ClientName\": \""
                + name + "\", \"ExplicitAuthFlows\": [\"ALLOW_USER_PASSWORD_AUTH\"], " + settings + "}")
                .statusCode(200).extract().jsonPath().getString("UserPoolClient.ClientId");
    }

    private String signIn(String client, String user) {
        return unsigned("InitiateAuth", "{\"AuthFlow\": \"USER_PASSWORD_AUTH\", \"ClientId\": \"" + client
                + "\", \"AuthParameters\": {\"USERNAME\": \"" + user + "\", \"PASSWORD\": \"" + PASSWORD
                + "\"}}").statusCode(200).extract().jsonPath().getString("AuthenticationResult.RefreshToken");
    }

    private ValidatableResponse revoke(String client, String token) {
        return unsigned("RevokeToken", "{\"ClientId\": \"" + client + "\", \"Token\": \"" + token + "\"}");
    }

    /** The sub each record of a call made with {@code client} names, empty for a record naming none. */
    private static List<String> subsOf(List<JsonNode> records, String client) {
        return records.stream()
                .filter(record -> client.equals(record.path("requestParameters").path("clientId").asString("")))
                .map(record -> record.path("additionalEventData").path("sub").asString(""))
                .toList();
    }

    private ValidatableResponse refresh(String client, String refreshToken) {
        return unsigned("GetTokensFromRefreshToken", "{\"ClientId\": \"" + client + "\", \"RefreshToken\": \""
                + refreshToken + "\"}");
    }

    /** A call made without credentials, as a public app client makes it. */
    private ValidatableResponse unsigned(String action, String body) {
        return send(given(), action, body);
    }

    private ValidatableResponse send(RequestSpecification request, String action, String body) {
        return request.port(baseUri.getPort())
                .header("X-Amz-Target", "AWSCognitoIdentityProviderService." + action)
                .contentType("application/x-amz-json-1.1")
                .body(body)
                .when().post("/")
                .then();
    }

    /**
     * The Cognito records of {@code account}, read from the log files delivered to {@code bucket}, of the calls
     * naming {@code pool} or {@code client}, or naming neither but made for the user {@code sub} (GetUser): the
     * default account is shared with other classes' calls. Every record when {@code pool} is null, for an account
     * of the test's own.
     */
    private List<JsonNode> cognitoRecords(String account, String bucket, String pool, String client, String sub)
            throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> "cognito-idp.amazonaws.com".equals(record.path("eventSource").asString()))
                .filter(record -> names(record, pool, client, sub))
                .toList();
    }

    private static boolean names(JsonNode record, String pool, String client, String sub) {
        JsonNode parameters = record.path("requestParameters");
        String created = record.path("responseElements").path("userPool").path("id").asString("");
        if (pool == null) {
            return true;
        }
        return pool.equals(parameters.path("userPoolId").asString("")) || pool.equals(created)
                || (client != null && client.equals(parameters.path("clientId").asString("")))
                || (sub != null && sub.equals(record.path("additionalEventData").path("sub").asString("")));
    }

    private static JsonNode only(List<JsonNode> records, String eventName, boolean failed) {
        List<JsonNode> found = records.stream()
                .filter(record -> eventName.equals(record.path("eventName").asString()))
                .filter(record -> record.has("errorCode") == failed)
                .toList();
        assertThat(eventName + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}
