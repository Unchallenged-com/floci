package io.floci.aws.services.signin;

import io.floci.aws.testing.CloudFormationSettingsProfile;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.Test;

import java.util.List;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/** {@code floci.services.signin.enabled=false} turns the AWS Sign-In endpoints off. */
@QuarkusTest
@TestProfile(CloudFormationSettingsProfile.class)
class SigninDisabledIntegrationTest {

    private static final String CLIENT_ID = "arn:aws:signin:::devtools/same-device";
    private static final String REDIRECT_URI = "http://127.0.0.1:4567/oauth/callback";
    private static final String CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    @Test
    void authorizeIsRefusedAsADisabledService() {
        authorize(given())
                .then()
                .statusCode(400)
                .header("X-Amzn-Errortype", equalTo("ServiceNotAvailableException"))
                .header("Location", equalTo(null))
                .body(containsString("Service signin is not enabled."));
    }

    @Test
    void consentPageAndConsentAreRefusedAsADisabledService() {
        given().queryParam("request_id", "any")
                .when().get("/_floci/signin/consent")
                .then()
                .statusCode(400)
                .header("X-Amzn-Errortype", equalTo("ServiceNotAvailableException"))
                .body(not(containsString("<html")));
        given().contentType("application/x-www-form-urlencoded")
                .formParam("request_id", "any")
                .formParam("action", "continue")
                .when().post("/_floci/signin/consent")
                .then()
                .statusCode(400)
                .header("X-Amzn-Errortype", equalTo("ServiceNotAvailableException"))
                .header("Location", equalTo(null));
    }

    @Test
    void confirmationPageIsRefusedAsADisabledService() {
        given().queryParam("code", "code").queryParam("state", "state")
                .when().get(SigninService.CONFIRMATION_PATH)
                .then()
                .statusCode(400)
                .header("X-Amzn-Errortype", equalTo("ServiceNotAvailableException"))
                .body(not(containsString("Verification code")));
    }

    @Test
    void tokenIsRefusedAsADisabledService() {
        given().contentType("application/json")
                .body("{\"clientId\":\"" + CLIENT_ID + "\",\"grantType\":\"authorization_code\","
                        + "\"code\":\"code\",\"redirectUri\":\"" + REDIRECT_URI + "\",\"codeVerifier\":\"v\"}")
                .when().post("/v1/token")
                .then()
                .statusCode(400)
                .header("X-Amzn-Errortype", equalTo("ServiceNotAvailableException"))
                .body(not(containsString("accessToken")));
        given().contentType("application/x-www-form-urlencoded")
                .formParam("client_id", CLIENT_ID)
                .formParam("grant_type", "authorization_code")
                .formParam("code", "code")
                .when().post("/v1/token")
                .then()
                .statusCode(400)
                .header("X-Amzn-Errortype", equalTo("ServiceNotAvailableException"));
    }

    @Test
    void noHostNameReachesTheSignIn() {
        List<String> hosts = List.of("localhost", "signin.aws.amazon.com", "us-east-1.signin.aws.amazon.com",
                "s3.amazonaws.com", "bucket.s3.amazonaws.com", "bucket.s3.us-east-1.amazonaws.com");
        for (String host : hosts) {
            Response authorize = authorize(given().header("Host", host));
            assertNotEquals(302, authorize.statusCode(), host);
            Response consent = given().header("Host", host).queryParam("request_id", "any")
                    .when().get("/_floci/signin/consent");
            assertFalse(consent.asString().contains("Floci sign-in request error"), host);
            Response formConsent = given().header("Host", host)
                    .contentType("application/x-www-form-urlencoded")
                    .formParam("request_id", "any").formParam("action", "continue")
                    .when().post("/_floci/signin/consent");
            assertFalse(formConsent.asString().contains("Floci sign-in request error"), host);
            Response token = given().header("Host", host)
                    .contentType("application/x-www-form-urlencoded")
                    .formParam("client_id", CLIENT_ID).formParam("grant_type", "authorization_code")
                    .when().post("/v1/token");
            assertFalse(token.asString().contains("AUTHCODE_EXPIRED")
                    || token.asString().contains("INVALID_REQUEST")
                    || token.asString().contains("unsupported_grant_type")
                    || token.asString().contains("accessToken"), host + ": " + token.asString());
        }
    }

    private static Response authorize(RequestSpecification request) {
        return request.redirects().follow(false)
                .queryParam("client_id", CLIENT_ID)
                .queryParam("code_challenge", CHALLENGE)
                .queryParam("code_challenge_method", "SHA-256")
                .queryParam("redirect_uri", REDIRECT_URI)
                .queryParam("response_type", "code")
                .queryParam("scope", "openid")
                .queryParam("state", "state")
                .when().get("/v1/authorize");
    }
}
