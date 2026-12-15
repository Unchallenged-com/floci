package io.floci.aws.services.s3;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import org.junit.jupiter.api.Test;

import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.startsWith;

/**
 * S3 Control's error documents as S3 Control sends them, as captured in 2026: an {@code ErrorResponse} holding the
 * {@code Error}, then the request ID S3 Control answers in {@code x-amz-request-id} and the extended request ID it
 * answers in {@code x-amz-id-2}, as {@code HostId}. The XML declaration, on a line of its own, comes before some
 * errors only.
 */
@QuarkusTest
class S3ControlErrorResponseIntegrationTest {

    private static final String DECLARATION = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
    private static final String ACCOUNT = "111122223333";

    @Test
    void aMissingPublicAccessBlockIsAnsweredAsS3ControlAnswersIt() {
        Response missing = given()
                .header("x-amz-account-id", ACCOUNT)
        .when()
                .get("/v20180820/configuration/publicAccessBlock")
        .then()
                .statusCode(404)
                .extract().response();

        assertThat(missing.header("x-amz-request-id"), matchesPattern("[0-9A-Z]{16}"));
        assertThat(missing.header("x-amz-id-2"), matchesPattern("[A-Za-z0-9+/]+=*"));
        assertThat(missing.asString(), equalTo(DECLARATION + "<ErrorResponse><Error>"
                + "<Code>NoSuchPublicAccessBlockConfiguration</Code>"
                + "<Message>The public access block configuration was not found</Message>"
                + "<AccountId>" + ACCOUNT + "</AccountId></Error>" + ids(missing) + "</ErrorResponse>"));
    }

    @Test
    void aTaggingErrorEndsWithTheRequestIdsAndCarriesNoDeclaration() {
        Response refused = given()
                .header("x-amz-account-id", ACCOUNT)
        .when()
                .get("/v20180820/tags/arn%3Aaws%3As3%3A%3A%3Abogus%2Fcontrol-error-bucket")
        .then()
                .statusCode(400)
                .extract().response();

        assertThat(refused.header("x-amz-request-id"), matchesPattern("[0-9A-Z]{16}"));
        assertThat(refused.asString(), startsWith("<ErrorResponse><Error><Code>InvalidRequest</Code><Message>"));
        assertThat(refused.asString(), endsWith("</Message></Error>" + ids(refused) + "</ErrorResponse>"));
    }

    /** The {@code RequestId} and {@code HostId} elements that follow the error in the document {@code response}. */
    static String ids(Response response) {
        return "<RequestId>" + response.header("x-amz-request-id") + "</RequestId><HostId>"
                + response.header("x-amz-id-2") + "</HostId>";
    }
}
