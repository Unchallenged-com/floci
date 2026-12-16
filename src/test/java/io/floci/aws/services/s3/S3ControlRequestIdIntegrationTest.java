package io.floci.aws.services.s3;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import org.junit.jupiter.api.Test;

import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;

/**
 * S3 Control answers a success with the same pair of request IDs as an error, as S3 does, and as S3 Control's
 * responses captured in 2026 carry them: {@code x-amz-request-id}, 16 letters and digits, and {@code x-amz-id-2}, the
 * extended request ID, and no {@code x-amzn-RequestId}.
 */
@QuarkusTest
class S3ControlRequestIdIntegrationTest {

    private static final String ACCOUNT = "111122223333";
    private static final String REQUEST_ID = "[0-9A-Z]{16}";
    private static final String EXTENDED_REQUEST_ID = "[A-Za-z0-9+/]{40,}=*";

    @Test
    void aListingIsAnsweredWithS3sPairOfRequestIds() {
        Response listed = given()
                .header("x-amz-account-id", ACCOUNT)
        .when()
                .get("/v20180820/accesspoint")
        .then()
                .statusCode(200)
                .extract().response();

        assertS3RequestIds(listed);
    }

    @Test
    void aDeletionWithNoBodyIsAnsweredWithS3sPairOfRequestIds() {
        Response deleted = given()
                .header("x-amz-account-id", ACCOUNT)
        .when()
                .delete("/v20180820/configuration/publicAccessBlock")
        .then()
                .statusCode(204)
                .extract().response();

        assertS3RequestIds(deleted);
    }

    @Test
    void eachResponseHasAnExtendedRequestIdOfItsOwn() {
        String first = given().header("x-amz-account-id", ACCOUNT).get("/v20180820/accesspoint").header("x-amz-id-2");
        String second = given().header("x-amz-account-id", ACCOUNT).get("/v20180820/accesspoint").header("x-amz-id-2");

        assertThat(second, not(equalTo(first)));
    }

    private static void assertS3RequestIds(Response response) {
        assertThat(response.header("x-amz-request-id"), matchesPattern(REQUEST_ID));
        assertThat(response.header("x-amz-id-2"), matchesPattern(EXTENDED_REQUEST_ID));
        assertThat(response.header("x-amzn-RequestId"), nullValue());
    }
}
