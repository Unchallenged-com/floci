package io.floci.aws.services.cloudfront;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import org.junit.jupiter.api.Test;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.startsWith;

/**
 * CloudFront answers a failed request in its own error document: {@code text/xml}, an XML declaration, an
 * {@code ErrorResponse} in CloudFront's namespace holding the {@code Error}'s {@code Type}, {@code Code} and
 * {@code Message}, and the {@code RequestId} beside the {@code Error}. A client error's {@code Type} is
 * {@code Sender}.
 */
@QuarkusTest
class CloudFrontErrorResponseIntegrationTest {

    static final String DOCUMENT = "<?xml version=\"1.0\"?>\n"
            + "<ErrorResponse xmlns=\"http://cloudfront.amazonaws.com/doc/2020-05-31/\">";
    private static final String UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

    @Test
    void aDistributionThatDoesNotExistIsAnsweredInCloudFrontsErrorDocument() {
        Response response = given().get("/2020-05-31/distribution/E0000000000000");

        assertCloudFrontError(response, 404, "NoSuchDistribution");
    }

    @Test
    void anOriginAccessControlThatDoesNotExistIsAnsweredInCloudFrontsErrorDocument() {
        Response response = given().get("/2020-05-31/origin-access-control/E0000000000000");

        assertCloudFrontError(response, 404, "NoSuchOriginAccessControl");
    }

    static void assertCloudFrontError(Response response, int status, String code) {
        response.then()
                .statusCode(status)
                .header("Content-Type", equalTo("text/xml"))
                .body(startsWith(DOCUMENT + "<Error><Type>Sender</Type><Code>" + code + "</Code>"))
                .body("ErrorResponse.RequestId", matchesPattern(UUID));
    }
}
