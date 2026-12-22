package io.floci.aws.services.route53;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import org.junit.jupiter.api.Test;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;

/**
 * Route 53 answers a request on a path under {@code /2013-04-01/} that is no operation with a 404 and the body
 * {@code <UnknownOperationException/>}, with no {@code Content-Type}, before it looks at the request's credentials.
 */
@QuarkusTest
class Route53UnknownOperationIntegrationTest {

    private static final String UNKNOWN_OPERATION = "<?xml version=\"1.0\"?>\n<UnknownOperationException/>\n";
    private static final String SIGNED =
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261221/us-east-1/route53/aws4_request, "
                    + "SignedHeaders=host;x-amz-date, Signature=0000000000000000000000000000000000000000000000000000000000000000";

    @Test
    void unsignedRequestOnAPathThatIsNoOperationIsAnUnknownOperation() {
        assertUnknownOperation(given().get("/2013-04-01/nosuchoperation"));
        assertUnknownOperation(given().post("/2013-04-01/hostedzone/Z0000000000000000000/nosuchoperation"));
        assertUnknownOperation(given().get("/2013-04-01/"));
    }

    @Test
    void signedRequestOnAPathThatIsNoOperationIsAnUnknownOperation() {
        assertUnknownOperation(given().header("Authorization", SIGNED).get("/2013-04-01/nosuchoperation"));
        assertUnknownOperation(given().header("Authorization", SIGNED)
                .delete("/2013-04-01/hostedzone/Z0000000000000000000/rrset/nosuchoperation"));
    }

    @Test
    void pathAnOperationTakesWithAnotherMethodIsNotAnUnknownOperation() {
        // What Route 53 answers here is not settled; the path keeps the 405 it had.
        given().put("/2013-04-01/hostedzone").then().statusCode(405);
        given().post("/2013-04-01/healthcheck/0000/status").then().statusCode(405);
    }

    private static void assertUnknownOperation(Response response) {
        response.then()
                .statusCode(404)
                .header("Content-Type", nullValue())
                .header("x-amzn-RequestId", not(emptyOrNullString()))
                .body(equalTo(UNKNOWN_OPERATION));
    }
}
