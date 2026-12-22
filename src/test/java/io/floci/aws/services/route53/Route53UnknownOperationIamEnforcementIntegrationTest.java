package io.floci.aws.services.route53;

import io.floci.aws.testing.IamEnforcementProfile;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import org.junit.jupiter.api.Test;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.nullValue;

/**
 * Under IAM enforcement, Route 53 still answers a path that is no operation as an unknown operation, before the
 * request's credentials are checked: unsigned, or signed with a key no account holds.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class Route53UnknownOperationIamEnforcementIntegrationTest {

    private static final String UNKNOWN_OPERATION = "<?xml version=\"1.0\"?>\n<UnknownOperationException/>\n";

    @Test
    void unsignedRequestOnAPathThatIsNoOperationIsAnUnknownOperation() {
        assertUnknownOperation(given().get("/2013-04-01/nosuchoperation"));
    }

    @Test
    void requestSignedWithAnUnknownKeyOnAPathThatIsNoOperationIsAnUnknownOperation() {
        assertUnknownOperation(given().header("Authorization", auth("AKIAUNKNOWNROUTE5300", "route53"))
                .get("/2013-04-01/nosuchoperation"));
    }

    private static void assertUnknownOperation(Response response) {
        response.then()
                .statusCode(404)
                .header("Content-Type", nullValue())
                .body(equalTo(UNKNOWN_OPERATION));
    }
}
