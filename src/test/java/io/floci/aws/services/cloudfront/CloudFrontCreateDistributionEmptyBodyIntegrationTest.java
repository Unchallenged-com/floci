package io.floci.aws.services.cloudfront;

import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.Test;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.xml.HasXPath.hasXPath;

/**
 * CloudFront refuses a CreateDistribution request with no body as it validates its input: {@code MalformedXML},
 * naming the missing payload member as the validation message's path does.
 */
@QuarkusTest
class CloudFrontCreateDistributionEmptyBodyIntegrationTest {

    @Test
    void createDistributionWithAnEmptyBodyIsMalformedXml() {
        given().contentType("application/xml").body("").post("/2020-05-31/distribution")
                .then()
                .statusCode(400)
                .body(hasXPath("//*[local-name()='Code']/text()", equalTo("MalformedXML")))
                .body(hasXPath("//*[local-name()='Message']/text()", equalTo(
                        "1 validation error detected: Value null at 'distributionConfig' failed to satisfy constraint: "
                                + "Member must not be null")));
    }

    @Test
    void createDistributionWithTagsWithAnEmptyBodyIsMalformedXml() {
        given().contentType("application/xml").body("").post("/2020-05-31/distribution?WithTags")
                .then()
                .statusCode(400)
                .body(hasXPath("//*[local-name()='Code']/text()", equalTo("MalformedXML")))
                .body(hasXPath("//*[local-name()='Message']/text()", equalTo(
                        "1 validation error detected: Value null at 'distributionConfigWithTags' failed to satisfy "
                                + "constraint: Member must not be null")));
    }
}
