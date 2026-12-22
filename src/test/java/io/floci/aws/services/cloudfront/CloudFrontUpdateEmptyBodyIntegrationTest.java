package io.floci.aws.services.cloudfront;

import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.xml.HasXPath.hasXPath;

/**
 * CloudFront refuses an update whose input is a required payload, sent with no body, as it validates its input:
 * {@code MalformedXML}, naming the payload member as the validation message's path does, before it looks at the
 * resource the path names.
 */
@QuarkusTest
class CloudFrontUpdateEmptyBodyIntegrationTest {

    @ParameterizedTest
    @CsvSource({
            "distribution/EDFDVBD6EXAMPLE/config, distributionConfig",
            "cache-policy/00000000-0000-0000-0000-000000000000, cachePolicyConfig",
            "origin-request-policy/00000000-0000-0000-0000-000000000000, originRequestPolicyConfig",
            "response-headers-policy/00000000-0000-0000-0000-000000000000, responseHeadersPolicyConfig",
            "origin-access-control/E2QWRUHEXAMPLE/config, originAccessControlConfig",
            "origin-access-identity/cloudfront/E2QWRUHEXAMPLE/config, cloudFrontOriginAccessIdentityConfig",
            "continuous-deployment-policy/00000000-0000-0000-0000-000000000000, continuousDeploymentPolicyConfig",
            "public-key/K2JCJMDEHXQW5F/config, publicKeyConfig",
            "key-group/00000000-0000-0000-0000-000000000000, keyGroupConfig",
            "streaming-distribution/EDFDVBD6EXAMPLE/config, streamingDistributionConfig",
            "field-level-encryption/E2QWRUHEXAMPLE/config, fieldLevelEncryptionConfig",
            "field-level-encryption-profile/E2QWRUHEXAMPLE/config, fieldLevelEncryptionProfileConfig"
    })
    void updateWithAnEmptyBodyIsMalformedXml(String path, String member) {
        given().contentType("application/xml").header("If-Match", "E2QWRUHEXAMPLE").body("")
                .put("/2020-05-31/" + path)
                .then()
                .statusCode(400)
                .body(hasXPath("//*[local-name()='Code']/text()", equalTo("MalformedXML")))
                .body(hasXPath("//*[local-name()='Message']/text()", equalTo(
                        "1 validation error detected: Value null at '" + member + "' failed to satisfy constraint: "
                                + "Member must not be null")));
    }
}
