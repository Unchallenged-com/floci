package io.floci.aws.services.cloudfront;

import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.xml.HasXPath.hasXPath;

/**
 * CloudFront refuses a create whose input is a required payload, sent with no body, as it validates its input:
 * {@code MalformedXML}, naming the payload member as the validation message's path does, before it looks at the
 * resources the path names.
 */
@QuarkusTest
class CloudFrontCreateEmptyBodyIntegrationTest {

    @ParameterizedTest
    @CsvSource({
            "cache-policy, cachePolicyConfig",
            "origin-request-policy, originRequestPolicyConfig",
            "response-headers-policy, responseHeadersPolicyConfig",
            "origin-access-control, originAccessControlConfig",
            "origin-access-identity/cloudfront, cloudFrontOriginAccessIdentityConfig",
            "continuous-deployment-policy, continuousDeploymentPolicyConfig",
            "public-key, publicKeyConfig",
            "key-group, keyGroupConfig",
            "streaming-distribution, streamingDistributionConfig",
            "streaming-distribution?WithTags, streamingDistributionConfigWithTags",
            "field-level-encryption, fieldLevelEncryptionConfig",
            "field-level-encryption-profile, fieldLevelEncryptionProfileConfig",
            "distributions/EDFDVBD6EXAMPLE/monitoring-subscription, monitoringSubscription"
    })
    void createWithAnEmptyBodyIsMalformedXml(String path, String member) {
        given().contentType("application/xml").body("").post("/2020-05-31/" + path)
                .then()
                .statusCode(400)
                .body(hasXPath("//*[local-name()='Code']/text()", equalTo("MalformedXML")))
                .body(hasXPath("//*[local-name()='Message']/text()", equalTo(
                        "1 validation error detected: Value null at '" + member + "' failed to satisfy constraint: "
                                + "Member must not be null")));
    }
}
