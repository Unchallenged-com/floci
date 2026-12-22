package io.floci.aws.services.cloudfront;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import org.junit.jupiter.api.Test;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;

/**
 * CloudFront answers its API's successes with {@code Content-Type: text/xml}, without a {@code charset}, the
 * {@code 204} answers that have no body included; GetFunction's code keeps {@code application/octet-stream}.
 */
@QuarkusTest
class CloudFrontResponseContentTypeIntegrationTest {

    private static final String API = "/2020-05-31/";
    private static final String NS = "http://cloudfront.amazonaws.com/doc/2020-05-31/";

    @Test
    void distributionResponsesAreTextXml() {
        Response created = given().contentType("application/xml").body("""
                <DistributionConfig xmlns="%s">
                  <CallerReference>content-type-distribution</CallerReference>
                  <Enabled>true</Enabled>
                  <Comment>content type</Comment>
                  <Origins><Quantity>1</Quantity><Items><Origin>
                    <Id>origin</Id><DomainName>example.com</DomainName>
                    <CustomOriginConfig><HTTPPort>80</HTTPPort><HTTPSPort>443</HTTPSPort>
                      <OriginProtocolPolicy>http-only</OriginProtocolPolicy></CustomOriginConfig>
                  </Origin></Items></Origins>
                  <DefaultCacheBehavior>
                    <TargetOriginId>origin</TargetOriginId>
                    <ViewerProtocolPolicy>allow-all</ViewerProtocolPolicy>
                  </DefaultCacheBehavior>
                </DistributionConfig>
                """.formatted(NS)).post(API + "distribution");
        assertTextXml(created, 201);
        String id = created.xmlPath().getString("Distribution.Id");
        String arn = created.xmlPath().getString("Distribution.ARN");

        assertTextXml(given().get(API + "distribution/" + id), 200);
        assertTextXml(given().get(API + "distribution/" + id + "/config"), 200);
        assertTextXml(given().get(API + "distribution"), 200);

        String resource = URLEncoder.encode(arn, StandardCharsets.UTF_8);
        assertTextXml(given().contentType("application/xml")
                .body("<Tags xmlns=\"%s\"><Items><Tag><Key>team</Key><Value>web</Value></Tag></Items></Tags>"
                        .formatted(NS))
                .post(API + "tagging?Operation=Tag&Resource=" + resource), 204);
        assertTextXml(given().get(API + "tagging?Resource=" + resource), 200);
        assertTextXml(given().contentType("application/xml")
                .body("<TagKeys xmlns=\"%s\"><Items><Key>team</Key></Items></TagKeys>".formatted(NS))
                .post(API + "tagging?Operation=Untag&Resource=" + resource), 204);
    }

    @Test
    void originAccessIdentityResponsesAreTextXml() {
        Response created = given().contentType("application/xml").body("""
                <CloudFrontOriginAccessIdentityConfig xmlns="%s">
                  <CallerReference>content-type-oai</CallerReference>
                  <Comment>content type</Comment>
                </CloudFrontOriginAccessIdentityConfig>
                """.formatted(NS)).post(API + "origin-access-identity/cloudfront");
        assertTextXml(created, 201);
        String id = created.xmlPath().getString("CloudFrontOriginAccessIdentity.Id");

        Response fetched = given().get(API + "origin-access-identity/cloudfront/" + id);
        assertTextXml(fetched, 200);
        assertTextXml(given().header("If-Match", fetched.header("ETag"))
                .delete(API + "origin-access-identity/cloudfront/" + id), 204);
    }

    @Test
    void errorsAreTextXml() {
        assertTextXml(given().get(API + "distribution/EDFDVBD6EXAMPLE"), 404);
    }

    private static void assertTextXml(Response response, int status) {
        response.then().statusCode(status).header("Content-Type", equalTo("text/xml"));
    }
}
