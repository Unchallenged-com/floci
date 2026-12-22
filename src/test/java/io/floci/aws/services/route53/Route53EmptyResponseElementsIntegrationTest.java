package io.floci.aws.services.route53;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import org.junit.jupiter.api.Test;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.xml.HasXPath.hasXPath;

/**
 * Route 53 answers an operation whose output has no member with the output's element alone, empty, in Route 53's
 * namespace: {@code <DeleteHealthCheckResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"/>}.
 */
@QuarkusTest
class Route53EmptyResponseElementsIntegrationTest {

    private static final String NS = "https://route53.amazonaws.com/doc/2013-04-01/";
    private static final String XML = "application/xml";

    @Test
    void deleteHealthCheckAnswersAnEmptyDeleteHealthCheckResponse() {
        String created = given().contentType(XML).body("""
                <CreateHealthCheckRequest xmlns="%s">
                  <CallerReference>ref-empty-response-health-check</CallerReference>
                  <HealthCheckConfig>
                    <Type>HTTPS</Type>
                    <FullyQualifiedDomainName>example.com</FullyQualifiedDomainName>
                    <Port>443</Port>
                    <ResourcePath>/health</ResourcePath>
                  </HealthCheckConfig>
                </CreateHealthCheckRequest>
                """.formatted(NS)).post("/2013-04-01/healthcheck")
                .then().statusCode(201)
                .extract().xmlPath().getString("CreateHealthCheckResponse.HealthCheck.Id");

        assertEmptyResponse(given().delete("/2013-04-01/healthcheck/" + created), "DeleteHealthCheckResponse");
    }

    @Test
    void deleteReusableDelegationSetAnswersAnEmptyDeleteReusableDelegationSetResponse() {
        String location = given().contentType(XML).body("""
                <CreateReusableDelegationSetRequest xmlns="%s">
                  <CallerReference>ref-empty-response-delegation-set</CallerReference>
                </CreateReusableDelegationSetRequest>
                """.formatted(NS)).post("/2013-04-01/delegationset")
                .then().statusCode(201)
                .extract().header("Location");
        String setId = location.substring(location.lastIndexOf('/') + 1);

        assertEmptyResponse(given().delete("/2013-04-01/delegationset/" + setId),
                "DeleteReusableDelegationSetResponse");
    }

    @Test
    void deleteVpcAssociationAuthorizationAnswersAnEmptyDeleteVpcAssociationAuthorizationResponse() {
        String location = given().contentType(XML).body("""
                <CreateHostedZoneRequest xmlns="%s">
                  <Name>empty-response.internal.</Name>
                  <CallerReference>ref-empty-response-authorization</CallerReference>
                  <VPC><VPCRegion>us-east-1</VPCRegion><VPCId>vpc-empty-response-owner</VPCId></VPC>
                </CreateHostedZoneRequest>
                """.formatted(NS)).post("/2013-04-01/hostedzone")
                .then().statusCode(201)
                .extract().header("Location");
        String zoneId = location.substring(location.lastIndexOf('/') + 1);
        String guest = """
                <%1$s xmlns="%2$s">
                  <VPC><VPCRegion>us-east-1</VPCRegion><VPCId>vpc-empty-response-guest</VPCId></VPC>
                </%1$s>
                """;
        given().contentType(XML).body(guest.formatted("CreateVPCAssociationAuthorizationRequest", NS))
                .post("/2013-04-01/hostedzone/" + zoneId + "/authorizevpcassociation")
                .then().statusCode(200);

        assertEmptyResponse(given().contentType(XML)
                        .body(guest.formatted("DeleteVPCAssociationAuthorizationRequest", NS))
                        .post("/2013-04-01/hostedzone/" + zoneId + "/deauthorizevpcassociation"),
                "DeleteVPCAssociationAuthorizationResponse");
    }

    private static void assertEmptyResponse(Response response, String root) {
        response.then()
                .statusCode(200)
                .body(hasXPath("local-name(/*)", equalTo(root)))
                .body(hasXPath("namespace-uri(/*)", equalTo(NS)))
                .body(hasXPath("count(/*/node())", equalTo("0")));
    }
}
