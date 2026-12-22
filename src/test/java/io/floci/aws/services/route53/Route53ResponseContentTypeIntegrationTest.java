package io.floci.aws.services.route53;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import org.junit.jupiter.api.Test;

import static io.floci.aws.services.route53.Route53HostedZoneTestSupport.createZone;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;

/**
 * Route 53 answers a successful REST request with {@code Content-Type: text/xml}, without a {@code charset}, whether
 * the response has a body or not.
 */
@QuarkusTest
class Route53ResponseContentTypeIntegrationTest {

    private static final String NS = "https://route53.amazonaws.com/doc/2013-04-01/";

    @Test
    void hostedZoneAndRecordSetResponsesAreTextXml() {
        Response created = given().contentType("application/xml").body("""
                <CreateHostedZoneRequest xmlns="%s">
                  <Name>content-type.example.com.</Name>
                  <CallerReference>ref-content-type</CallerReference>
                </CreateHostedZoneRequest>
                """.formatted(NS)).post("/2013-04-01/hostedzone");
        assertTextXml(created, 201);
        String location = created.header("Location");
        String zoneId = location.substring(location.lastIndexOf('/') + 1);

        assertTextXml(given().get("/2013-04-01/hostedzone/" + zoneId), 200);
        assertTextXml(given().get("/2013-04-01/hostedzone"), 200);
        assertTextXml(given().get("/2013-04-01/hostedzone/" + zoneId + "/rrset"), 200);

        Response changed = given().contentType("application/xml").body("""
                <ChangeResourceRecordSetsRequest xmlns="%s">
                  <ChangeBatch><Changes><Change>
                    <Action>CREATE</Action>
                    <ResourceRecordSet>
                      <Name>www.content-type.example.com.</Name>
                      <Type>A</Type>
                      <TTL>60</TTL>
                      <ResourceRecords><ResourceRecord><Value>192.0.2.1</Value></ResourceRecord></ResourceRecords>
                    </ResourceRecordSet>
                  </Change></Changes></ChangeBatch>
                </ChangeResourceRecordSetsRequest>
                """.formatted(NS)).post("/2013-04-01/hostedzone/" + zoneId + "/rrset");
        assertTextXml(changed, 200);
        String changeId = changed.xmlPath().getString("ChangeResourceRecordSetsResponse.ChangeInfo.Id");
        assertTextXml(given().get("/2013-04-01" + changeId), 200);

        given().contentType("application/xml").body("""
                <ChangeResourceRecordSetsRequest xmlns="%s">
                  <ChangeBatch><Changes><Change>
                    <Action>DELETE</Action>
                    <ResourceRecordSet>
                      <Name>www.content-type.example.com.</Name>
                      <Type>A</Type>
                      <TTL>60</TTL>
                      <ResourceRecords><ResourceRecord><Value>192.0.2.1</Value></ResourceRecord></ResourceRecords>
                    </ResourceRecordSet>
                  </Change></Changes></ChangeBatch>
                </ChangeResourceRecordSetsRequest>
                """.formatted(NS)).post("/2013-04-01/hostedzone/" + zoneId + "/rrset").then().statusCode(200);
        assertTextXml(given().delete("/2013-04-01/hostedzone/" + zoneId), 200);
    }

    @Test
    void healthCheckResponsesAreTextXml() {
        Response created = given().contentType("application/xml").body("""
                <CreateHealthCheckRequest xmlns="%s">
                  <CallerReference>ref-content-type-health-check</CallerReference>
                  <HealthCheckConfig>
                    <Type>HTTPS</Type>
                    <FullyQualifiedDomainName>example.com</FullyQualifiedDomainName>
                    <Port>443</Port>
                    <ResourcePath>/health</ResourcePath>
                  </HealthCheckConfig>
                </CreateHealthCheckRequest>
                """.formatted(NS)).post("/2013-04-01/healthcheck");
        assertTextXml(created, 201);
        String healthCheckId = created.xmlPath().getString("CreateHealthCheckResponse.HealthCheck.Id");

        assertTextXml(given().get("/2013-04-01/healthcheck/" + healthCheckId), 200);
        assertTextXml(given().delete("/2013-04-01/healthcheck/" + healthCheckId), 200);
    }

    @Test
    void reusableDelegationSetResponsesAreTextXml() {
        Response created = given().contentType("application/xml").body("""
                <CreateReusableDelegationSetRequest xmlns="%s">
                  <CallerReference>ref-content-type-delegation-set</CallerReference>
                </CreateReusableDelegationSetRequest>
                """.formatted(NS)).post("/2013-04-01/delegationset");
        assertTextXml(created, 201);
        String location = created.header("Location");
        String setId = location.substring(location.lastIndexOf('/') + 1);

        assertTextXml(given().get("/2013-04-01/delegationset/" + setId), 200);
        assertTextXml(given().get("/2013-04-01/delegationset"), 200);
        assertTextXml(given().delete("/2013-04-01/delegationset/" + setId), 200);
    }

    @Test
    void tagAndLimitResponsesAreTextXml() {
        String zoneId = createZone("content-type-tags.example.com.", "ref-content-type-tags");

        assertTextXml(given().get("/2013-04-01/tags/hostedzone/" + zoneId), 200);
        assertTextXml(given().get("/2013-04-01/accountlimit/MAX_HOSTED_ZONES_BY_OWNER"), 200);
        given().delete("/2013-04-01/hostedzone/" + zoneId).then().statusCode(200);
    }

    private static void assertTextXml(Response response, int status) {
        response.then().statusCode(status).header("Content-Type", equalTo("text/xml"));
    }
}
