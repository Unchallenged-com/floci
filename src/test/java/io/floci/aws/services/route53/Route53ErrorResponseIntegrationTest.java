package io.floci.aws.services.route53;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import org.junit.jupiter.api.Test;

import static io.floci.aws.services.route53.Route53HostedZoneTestSupport.createZone;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.startsWith;

/**
 * Route 53 answers a failed REST request in its own error document, as its API Reference's "REST Responses" describes
 * it: "An XML error document as the response body", "Content-Type header: text/xml", an {@code ErrorResponse} in the
 * {@code https://route53.amazonaws.com/doc/2013-04-01/} namespace holding the {@code Error}'s {@code Type},
 * {@code Code} and {@code Message}, and the {@code RequestId} beside it.
 */
@QuarkusTest
class Route53ErrorResponseIntegrationTest {

    static final String ERROR_RESPONSE = "<ErrorResponse xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\">";
    private static final String UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

    @Test
    void aHostedZoneThatDoesNotExistIsAnsweredInRoute53sErrorDocument() {
        Response response = given().get("/2013-04-01/hostedzone/Z0000000000000000000");

        assertRoute53Error(response, 404, "NoSuchHostedZone");
    }

    @Test
    void aChangeThatDoesNotExistIsAnsweredInRoute53sErrorDocument() {
        Response response = given().get("/2013-04-01/change/C0000000000000000000");

        assertRoute53Error(response, 404, "NoSuchChange");
    }

    @Test
    void anInvalidInputIsAnsweredInRoute53sErrorDocument() {
        String zoneId = createZone("error-document.example.com.", "ref-error-document");

        Response response = given().get("/2013-04-01/hostedzone/" + zoneId + "/rrset?type=A");

        assertRoute53Error(response, 400, "InvalidInput");
    }

    @Test
    void aHostedZoneThatIsNotEmptyIsAnsweredInRoute53sErrorDocument() {
        String zoneId = createZone("not-empty-error.example.com.", "ref-not-empty-error");
        String change = """
                <ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
                  <ChangeBatch><Changes><Change>
                    <Action>%s</Action>
                    <ResourceRecordSet>
                      <Name>www.not-empty-error.example.com.</Name>
                      <Type>A</Type>
                      <TTL>60</TTL>
                      <ResourceRecords><ResourceRecord><Value>192.0.2.1</Value></ResourceRecord></ResourceRecords>
                    </ResourceRecordSet>
                  </Change></Changes></ChangeBatch>
                </ChangeResourceRecordSetsRequest>
                """;
        given().contentType("application/xml").body(change.formatted("CREATE"))
                .post("/2013-04-01/hostedzone/" + zoneId + "/rrset").then().statusCode(200);

        Response response = given().delete("/2013-04-01/hostedzone/" + zoneId);

        assertRoute53Error(response, 400, "HostedZoneNotEmpty");
        given().contentType("application/xml").body(change.formatted("DELETE"))
                .post("/2013-04-01/hostedzone/" + zoneId + "/rrset").then().statusCode(200);
        given().delete("/2013-04-01/hostedzone/" + zoneId).then().statusCode(200);
    }

    /** Route 53's error document: no client error of its model is a server fault, so each is a {@code Sender}'s. */
    static void assertRoute53Error(Response response, int status, String code) {
        assertRoute53Error(response, status, code, ERROR_RESPONSE);
    }

    /** {@link #assertRoute53Error(Response, int, String)} for a document that starts with {@code prefix}. */
    static void assertRoute53Error(Response response, int status, String code, String prefix) {
        response.then()
                .statusCode(status)
                .header("Content-Type", equalTo("text/xml"))
                .body(startsWith(prefix + "<Error><Type>Sender</Type><Code>" + code + "</Code><Message>"))
                .body("ErrorResponse.RequestId", matchesPattern(UUID));
    }
}
