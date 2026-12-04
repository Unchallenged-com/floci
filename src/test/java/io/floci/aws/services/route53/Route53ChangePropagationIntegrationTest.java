package io.floci.aws.services.route53;

import io.floci.aws.testing.IndependentServiceSettingsProfile;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * With a propagation delay set, a change starts {@code PENDING}, "the initial status of all change batch
 * requests", and {@code GetChange} answers {@code INSYNC} once it has propagated (GetChange API reference). The
 * delay, {@value #DELAY_MS} ms, comes from {@link IndependentServiceSettingsProfile}.
 */
@QuarkusTest
@TestProfile(IndependentServiceSettingsProfile.class)
class Route53ChangePropagationIntegrationTest {

    private static final String XML = "application/xml";
    private static final long DELAY_MS = 2000;

    @Test
    void changeCalls_answerPending_andGetChangeAnswersInsyncAfterTheDelay() throws InterruptedException {
        String name = "propagation-" + UUID.randomUUID().toString().substring(0, 8) + ".example.com";
        String location = given().contentType(XML)
                .body("""
                        <CreateHostedZoneRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
                          <Name>%s</Name>
                          <CallerReference>%s</CallerReference>
                        </CreateHostedZoneRequest>
                        """.formatted(name, UUID.randomUUID()))
                .when().post("/2013-04-01/hostedzone")
                .then().statusCode(201)
                .body("CreateHostedZoneResponse.ChangeInfo.Status", equalTo("PENDING"))
                .extract().header("Location");
        String zoneId = location.substring(location.lastIndexOf('/') + 1);

        String changePath = given().contentType(XML)
                .body("""
                        <ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
                          <ChangeBatch>
                            <Changes>
                              <Change>
                                <Action>CREATE</Action>
                                <ResourceRecordSet>
                                  <Name>www.%s.</Name>
                                  <Type>A</Type>
                                  <TTL>300</TTL>
                                  <ResourceRecords><ResourceRecord><Value>192.0.2.44</Value></ResourceRecord></ResourceRecords>
                                </ResourceRecordSet>
                              </Change>
                            </Changes>
                          </ChangeBatch>
                        </ChangeResourceRecordSetsRequest>
                        """.formatted(name))
                .when().post("/2013-04-01/hostedzone/" + zoneId + "/rrset")
                .then().statusCode(200)
                .body("ChangeResourceRecordSetsResponse.ChangeInfo.Status", equalTo("PENDING"))
                .extract().xmlPath().getString("ChangeResourceRecordSetsResponse.ChangeInfo.Id");
        String submittedAt = given().when().get("/2013-04-01" + changePath)
                .then().statusCode(200)
                .body("GetChangeResponse.ChangeInfo.Status", equalTo("PENDING"))
                .extract().xmlPath().getString("GetChangeResponse.ChangeInfo.SubmittedAt");

        String status = "PENDING";
        Instant deadline = Instant.now().plusSeconds(15);
        while ("PENDING".equals(status) && Instant.now().isBefore(deadline)) {
            Thread.sleep(250);
            status = given().when().get("/2013-04-01" + changePath)
                    .then().statusCode(200)
                    .body("GetChangeResponse.ChangeInfo.SubmittedAt", equalTo(submittedAt))
                    .extract().xmlPath().getString("GetChangeResponse.ChangeInfo.Status");
        }
        assertEquals("INSYNC", status);
        assertTrue(Duration.between(Instant.parse(submittedAt), Instant.now()).toMillis() >= DELAY_MS);

        given().contentType(XML)
                .body("""
                        <ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
                          <ChangeBatch>
                            <Changes>
                              <Change>
                                <Action>DELETE</Action>
                                <ResourceRecordSet>
                                  <Name>www.%s.</Name>
                                  <Type>A</Type>
                                  <TTL>300</TTL>
                                  <ResourceRecords><ResourceRecord><Value>192.0.2.44</Value></ResourceRecord></ResourceRecords>
                                </ResourceRecordSet>
                              </Change>
                            </Changes>
                          </ChangeBatch>
                        </ChangeResourceRecordSetsRequest>
                        """.formatted(name))
                .when().post("/2013-04-01/hostedzone/" + zoneId + "/rrset")
                .then().statusCode(200)
                .body("ChangeResourceRecordSetsResponse.ChangeInfo.Status", equalTo("PENDING"));
        given().when().delete("/2013-04-01/hostedzone/" + zoneId)
                .then().statusCode(200)
                .body("DeleteHostedZoneResponse.ChangeInfo.Status", equalTo("PENDING"));
    }
}
