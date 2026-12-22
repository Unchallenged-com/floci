package io.floci.aws.services.route53resolver;

import io.floci.aws.testing.RestAssuredJsonUtils;
import io.floci.aws.testing.Route53ResolverRequests;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.ValidatableResponse;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The contents of a DNS Firewall domain list: {@code UpdateFirewallDomains} and {@code ListFirewallDomains}.
 *
 * @see <a href="https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_UpdateFirewallDomains.html">UpdateFirewallDomains</a>
 * @see <a href="https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_ListFirewallDomains.html">ListFirewallDomains</a>
 */
@QuarkusTest
class Route53ResolverFirewallDomainsIntegrationTest {

    private static final String AUTH_HEADER =
            "AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/route53resolver/aws4_request";

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void updateFirewallDomains_addsTheDomainsAndAnswersTheRequestStatus() {
        String name = "domains-" + UUID.randomUUID().toString().substring(0, 8);
        String id = create(name);

        update(id, "ADD", "\"test1.com\",\"test2.com\"")
                .statusCode(200)
                .body("Id", equalTo(id))
                .body("Name", equalTo(name))
                .body("Status", equalTo("UPDATING"))
                .body("StatusMessage", equalTo("Updating the Firewall Domain List"));

        list(id, "").statusCode(200)
                .body("Domains", contains("test1.com.", "test2.com."))
                .body("NextToken", nullValue());
        resolver("GetFirewallDomainList", "{\"FirewallDomainListId\":\"" + id + "\"}")
                .statusCode(200)
                .body("FirewallDomainList.DomainCount", equalTo(2))
                .body("FirewallDomainList.Status", equalTo("COMPLETE"));
    }

    @Test
    void updateFirewallDomains_addKeepsEachDomainOnce() {
        String id = domainList();

        update(id, "ADD", "\"*.example.com\",\"example.com.\"").statusCode(200);
        update(id, "ADD", "\"example.com\",\"EXAMPLE.com\",\"other.example\"").statusCode(200);

        list(id, "").statusCode(200)
                .body("Domains", contains("*.example.com.", "example.com.", "other.example."));
        resolver("GetFirewallDomainList", "{\"FirewallDomainListId\":\"" + id + "\"}")
                .statusCode(200).body("FirewallDomainList.DomainCount", equalTo(3));
    }

    @Test
    void updateFirewallDomains_removeTakesOutOnlyTheNamedDomains() {
        String id = domainList();
        update(id, "ADD", "\"a.example\",\"b.example\",\"c.example\"").statusCode(200);

        update(id, "REMOVE", "\"b.example.\",\"absent.example\"").statusCode(200);

        list(id, "").statusCode(200).body("Domains", contains("a.example.", "c.example."));
    }

    @Test
    void updateFirewallDomains_replaceLeavesExactlyTheGivenDomains() {
        String id = domainList();
        update(id, "ADD", "\"a.example\",\"b.example\"").statusCode(200);

        update(id, "REPLACE", "\"c.example\"").statusCode(200);
        list(id, "").statusCode(200).body("Domains", contains("c.example."));

        update(id, "REPLACE", "").statusCode(200);
        list(id, "").statusCode(200).body("Domains", empty());
        resolver("GetFirewallDomainList", "{\"FirewallDomainListId\":\"" + id + "\"}")
                .statusCode(200).body("FirewallDomainList.DomainCount", equalTo(0));
    }

    @Test
    void updateFirewallDomains_refusesAnOperationOtherThanAddRemoveOrReplace() {
        String id = domainList();

        validation(update(id, "DENY", "\"a.example\""));
        validation(update(id, "UPSERT", "\"a.example\""));
        validation(resolver("UpdateFirewallDomains", "{\"FirewallDomainListId\":\"" + id
                + "\",\"Domains\":[\"a.example\"]}"));
    }

    @Test
    void updateFirewallDomains_refusesAMalformedDomainAndChangesNothing() {
        String id = domainList();
        update(id, "ADD", "\"a.example\"").statusCode(200);

        validation(update(id, "ADD", "\"b.example\",\"bad_domain.example\""));
        validation(update(id, "ADD", "\"a.*.example\""));
        validation(update(id, "ADD", "\"\""));
        validation(update(id, "ADD", "\"" + "a".repeat(256) + "\""));
        validation(resolver("UpdateFirewallDomains", "{\"FirewallDomainListId\":\"" + id
                + "\",\"Operation\":\"ADD\"}"));

        list(id, "").statusCode(200).body("Domains", contains("a.example."));
    }

    @Test
    void firewallDomains_ofAListThatDoesNotExistAreNotFound() {
        notFound(update("rslvr-fdl-0000000000000", "ADD", "\"a.example\""));
        notFound(list("rslvr-fdl-0000000000000", ""));
    }

    @Test
    void firewallDomains_ofAnAwsManagedListCannotBeReadOrChanged() {
        String managed = resolver("ListFirewallDomainLists", "{}").statusCode(200)
                .extract().path("FirewallDomainLists.find { it.ManagedOwnerName != null }.Id");

        notFound(update(managed, "ADD", "\"a.example\""));
        notFound(list(managed, ""));
    }

    @Test
    void firewallDomains_ofAListInAnotherRegionAreNotFound() {
        String id = domainList();
        update(id, "ADD", "\"a.example\"").statusCode(200);

        notFound(Route53ResolverRequests.call("ListFirewallDomains", "{\"FirewallDomainListId\":\"" + id + "\"}",
                AUTH_HEADER.replace("us-east-1", "us-west-2")));
    }

    @Test
    void listFirewallDomains_pagesByMaxResultsAndNextToken() {
        String id = domainList();
        update(id, "ADD", "\"a.example\",\"b.example\",\"c.example\"").statusCode(200);

        List<String> seen = new ArrayList<>();
        String token = list(id, ",\"MaxResults\":2").statusCode(200)
                .body("Domains", hasSize(2)).body("NextToken", notNullValue())
                .extract().path("NextToken");
        seen.addAll(list(id, ",\"MaxResults\":2").extract().path("Domains"));
        seen.addAll(list(id, ",\"MaxResults\":2,\"NextToken\":\"" + token + "\"").statusCode(200)
                .body("NextToken", nullValue())
                .extract().path("Domains"));

        assertEquals(List.of("a.example.", "b.example.", "c.example."), seen);
    }

    @Test
    void listFirewallDomains_acceptsUpTo5000ResultsAndRefusesMore() {
        String id = domainList();

        list(id, ",\"MaxResults\":5000").statusCode(200);
        validation(list(id, ",\"MaxResults\":5001"));
        validation(list(id, ",\"MaxResults\":0"));
        validation(list(id, ",\"NextToken\":\"not-a-token\""));
    }

    @Test
    void deleteFirewallDomainList_dropsItsDomains() {
        String name = "domains-" + UUID.randomUUID().toString().substring(0, 8);
        String id = create(name);
        update(id, "ADD", "\"a.example\"").statusCode(200);
        resolver("DeleteFirewallDomainList", "{\"FirewallDomainListId\":\"" + id + "\"}").statusCode(200);

        notFound(list(id, ""));
    }

    private String domainList() {
        return create("domains-" + UUID.randomUUID().toString().substring(0, 8));
    }

    private String create(String name) {
        return resolver("CreateFirewallDomainList", "{\"Name\":\"" + name + "\"}")
                .statusCode(200).extract().path("FirewallDomainList.Id");
    }

    private ValidatableResponse update(String id, String operation, String domains) {
        return resolver("UpdateFirewallDomains", "{\"FirewallDomainListId\":\"" + id + "\",\"Operation\":\""
                + operation + "\",\"Domains\":[" + domains + "]}");
    }

    private ValidatableResponse list(String id, String rest) {
        return resolver("ListFirewallDomains", "{\"FirewallDomainListId\":\"" + id + "\"" + rest + "}");
    }

    private ValidatableResponse resolver(String action, String body) {
        return Route53ResolverRequests.call(action, body, AUTH_HEADER);
    }

    private static void validation(ValidatableResponse response) {
        response.statusCode(400).body("__type", equalTo("ValidationException"));
    }

    private static void notFound(ValidatableResponse response) {
        response.statusCode(400).body("__type", equalTo("ResourceNotFoundException"));
    }
}
