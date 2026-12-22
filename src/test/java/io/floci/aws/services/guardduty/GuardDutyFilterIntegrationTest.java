package io.floci.aws.services.guardduty;

import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/** Saved findings filters of a detector, over restJson1. */
@QuarkusTest
class GuardDutyFilterIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String NOT_FOUND = "The request is rejected since no such resource found.";
    private static final String CRITERIA =
            "{\"criterion\":{\"type\":{\"equals\":[\"Recon:EC2/Portscan\"]},\"severity\":{\"greaterThanOrEqual\":4}}}";

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void filterLifecycle() {
        String auth = auth("000000000401");
        String detectorId = createDetector(auth);
        String path = "/detector/" + detectorId + "/filter";

        given().contentType("application/json").header("Authorization", auth)
                .body("""
                        {"name":"suppress-scanner.1","description":"Scanner (known) [ok]: archive",
                         "action":"ARCHIVE","rank":1,
                         "findingCriteria":{"criterion":{
                           "type":{"equals":["Recon:EC2/Portscan"]},
                           "severity":{"greaterThanOrEqual":4,"lessThan":9},
                           "resource.instanceDetails.imageId":{"matches":["ami-1*"],"notEquals":["ami-2"]}}},
                         "tags":{"env":"test"}}
                        """)
                .when().post(path)
                .then().statusCode(200)
                .body("name", equalTo("suppress-scanner.1"));

        Map<String, Object> criterion = given().header("Authorization", auth)
                .when().get(path + "/suppress-scanner.1")
                .then().statusCode(200)
                .body("name", equalTo("suppress-scanner.1"))
                .body("description", equalTo("Scanner (known) [ok]: archive"))
                .body("action", equalTo("ARCHIVE"))
                .body("rank", equalTo(1))
                .body("tags.env", equalTo("test"))
                .body("version", equalTo(1))
                .body("createdAt", notNullValue())
                .body("updatedAt", notNullValue())
                .extract().jsonPath().getMap("findingCriteria.criterion");
        assertEquals(Map.of(
                "type", Map.of("equals", List.of("Recon:EC2/Portscan")),
                "severity", Map.of("greaterThanOrEqual", 4, "lessThan", 9),
                "resource.instanceDetails.imageId", Map.of("matches", List.of("ami-1*"), "notEquals", List.of("ami-2"))),
                criterion);

        given().header("Authorization", auth)
                .when().get(path)
                .then().statusCode(200)
                .body("filterNames", equalTo(List.of("suppress-scanner.1")))
                .body("nextToken", nullValue());

        given().contentType("application/json").header("Authorization", auth)
                .body("{\"action\":\"NOOP\",\"rank\":2,\"findingCriteria\":"
                        + "{\"criterion\":{\"accountId\":{\"equals\":[\"000000000401\"]}}}}")
                .when().post(path + "/suppress-scanner.1")
                .then().statusCode(200)
                .body("name", equalTo("suppress-scanner.1"));

        Map<String, Object> updated = given().header("Authorization", auth)
                .when().get(path + "/suppress-scanner.1")
                .then().statusCode(200)
                .body("description", equalTo("Scanner (known) [ok]: archive"))
                .body("action", equalTo("NOOP"))
                .body("rank", equalTo(2))
                .body("version", equalTo(2))
                .body("tags.env", equalTo("test"))
                .extract().jsonPath().getMap("findingCriteria.criterion");
        assertEquals(Map.of("accountId", Map.of("equals", List.of("000000000401"))), updated);

        given().header("Authorization", auth)
                .when().delete(path + "/suppress-scanner.1")
                .then().statusCode(200);

        given().header("Authorization", auth)
                .when().get(path + "/suppress-scanner.1")
                .then().statusCode(400)
                .body("__type", equalTo("BadRequestException"))
                .body("message", equalTo(NOT_FOUND));
        given().header("Authorization", auth)
                .when().get(path)
                .then().statusCode(200)
                .body("filterNames", hasSize(0));
        given().header("Authorization", auth)
                .when().delete(path + "/suppress-scanner.1")
                .then().statusCode(400)
                .body("__type", equalTo("BadRequestException"))
                .body("message", equalTo(NOT_FOUND));
    }

    @Test
    void anOmittedActionIsNoopAndOmittedFieldsAreLeftOut() {
        String auth = auth("000000000402");
        String detectorId = createDetector(auth);
        createFilter(auth, detectorId, "plain");

        given().header("Authorization", auth)
                .when().get("/detector/" + detectorId + "/filter/plain")
                .then().statusCode(200)
                .body("action", equalTo("NOOP"))
                .body("rank", nullValue())
                .body("description", nullValue())
                .body("tags", nullValue())
                .body("version", equalTo(1));
    }

    @Test
    void aFilterNameIsTakenUntilTheFilterIsDeleted() {
        String auth = auth("000000000403");
        String detectorId = createDetector(auth);
        createFilter(auth, detectorId, "once");

        given().contentType("application/json").header("Authorization", auth)
                .body(filterBody("once"))
                .when().post("/detector/" + detectorId + "/filter")
                .then().statusCode(400)
                .body("__type", equalTo("BadRequestException"));

        given().header("Authorization", auth)
                .when().delete("/detector/" + detectorId + "/filter/once")
                .then().statusCode(200);
        createFilter(auth, detectorId, "once");
    }

    @Test
    void aRepeatedClientTokenReturnsTheSameFilter() {
        String auth = auth("000000000404");
        String detectorId = createDetector(auth);
        String body = "{\"name\":\"tokened\",\"clientToken\":\"tok-1\",\"findingCriteria\":" + CRITERIA + "}";
        for (int i = 0; i < 2; i++) {
            given().contentType("application/json").header("Authorization", auth).body(body)
                    .when().post("/detector/" + detectorId + "/filter")
                    .then().statusCode(200)
                    .body("name", equalTo("tokened"));
        }

        given().header("Authorization", auth)
                .when().get("/detector/" + detectorId + "/filter")
                .then().statusCode(200)
                .body("filterNames", equalTo(List.of("tokened")));
    }

    @Test
    void invalidFilterRequestsAreBadRequests() {
        String auth = auth("000000000405");
        String path = "/detector/" + createDetector(auth) + "/filter";

        for (String body : List.of(
                "{\"name\":\"ab\",\"findingCriteria\":" + CRITERIA + "}",
                "{\"name\":\"" + "n".repeat(65) + "\",\"findingCriteria\":" + CRITERIA + "}",
                "{\"name\":\"has space\",\"findingCriteria\":" + CRITERIA + "}",
                "{\"name\":\"has/slash\",\"findingCriteria\":" + CRITERIA + "}",
                "{\"name\":\"no-criteria\"}",
                "{\"name\":\"bad-action\",\"action\":\"DROP\",\"findingCriteria\":" + CRITERIA + "}",
                "{\"name\":\"rank-low\",\"rank\":0,\"findingCriteria\":" + CRITERIA + "}",
                "{\"name\":\"rank-high\",\"rank\":101,\"findingCriteria\":" + CRITERIA + "}",
                "{\"name\":\"long-description\",\"description\":\"" + "d".repeat(513)
                        + "\",\"findingCriteria\":" + CRITERIA + "}",
                "{\"name\":\"six-matches\",\"findingCriteria\":{\"criterion\":{\"type\":"
                        + "{\"matches\":[\"a\",\"b\",\"c\",\"d\",\"e\",\"f\"]}}}}",
                "{\"name\":\"empty-match\",\"findingCriteria\":{\"criterion\":{\"type\":{\"notMatches\":[\"\"]}}}}",
                "{\"name\":\"text-bound\",\"findingCriteria\":{\"criterion\":{\"severity\":{\"greaterThan\":\"x\"}}}}",
                "{\"name\":\"reserved-tag\",\"findingCriteria\":" + CRITERIA + ",\"tags\":{\"aws:reserved\":\"x\"}}")) {
            given().contentType("application/json").header("Authorization", auth).body(body)
                    .when().post(path)
                    .then().statusCode(400)
                    .body("__type", equalTo("BadRequestException"));
        }
        given().header("Authorization", auth)
                .when().get(path)
                .then().statusCode(200)
                .body("filterNames", hasSize(0));
    }

    @Test
    void aRejectedUpdateChangesNothing() {
        String auth = auth("000000000406");
        String detectorId = createDetector(auth);
        createFilter(auth, detectorId, "kept");

        given().contentType("application/json").header("Authorization", auth)
                .body("{\"action\":\"ARCHIVE\",\"rank\":0}")
                .when().post("/detector/" + detectorId + "/filter/kept")
                .then().statusCode(400)
                .body("__type", equalTo("BadRequestException"));

        given().header("Authorization", auth)
                .when().get("/detector/" + detectorId + "/filter/kept")
                .then().statusCode(200)
                .body("action", equalTo("NOOP"))
                .body("version", equalTo(1));
    }

    @Test
    void anUnknownFilterOrDetectorIsABadRequest() {
        String auth = auth("000000000407");
        String detectorId = createDetector(auth);
        String path = "/detector/" + detectorId + "/filter/missing";

        given().header("Authorization", auth)
                .when().get(path)
                .then().statusCode(400)
                .body("__type", equalTo("BadRequestException"))
                .body("message", equalTo(NOT_FOUND));
        given().contentType("application/json").header("Authorization", auth)
                .body("{\"action\":\"ARCHIVE\"}")
                .when().post(path)
                .then().statusCode(400)
                .body("message", equalTo(NOT_FOUND));
        given().header("Authorization", auth)
                .when().delete(path)
                .then().statusCode(400)
                .body("message", equalTo(NOT_FOUND));
        given().contentType("application/json").header("Authorization", auth)
                .body(filterBody("orphan"))
                .when().post("/detector/0123456789abcdef0123456789abcdef/filter")
                .then().statusCode(400)
                .body("message", equalTo(GuardDutyService.DETECTOR_NOT_FOUND_MESSAGE));
    }

    @Test
    void anotherAccountCannotReachAFilter() {
        String owner = auth("000000000408");
        String detectorId = createDetector(owner);
        createFilter(owner, detectorId, "private");

        given().header("Authorization", auth("000000000409"))
                .when().get("/detector/" + detectorId + "/filter/private")
                .then().statusCode(400)
                .body("message", equalTo(GuardDutyService.DETECTOR_NOT_FOUND_MESSAGE));
    }

    @Test
    void anAccountKeepsAHundredFiltersPerRegionListedInPages() {
        String auth = auth("000000000410");
        String detectorId = createDetector(auth);
        String path = "/detector/" + detectorId + "/filter";
        for (int i = 0; i < 100; i++) {
            createFilter(auth, detectorId, String.format("filter-%03d", i));
        }

        given().contentType("application/json").header("Authorization", auth)
                .body(filterBody("filter-100"))
                .when().post(path)
                .then().statusCode(400)
                .body("__type", equalTo("BadRequestException"));

        String token = given().header("Authorization", auth)
                .when().get(path)
                .then().statusCode(200)
                .body("filterNames", hasSize(50))
                .extract().path("nextToken");
        assertNotNull(token);
        String last = given().header("Authorization", auth).queryParam("nextToken", token)
                .when().get(path)
                .then().statusCode(200)
                .body("filterNames", hasSize(50))
                .extract().path("nextToken");
        assertNull(last);
    }

    @Test
    void tagsOnAFilterUseTheSharedTagRoutes() {
        String account = "000000000411";
        String auth = auth(account);
        String detectorId = createDetector(auth);
        createFilter(auth, detectorId, "tagged");
        String arn = "arn:aws:guardduty:" + REGION + ":" + account + ":detector/" + detectorId + "/filter/tagged";

        given().urlEncodingEnabled(false).contentType("application/json").header("Authorization", auth)
                .body("{\"tags\":{\"a\":\"1\",\"b\":\"2\"}}")
                .when().post(tagsPath(arn))
                .then().statusCode(204);
        given().urlEncodingEnabled(false).header("Authorization", auth)
                .when().delete(tagsPath(arn) + "?tagKeys=a")
                .then().statusCode(204);

        given().urlEncodingEnabled(false).header("Authorization", auth)
                .when().get(tagsPath(arn))
                .then().statusCode(200)
                .body("tags.b", equalTo("2"))
                .body("tags.a", nullValue());
        given().header("Authorization", auth)
                .when().get("/detector/" + detectorId + "/filter/tagged")
                .then().statusCode(200)
                .body("tags.b", equalTo("2"));
    }

    @Test
    void deletingTheDetectorDeletesItsFilters() {
        String account = "000000000412";
        String auth = auth(account);
        String detectorId = createDetector(auth);
        createFilter(auth, detectorId, "goes-away");
        String arn = "arn:aws:guardduty:" + REGION + ":" + account + ":detector/" + detectorId + "/filter/goes-away";

        given().header("Authorization", auth)
                .when().delete("/detector/" + detectorId)
                .then().statusCode(200);

        given().urlEncodingEnabled(false).header("Authorization", auth)
                .when().get(tagsPath(arn))
                .then().statusCode(400)
                .body("__type", equalTo("BadRequestException"))
                .body("message", equalTo(NOT_FOUND));
    }

    private static String createDetector(String auth) {
        return given().contentType("application/json").header("Authorization", auth)
                .body("{\"enable\":true}")
                .when().post("/detector")
                .then().statusCode(200)
                .extract().path("detectorId");
    }

    private static void createFilter(String auth, String detectorId, String name) {
        given().contentType("application/json").header("Authorization", auth)
                .body(filterBody(name))
                .when().post("/detector/" + detectorId + "/filter")
                .then().statusCode(200)
                .body("name", equalTo(name));
    }

    private static String filterBody(String name) {
        return "{\"name\":\"" + name + "\",\"findingCriteria\":" + CRITERIA + "}";
    }

    private static String auth(String accountId) {
        return "AWS4-HMAC-SHA256 Credential=" + accountId + "/20261221/" + REGION + "/guardduty/aws4_request";
    }

    /** The modeled {@code /tags/{ResourceArn}}, the ARN encoded as one path segment as an SDK sends it. */
    private static String tagsPath(String arn) {
        return "/tags/" + URLEncoder.encode(arn, StandardCharsets.UTF_8);
    }
}
