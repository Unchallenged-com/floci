package io.floci.aws.services.guardduty;

import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/** Trusted IP lists (IPSets) and threat lists (ThreatIntelSets) of a detector, over restJson1. */
@QuarkusTest
class GuardDutyIpSetIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String NOT_FOUND = "The request is rejected since no such resource found.";

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void ipSetLifecycle() {
        String auth = auth("000000000301");
        String detectorId = createDetector(auth);
        String path = "/detector/" + detectorId + "/ipset";

        String ipSetId = given().contentType("application/json").header("Authorization", auth)
                .body("""
                        {"name":"office ranges_1","format":"TXT","location":"s3://lists/trusted.txt",
                         "activate":true,"expectedBucketOwner":"000000000301","tags":{"env":"test"}}
                        """)
                .when().post(path)
                .then().statusCode(200)
                .body("ipSetId", notNullValue())
                .extract().path("ipSetId");

        given().header("Authorization", auth)
                .when().get(path + "/" + ipSetId)
                .then().statusCode(200)
                .body("name", equalTo("office ranges_1"))
                .body("format", equalTo("TXT"))
                .body("location", equalTo("s3://lists/trusted.txt"))
                .body("status", equalTo("ACTIVE"))
                .body("expectedBucketOwner", equalTo("000000000301"))
                .body("tags.env", equalTo("test"));

        given().header("Authorization", auth)
                .when().get(path)
                .then().statusCode(200)
                .body("ipSetIds", equalTo(List.of(ipSetId)))
                .body("nextToken", nullValue());

        given().contentType("application/json").header("Authorization", auth)
                .body("{\"name\":\"renamed\",\"location\":\"s3://lists/other.txt\",\"activate\":false}")
                .when().post(path + "/" + ipSetId)
                .then().statusCode(200);

        given().header("Authorization", auth)
                .when().get(path + "/" + ipSetId)
                .then().statusCode(200)
                .body("name", equalTo("renamed"))
                .body("format", equalTo("TXT"))
                .body("location", equalTo("s3://lists/other.txt"))
                .body("status", equalTo("INACTIVE"))
                .body("tags.env", equalTo("test"));

        given().header("Authorization", auth)
                .when().delete(path + "/" + ipSetId)
                .then().statusCode(200);

        given().header("Authorization", auth)
                .when().get(path + "/" + ipSetId)
                .then().statusCode(200)
                .body("status", equalTo("DELETED"));
        given().header("Authorization", auth)
                .when().get(path)
                .then().statusCode(200)
                .body("ipSetIds", hasSize(0));
        given().header("Authorization", auth)
                .when().delete(path + "/" + ipSetId)
                .then().statusCode(400)
                .body("__type", equalTo("BadRequestException"))
                .body("message", equalTo(NOT_FOUND));
    }

    @Test
    void expectedBucketOwnerIsLeftOutWhenNeverGiven() {
        String auth = auth("000000000302");
        String detectorId = createDetector(auth);
        String ipSetId = createIpSet(auth, detectorId, "plain");

        given().header("Authorization", auth)
                .when().get("/detector/" + detectorId + "/ipset/" + ipSetId)
                .then().statusCode(200)
                .body("expectedBucketOwner", nullValue())
                .body("status", equalTo("ACTIVE"));
    }

    @Test
    void anAccountHasOneTrustedIpListPerRegion() {
        String auth = auth("000000000303");
        String detectorId = createDetector(auth);
        String first = createIpSet(auth, detectorId, "first");

        given().contentType("application/json").header("Authorization", auth)
                .body(ipSetBody("second"))
                .when().post("/detector/" + detectorId + "/ipset")
                .then().statusCode(400)
                .body("__type", equalTo("BadRequestException"));

        given().header("Authorization", auth)
                .when().delete("/detector/" + detectorId + "/ipset/" + first)
                .then().statusCode(200);
        createIpSet(auth, detectorId, "second");
    }

    @Test
    void aRepeatedClientTokenReturnsTheSameIpSet() {
        String auth = auth("000000000304");
        String detectorId = createDetector(auth);
        String body = """
                {"name":"tokened","format":"TXT","location":"s3://lists/t.txt","activate":true,"clientToken":"tok-1"}
                """;
        String first = given().contentType("application/json").header("Authorization", auth).body(body)
                .when().post("/detector/" + detectorId + "/ipset")
                .then().statusCode(200).extract().path("ipSetId");
        String second = given().contentType("application/json").header("Authorization", auth).body(body)
                .when().post("/detector/" + detectorId + "/ipset")
                .then().statusCode(200).extract().path("ipSetId");

        assertEquals(first, second);
    }

    @Test
    void invalidIpSetRequestsAreBadRequests() {
        String auth = auth("000000000305");
        String path = "/detector/" + createDetector(auth) + "/ipset";

        for (String body : List.of(
                "{\"name\":\"n\",\"format\":\"CSV\",\"location\":\"s3://b/k\",\"activate\":true}",
                "{\"name\":\"bad/name\",\"format\":\"TXT\",\"location\":\"s3://b/k\",\"activate\":true}",
                "{\"name\":\"n\",\"format\":\"TXT\",\"location\":\"s3://b/k\"}",
                "{\"name\":\"n\",\"format\":\"TXT\",\"activate\":true}",
                "{\"name\":\"n\",\"format\":\"TXT\",\"location\":\"s3://b/k\",\"activate\":true,"
                        + "\"expectedBucketOwner\":\"123\"}",
                "{\"name\":\"n\",\"format\":\"TXT\",\"location\":\"s3://b/k\",\"activate\":true,"
                        + "\"tags\":{\"aws:reserved\":\"x\"}}")) {
            given().contentType("application/json").header("Authorization", auth).body(body)
                    .when().post(path)
                    .then().statusCode(400)
                    .body("__type", equalTo("BadRequestException"));
        }
        given().header("Authorization", auth)
                .when().get(path)
                .then().statusCode(200)
                .body("ipSetIds", hasSize(0));
    }

    @Test
    void aRejectedUpdateChangesNothing() {
        String auth = auth("000000000306");
        String detectorId = createDetector(auth);
        String ipSetId = createIpSet(auth, detectorId, "kept");

        given().contentType("application/json").header("Authorization", auth)
                .body("{\"activate\":false,\"name\":\"bad/name\"}")
                .when().post("/detector/" + detectorId + "/ipset/" + ipSetId)
                .then().statusCode(400)
                .body("__type", equalTo("BadRequestException"));

        given().header("Authorization", auth)
                .when().get("/detector/" + detectorId + "/ipset/" + ipSetId)
                .then().statusCode(200)
                .body("name", equalTo("kept"))
                .body("status", equalTo("ACTIVE"));
    }

    @Test
    void anUnknownIpSetOrDetectorIsABadRequest() {
        String auth = auth("000000000307");
        String detectorId = createDetector(auth);

        given().header("Authorization", auth)
                .when().get("/detector/" + detectorId + "/ipset/0123456789abcdef0123456789abcdef")
                .then().statusCode(400)
                .body("__type", equalTo("BadRequestException"))
                .body("message", equalTo(NOT_FOUND));
        given().contentType("application/json").header("Authorization", auth)
                .body("{\"activate\":false}")
                .when().post("/detector/" + detectorId + "/ipset/0123456789abcdef0123456789abcdef")
                .then().statusCode(400)
                .body("message", equalTo(NOT_FOUND));
        given().contentType("application/json").header("Authorization", auth)
                .body(ipSetBody("orphan"))
                .when().post("/detector/0123456789abcdef0123456789abcdef/ipset")
                .then().statusCode(400)
                .body("message", equalTo(GuardDutyService.DETECTOR_NOT_FOUND_MESSAGE));
    }

    @Test
    void anotherAccountCannotReachAnIpSet() {
        String owner = auth("000000000308");
        String detectorId = createDetector(owner);
        String ipSetId = createIpSet(owner, detectorId, "private");

        given().header("Authorization", auth("000000000309"))
                .when().get("/detector/" + detectorId + "/ipset/" + ipSetId)
                .then().statusCode(400)
                .body("message", equalTo(GuardDutyService.DETECTOR_NOT_FOUND_MESSAGE));
    }

    @Test
    void tagsOnAnIpSetUseTheSharedTagRoutes() {
        String account = "000000000310";
        String auth = auth(account);
        String detectorId = createDetector(auth);
        String ipSetId = createIpSet(auth, detectorId, "tagged");
        String arn = "arn:aws:guardduty:" + REGION + ":" + account + ":detector/" + detectorId + "/ipset/" + ipSetId;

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
                .when().get("/detector/" + detectorId + "/ipset/" + ipSetId)
                .then().statusCode(200)
                .body("tags.b", equalTo("2"));
    }

    @Test
    void threatIntelSetLifecycle() {
        String account = "000000000311";
        String auth = auth(account);
        String detectorId = createDetector(auth);
        String path = "/detector/" + detectorId + "/threatintelset";

        String id = given().contentType("application/json").header("Authorization", auth)
                .body("""
                        {"name":"Known bad (feed)","format":"STIX","location":"s3://lists/bad.xml",
                         "activate":false,"tags":{"source":"feed"}}
                        """)
                .when().post(path)
                .then().statusCode(200)
                .body("threatIntelSetId", notNullValue())
                .extract().path("threatIntelSetId");

        given().header("Authorization", auth)
                .when().get(path + "/" + id)
                .then().statusCode(200)
                .body("name", equalTo("Known bad (feed)"))
                .body("format", equalTo("STIX"))
                .body("location", equalTo("s3://lists/bad.xml"))
                .body("status", equalTo("INACTIVE"))
                .body("tags.source", equalTo("feed"));

        given().contentType("application/json").header("Authorization", auth)
                .body("{\"activate\":true}")
                .when().post(path + "/" + id)
                .then().statusCode(200);
        given().header("Authorization", auth)
                .when().get(path + "/" + id)
                .then().statusCode(200)
                .body("status", equalTo("ACTIVE"));

        String arn = "arn:aws:guardduty:" + REGION + ":" + account + ":detector/" + detectorId
                + "/threatintelset/" + id;
        given().urlEncodingEnabled(false).header("Authorization", auth)
                .when().get(tagsPath(arn))
                .then().statusCode(200)
                .body("tags.source", equalTo("feed"));

        given().header("Authorization", auth)
                .when().get(path)
                .then().statusCode(200)
                .body("threatIntelSetIds", equalTo(List.of(id)));
        given().header("Authorization", auth)
                .when().delete(path + "/" + id)
                .then().statusCode(200);
        given().header("Authorization", auth)
                .when().get(path + "/" + id)
                .then().statusCode(200)
                .body("status", equalTo("DELETED"));
        given().header("Authorization", auth)
                .when().get(path)
                .then().statusCode(200)
                .body("threatIntelSetIds", hasSize(0));
    }

    @Test
    void anAccountHasSixThreatListsPerRegionListedInPages() {
        String auth = auth("000000000312");
        String detectorId = createDetector(auth);
        String path = "/detector/" + detectorId + "/threatintelset";
        for (int i = 0; i < 6; i++) {
            given().contentType("application/json").header("Authorization", auth)
                    .body(ipSetBody("threats-" + i))
                    .when().post(path)
                    .then().statusCode(200);
        }

        given().contentType("application/json").header("Authorization", auth)
                .body(ipSetBody("threats-6"))
                .when().post(path)
                .then().statusCode(400)
                .body("__type", equalTo("BadRequestException"));

        String token = given().header("Authorization", auth).queryParam("maxResults", 4)
                .when().get(path)
                .then().statusCode(200)
                .body("threatIntelSetIds", hasSize(4))
                .extract().path("nextToken");
        assertNotNull(token);
        String last = given().header("Authorization", auth)
                .queryParam("maxResults", 4).queryParam("nextToken", token)
                .when().get(path)
                .then().statusCode(200)
                .body("threatIntelSetIds", hasSize(2))
                .extract().path("nextToken");
        assertNull(last);
    }

    @Test
    void ipSetsAndThreatIntelSetsAreSeparateLists() {
        String auth = auth("000000000313");
        String detectorId = createDetector(auth);
        String ipSetId = createIpSet(auth, detectorId, "trusted");

        given().header("Authorization", auth)
                .when().get("/detector/" + detectorId + "/threatintelset/" + ipSetId)
                .then().statusCode(400)
                .body("message", equalTo(NOT_FOUND));
        given().header("Authorization", auth)
                .when().get("/detector/" + detectorId + "/threatintelset")
                .then().statusCode(200)
                .body("threatIntelSetIds", hasSize(0));
    }

    private static String createDetector(String auth) {
        return given().contentType("application/json").header("Authorization", auth)
                .body("{\"enable\":true}")
                .when().post("/detector")
                .then().statusCode(200)
                .extract().path("detectorId");
    }

    private static String createIpSet(String auth, String detectorId, String name) {
        return given().contentType("application/json").header("Authorization", auth)
                .body(ipSetBody(name))
                .when().post("/detector/" + detectorId + "/ipset")
                .then().statusCode(200)
                .extract().path("ipSetId");
    }

    private static String ipSetBody(String name) {
        return "{\"name\":\"" + name + "\",\"format\":\"TXT\",\"location\":\"s3://lists/" + name
                + ".txt\",\"activate\":true}";
    }

    private static String auth(String accountId) {
        return "AWS4-HMAC-SHA256 Credential=" + accountId + "/20261221/" + REGION + "/guardduty/aws4_request";
    }

    /** The modeled {@code /tags/{ResourceArn}}, the ARN encoded as one path segment as an SDK sends it. */
    private static String tagsPath(String arn) {
        return "/tags/" + URLEncoder.encode(arn, StandardCharsets.UTF_8);
    }
}
