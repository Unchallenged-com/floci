package io.floci.aws.services.cloudtrail;

import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.floci.aws.testutil.S3RequestSigner;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.ByteArrayInputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.zip.GZIPInputStream;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Reproduces issue 0034: a trail whose blanket S3 data-event selector matches
 * its own destination bucket must see its own log deliveries as PutObject
 * data events (the circular-logging bug PR #1194 / upstream issue #1192
 * describe). {@link CloudTrailLogWriter} writes deliveries via a direct
 * {@code S3Service} call, which must still be visible to CloudTrail's own
 * data-event capture, not just API-driven writes.
 */
@QuarkusTest
class CloudTrailSelfDeliveryTest {

    private static final String CT_TARGET = "CloudTrail_20131101.";
    private static final String JSON11 = "application/x-amz-json-1.1";

    @Inject
    CloudTrailLogWriter writer;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void trailWithBlanketSelectorCapturesItsOwnLogDeliveryAsDataEvent() throws Exception {
        List<JsonNode> selfDeliveries = selfDeliveryPutRecords("us-east-1", "arn:aws:s3:::");

        assertFalse(selfDeliveries.isEmpty(),
                "Expected a PutObject record for the trail's own CloudTrail log delivery "
                        + "(self-referential / circular-logging reproduction) but found none");

        // Floci writes it, not an unauthenticated request.
        for (JsonNode record : selfDeliveries) {
            assertNotEquals("anonymous", record.path("userIdentity").path("accountId").asString(), record.toString());
            assertNotEquals("ANONYMOUS_PRINCIPAL", record.path("userIdentity").path("accountId").asString(),
                    record.toString());
        }
    }

    /**
     * CloudTrail writes its log files itself, so the record of the write names the service, as records of the calls
     * CloudTrail makes to S3 name it: {@code {"type": "AWSService", "invokedBy": "cloudtrail.amazonaws.com"}}, with
     * the service as source address and user agent, and a {@code sharedEventID}.
     */
    @Test
    void selfDeliveryIsRecordedAsTheCloudTrailService() throws Exception {
        List<JsonNode> selfDeliveries = selfDeliveryPutRecords("us-east-1", "arn:aws:s3:::");

        assertFalse(selfDeliveries.isEmpty(), "no self-delivery record");
        for (JsonNode record : selfDeliveries) {
            JsonNode identity = record.path("userIdentity");
            assertEquals("AWSService", identity.path("type").asString(), record.toString());
            assertEquals("cloudtrail.amazonaws.com", identity.path("invokedBy").asString(), record.toString());
            assertEquals(2, identity.size(), record.toString());
            assertEquals("cloudtrail.amazonaws.com", record.path("sourceIPAddress").asString(), record.toString());
            assertEquals("cloudtrail.amazonaws.com", record.path("userAgent").asString(), record.toString());
            assertTrue(record.hasNonNull("sharedEventID"), record.toString());
            assertEquals("SigV4", record.path("additionalEventData").path("SignatureVersion").asString(),
                    record.toString());
            assertEquals("AuthHeader", record.path("additionalEventData").path("AuthenticationMethod").asString(),
                    record.toString());
        }
    }

    /**
     * "When you set RecursiveLogging to false on a trail, CloudTrail suppresses recursive delivery events. CloudTrail
     * filters out events where userIdentity.invokedBy is cloudtrail.amazonaws.com and the eventSource and eventName
     * match": {@code s3.amazonaws.com} and {@code PutObject}. The trail's other events are delivered as before.
     */
    @Test
    void aTrailWithoutRecursiveLoggingRecordsNoneOfItsOwnDeliveries() throws Exception {
        List<JsonNode> records = trailRecords("us-east-1", "arn:aws:s3:::", ",\"RecursiveLogging\":false");

        assertTrue(records.stream().anyMatch(record -> "PutObject".equals(record.path("eventName").asString())
                && "seed.txt".equals(record.path("requestParameters").path("key").asString())), records.toString());
        assertTrue(selfDeliveries(records).isEmpty(), selfDeliveries(records).toString());
    }

    /** "By default, RecursiveLogging is set to true on all trails"; CreateTrail and UpdateTrail set it. */
    @Test
    void recursiveLoggingIsReturnedAndUpdated() {
        String name = "recursive-" + UUID.randomUUID().toString().substring(0, 8);
        S3RequestSigner s3 = S3RequestSigner.signedAs("test", "test").inRegion("us-east-1");
        createBucket(name, "us-east-1", s3);
        cleanup.register(() -> deleteBucketAndObjects(name, s3));
        assertEquals(true, invokeCloudTrail("us-east-1", "CreateTrail",
                String.format("{\"Name\":\"%s\",\"S3BucketName\":\"%s\"}", name, name))
                .then().statusCode(200).extract().jsonPath().get("RecursiveLogging"));
        cleanup.register(() -> invokeCloudTrail("us-east-1", "DeleteTrail",
                String.format("{\"Name\":\"%s\"}", name)).then().statusCode(200));
        assertEquals(true, invokeCloudTrail("us-east-1", "GetTrail", String.format("{\"Name\":\"%s\"}", name))
                .then().statusCode(200).extract().jsonPath().get("Trail.RecursiveLogging"));

        assertEquals(false, invokeCloudTrail("us-east-1", "UpdateTrail",
                String.format("{\"Name\":\"%s\",\"RecursiveLogging\":false}", name))
                .then().statusCode(200).extract().jsonPath().get("RecursiveLogging"));
        assertEquals(false, invokeCloudTrail("us-east-1", "DescribeTrails",
                String.format("{\"trailNameList\":[\"%s\"]}", name))
                .then().statusCode(200).extract().jsonPath().get("trailList[0].RecursiveLogging"));
        // An update that does not name the setting leaves it as it is.
        assertEquals(false, invokeCloudTrail("us-east-1", "UpdateTrail",
                String.format("{\"Name\":\"%s\",\"S3KeyPrefix\":\"p\"}", name))
                .then().statusCode(200).extract().jsonPath().get("RecursiveLogging"));
    }

    /**
     * The log writer emits its own deliveries from the flush thread, outside any request, so the
     * record's hosts and ARNs must come from the event's region: a China trail's delivery names a
     * China host and ARN, not the deployment default's.
     */
    @Test
    void selfDeliveryRecordNamesTheEventRegionsHostAndPartition() throws Exception {
        List<JsonNode> selfDeliveries = selfDeliveryPutRecords("cn-north-1", "arn:aws-cn:s3:::");

        assertFalse(selfDeliveries.isEmpty(), "no self-delivery record in cn-north-1");
        for (JsonNode record : selfDeliveries) {
            assertEquals("cn-north-1", record.path("awsRegion").asString());
            String bucket = record.path("requestParameters").path("bucketName").asString();
            assertEquals(bucket + ".s3.amazonaws.com.cn", record.path("requestParameters").path("Host").asString());
            assertEquals(bucket + ".s3.amazonaws.com.cn",
                    record.path("tlsDetails").path("clientProvidedHostHeader").asString());
            for (JsonNode resource : record.path("resources")) {
                assertTrue(resource.path("ARN").asString().startsWith("arn:aws-cn:s3:::" + bucket),
                        "resource ARN: " + resource);
            }
        }
    }

    /**
     * Creates a trail in {@code region} whose blanket S3 data-event selector matches its own
     * destination bucket (the pathological "before" config, uc-build-loop: s3DataEvents true, no
     * exclusions), flushes twice, and returns the PutObject records that describe the trail's own
     * log-file writes. Delivery #1 writes a log file into the bucket; under the fix that write is
     * itself a matching PutObject, so delivery #2 carries a record of it.
     */
    private List<JsonNode> selfDeliveryPutRecords(String region, String selectorArnPrefix) throws Exception {
        return selfDeliveries(trailRecords(region, selectorArnPrefix, ""));
    }

    /** The trail's own log-file writes among {@code records}. */
    private static List<JsonNode> selfDeliveries(List<JsonNode> records) {
        List<JsonNode> selfDeliveries = new ArrayList<>();
        for (JsonNode record : records) {
            String recKey = record.path("requestParameters").path("key").asString("");
            if ("PutObject".equals(record.path("eventName").asString()) && recKey.contains("/CloudTrail/")) {
                selfDeliveries.add(record);
            }
        }
        return selfDeliveries;
    }

    /**
     * The records of the bucket's objects the trail {@link #selfDeliveryPutRecords} describes delivers, created with
     * {@code createTrailMembers} added to its CreateTrail request.
     */
    private List<JsonNode> trailRecords(String region, String selectorArnPrefix, String createTrailMembers)
            throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "loop-logs-" + suffix;
        String trailName = "loop-trail-" + suffix;
        S3RequestSigner s3 = S3RequestSigner.signedAs("test", "test").inRegion(region);

        createBucket(bucket, region, s3);
        // Runs last: the emulator is shared, and a leftover bucket shows up in every later
        // cross-region listing (ResourceExplorer scans all resources).
        cleanup.register(() -> deleteBucketAndObjects(bucket, s3));

        invokeCloudTrail(region, "CreateTrail", String.format("""
                {"Name":"%s","S3BucketName":"%s"%s}
                """, trailName, bucket, createTrailMembers))
            .then().statusCode(200);
        // Runs first, so the writer stops delivering into the bucket before it is emptied.
        cleanup.register(() -> invokeCloudTrail(region, "DeleteTrail",
                String.format("{\"Name\":\"%s\"}", trailName)).then().statusCode(200));

        invokeCloudTrail(region, "PutEventSelectors", String.format("""
                {
                  "TrailName": "%s",
                  "EventSelectors": [
                    {
                      "ReadWriteType": "All",
                      "IncludeManagementEvents": false,
                      "DataResources": [
                        {"Type": "AWS::S3::Object", "Values": ["%s"]}
                      ]
                    }
                  ]
                }
                """, trailName, selectorArnPrefix))
            .then().statusCode(200);

        invokeCloudTrail(region, "StartLogging",
                String.format("{\"Name\":\"%s\"}", trailName))
            .then().statusCode(200);

        // Seed one real data event so the first flush has something to deliver.
        putObject(bucket, "seed.txt", "seed", s3);

        writer.flushNow();
        writer.flushNow();

        ObjectMapper mapper = JacksonConfig.jsonMapper();
        List<JsonNode> records = new ArrayList<>();
        for (String key : listKeys(bucket, s3)) {
            if (!key.contains("/CloudTrail/") || !key.endsWith(".json.gz")) {
                continue;
            }
            byte[] gz = given().filter(s3).when().get("/" + bucket + "/" + key)
                    .then().statusCode(200).extract().asByteArray();
            byte[] json;
            try (GZIPInputStream gzin = new GZIPInputStream(new ByteArrayInputStream(gz))) {
                json = gzin.readAllBytes();
            }
            for (JsonNode record : mapper.readTree(json).get("Records")) {
                if (bucket.equals(record.path("requestParameters").path("bucketName").asString(null))) {
                    records.add(record);
                }
            }
        }
        return records;
    }

    // --- Helpers ---

    private static Response invokeCloudTrail(String region, String action, String body) {
        return given()
            .header("X-Amz-Target", CT_TARGET + action)
            .header("Authorization", "AWS4-HMAC-SHA256 Credential=test/20260101/" + region
                    + "/cloudtrail/aws4_request, SignedHeaders=host, Signature=abc")
            .contentType(JSON11)
            .body(body)
        .when().post("/");
    }

    /** A regional endpoint other than us-east-1 requires a LocationConstraint naming its region, as on AWS. */
    private static void createBucket(String name, String region, S3RequestSigner signer) {
        RequestSpecification request = given().filter(signer);
        if (!"us-east-1".equals(region)) {
            request = request.contentType("application/xml").body("<CreateBucketConfiguration><LocationConstraint>"
                    + region + "</LocationConstraint></CreateBucketConfiguration>");
        }
        request.when().put("/" + name).then().statusCode(200);
    }

    private static void putObject(String bucket, String key, String body, S3RequestSigner signer) {
        given().filter(signer).body(body)
            .when().put("/" + bucket + "/" + key)
            .then().statusCode(200);
    }

    private static void deleteBucketAndObjects(String bucket, S3RequestSigner signer) {
        for (String key : listKeys(bucket, signer)) {
            given().filter(signer).when().delete("/" + bucket + "/" + key).then().statusCode(204);
        }
        given().filter(signer).when().delete("/" + bucket).then().statusCode(204);
    }

    private static List<String> listKeys(String bucket, S3RequestSigner signer) {
        String xml = given().filter(signer).when().get("/" + bucket + "?list-type=2")
                .then().statusCode(200).extract().asString();
        List<String> keys = new ArrayList<>();
        int from = 0;
        while (true) {
            int open = xml.indexOf("<Key>", from);
            if (open < 0) break;
            int close = xml.indexOf("</Key>", open);
            keys.add(xml.substring(open + 5, close));
            from = close + 6;
        }
        return keys;
    }

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }
}
