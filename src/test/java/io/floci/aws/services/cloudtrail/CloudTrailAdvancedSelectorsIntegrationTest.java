package io.floci.aws.services.cloudtrail;

import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.JsonNode;

import java.io.ByteArrayInputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.zip.GZIPInputStream;

import static io.floci.aws.testing.CloudTrailRequests.invokeCloudTrail;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end coverage for AdvancedEventSelectors: the trail's S3 data-event capture decision
 * must be driven by the advanced selector, not the basic one, once advanced selectors are set.
 * This is the reproduction case for the CloudTrail circular-logging cost problem: excluding the
 * trail's own destination bucket via {@code resources.ARN notStartsWith} stops the trail from
 * recording its own delivery writes.
 *
 * <p>Delivery is driven explicitly through {@link CloudTrailLogWriter#flushNow()} rather than by
 * the background flush, which the configured {@code cloudtrail.flush-interval-seconds} of an hour
 * keeps out of the way. Every bucket and trail name here carries a random suffix and the
 * assertions match on those names, so the class does not need an application of its own.
 */
@QuarkusTest
class CloudTrailAdvancedSelectorsIntegrationTest {

    @Inject
    CloudTrailLogWriter writer;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void advancedSelectorsExcludeLogBucketButCaptureOthers() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logBucket = "log-bucket-" + suffix;
        String otherBucket = "other-bucket-" + suffix;
        String destBucket = "audit-dest-" + suffix;
        String trailName = "adv-" + suffix;

        createBucket(logBucket);
        createBucket(otherBucket);
        createBucket(destBucket);

        createTrail(trailName, destBucket);

        String putAdvanced = String.format("""
                {"TrailName":"%s","AdvancedEventSelectors":[
                  {"Name":"exclude-log-bucket","FieldSelectors":[
                    {"Field":"eventCategory","Equals":["Data"]},
                    {"Field":"resources.type","Equals":["AWS::S3::Object"]},
                    {"Field":"resources.ARN","NotStartsWith":["arn:aws:s3:::%s/"]}
                  ]}
                ]}
                """, trailName, logBucket);
        invokeCloudTrail("PutEventSelectors", putAdvanced)
                .then().statusCode(200)
                .body(containsString("AdvancedEventSelectors"));

        invokeCloudTrail("StartLogging", String.format("{\"Name\":\"%s\"}", trailName))
                .then().statusCode(200);

        putObject(logBucket, "some-key", "excluded");
        putObject(otherBucket, "key", "captured");

        writer.flushNow();

        String listingXml = given()
                .when().get("/" + destBucket + "?list-type=2")
                .then().statusCode(200)
                .extract().asString();

        assertTrue(listingXml.contains(".json.gz"),
                "Expected a delivered log file for the captured (other-bucket) event:\n" + listingXml);

        String logKey = extractFirstKey(listingXml);
        byte[] gz = given().when().get("/" + destBucket + "/" + logKey)
                .then().statusCode(200).extract().asByteArray();
        String json = gunzip(gz);

        assertTrue(json.contains(otherBucket), "Expected other-bucket event to be captured:\n" + json);
        assertFalse(json.contains(logBucket), "Expected log-bucket event to be excluded:\n" + json);
    }

    @Test
    void objectSelectorOnABucketCapturesItsListingsAndBucketWideCalls() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "listed-" + suffix;
        String otherBucket = "unlisted-" + suffix;
        String destBucket = "listing-dest-" + suffix;
        String trailName = "listing-" + suffix;
        createBucket(bucket);
        createBucket(otherBucket);
        createBucket(destBucket);
        invokeCloudTrail("CreateTrail", String.format("""
                {"Name":"%s","S3BucketName":"%s"}
                """, trailName, destBucket))
                .then().statusCode(200);
        // The CloudTrail User Guide's selector for "all data events for all Amazon S3 objects in a specific
        // S3 bucket", whose AWS::S3::Object events include ListObjects, ListObjectVersions, HeadBucket and
        // DeleteObjects.
        invokeCloudTrail("PutEventSelectors", String.format("""
                {"TrailName":"%s","AdvancedEventSelectors":[
                  {"Name":"S3EventSelector","FieldSelectors":[
                    {"Field":"eventCategory","Equals":["Data"]},
                    {"Field":"resources.type","Equals":["AWS::S3::Object"]},
                    {"Field":"resources.ARN","StartsWith":["arn:aws:s3:::%s/"]}
                  ]}
                ]}
                """, trailName, bucket))
                .then().statusCode(200);
        invokeCloudTrail("StartLogging", String.format("{\"Name\":\"%s\"}", trailName))
                .then().statusCode(200);

        putObject(bucket, "data/a.txt", "a");
        given().when().get("/" + bucket + "?list-type=2&prefix=data/").then().statusCode(200);
        given().when().get("/" + bucket + "?versions").then().statusCode(200);
        given().when().head("/" + bucket).then().statusCode(200);
        given().body("<Delete><Quiet>true</Quiet><Object><Key>data/a.txt</Key></Object></Delete>")
                .when().post("/" + bucket + "?delete").then().statusCode(200);
        given().when().get("/" + otherBucket + "?list-type=2").then().statusCode(200);

        writer.flushNow();
        List<String> names = new ArrayList<>();
        for (JsonNode record : CloudTrailLogFiles.records(destBucket)) {
            String recordBucket = record.path("requestParameters").path("bucketName").asString();
            if (bucket.equals(recordBucket) || otherBucket.equals(recordBucket)) {
                names.add(recordBucket.equals(bucket) ? record.path("eventName").asString() : "other");
            }
        }
        assertThat(names, contains("PutObject", "ListObjects", "ListObjectVersions", "HeadBucket", "DeleteObjects",
                "DeleteObject"));
    }

    @Test
    void basicSelectorsStillCaptureAllS3DataEvents() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String sourceBucket = "basic-source-" + suffix;
        String destBucket = "basic-dest-" + suffix;
        String trailName = "basic-" + suffix;

        createBucket(sourceBucket);
        createBucket(destBucket);

        createTrail(trailName, destBucket);

        String putBasic = String.format("""
                {"TrailName":"%s","EventSelectors":[
                  {"ReadWriteType":"All","DataResources":[
                    {"Type":"AWS::S3::Object","Values":["arn:aws:s3:::%s/"]}
                  ]}
                ]}
                """, trailName, sourceBucket);
        invokeCloudTrail("PutEventSelectors", putBasic)
                .then().statusCode(200)
                .body(containsString("EventSelectors"));

        invokeCloudTrail("StartLogging", String.format("{\"Name\":\"%s\"}", trailName))
                .then().statusCode(200);

        putObject(sourceBucket, "hello.txt", "hello");
        writer.flushNow();

        String listingXml = given()
                .when().get("/" + destBucket + "?list-type=2")
                .then().statusCode(200)
                .extract().asString();
        assertTrue(listingXml.contains(".json.gz"), "Basic selector should still capture events:\n" + listingXml);
    }

    @Test
    void puttingBothBasicAndAdvancedSelectorsErrors() {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String destBucket = "both-dest-" + suffix;
        String trailName = "both-" + suffix;

        createBucket(destBucket);
        createTrail(trailName, destBucket);

        String putBoth = String.format("""
                {"TrailName":"%s",
                 "EventSelectors":[{"ReadWriteType":"All"}],
                 "AdvancedEventSelectors":[{"Name":"x","FieldSelectors":[
                    {"Field":"eventCategory","Equals":["Data"]}]}]}
                """, trailName);
        invokeCloudTrail("PutEventSelectors", putBoth)
                .then().statusCode(400)
                .body(containsString("InvalidEventSelectorsException"));
    }

    // --- Helpers ---

    private void createTrail(String trailName, String destBucket) {
        invokeCloudTrail("CreateTrail", String.format("""
                {"Name":"%s","S3BucketName":"%s"}
                """, trailName, destBucket))
                .then().statusCode(200);
        // A logging trail outlives the class on the shared emulator: one selecting every bucket's
        // objects would deliver every later class's S3 data events to EventBridge.
        cleanup.register(() -> invokeCloudTrail("DeleteTrail", String.format("{\"Name\":\"%s\"}", trailName))
                .then().statusCode(200));
    }

    private static void createBucket(String name) {
        given().when().put("/" + name).then().statusCode(200);
    }

    private static void putObject(String bucket, String key, String body) {
        given().body(body)
                .when().put("/" + bucket + "/" + key)
                .then().statusCode(200);
    }

    private static String extractFirstKey(String xml) {
        int open = xml.indexOf("<Key>");
        if (open < 0) return null;
        int close = xml.indexOf("</Key>", open);
        return xml.substring(open + 5, close);
    }

    private static String gunzip(byte[] gz) throws Exception {
        try (GZIPInputStream gzin = new GZIPInputStream(new ByteArrayInputStream(gz))) {
            return new String(gzin.readAllBytes());
        }
    }
}
