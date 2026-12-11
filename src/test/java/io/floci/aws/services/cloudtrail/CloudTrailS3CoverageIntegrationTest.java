package io.floci.aws.services.cloudtrail;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.lessThan;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;

/**
 * The S3 operations the S3 User Guide lists as CloudTrail events reach a trail's log files under
 * the names and categories it gives them: bucket-level calls as management events, object-level
 * calls, {@code DeleteObjects}, {@code ListObjectVersions} and {@code HeadBucket} as data events.
 */
@QuarkusTest
class CloudTrailS3CoverageIntegrationTest {


    @Inject
    CloudTrailLogWriter writer;

    @TestHTTPResource("/")
    static URI baseUri;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void bucketConfigurationChangesAreManagementEvents() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-config-" + suffix;
        String logs = startTrail(suffix, bucket);
        given().when().put("/" + bucket).then().statusCode(200);
        given().body("<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
                        + "<Status>Suspended</Status></VersioningConfiguration>")
                .when().put("/" + bucket + "?versioning").then().statusCode(200);
        given().when().get("/" + bucket + "?versioning").then().statusCode(200);
        given().body("<Tagging><TagSet><Tag><Key>owner</Key><Value>it</Value></Tag>"
                        + "<Tag><Key>env</Key><Value>prod</Value></Tag></TagSet></Tagging>")
                .when().put("/" + bucket + "?tagging").then().statusCode(lessThan(300));
        given().body("{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Deny\",\"Principal\":\"*\","
                        + "\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::" + bucket + "/*\"}]}")
                .when().put("/" + bucket + "?policy").then().statusCode(lessThan(300));
        given().when().delete("/" + bucket + "?policy").then().statusCode(lessThan(300));
        given().when().delete("/" + bucket).then().statusCode(204);

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("CreateBucket", "PutBucketVersioning", "GetBucketVersioning",
                "PutBucketTagging", "PutBucketPolicy", "DeleteBucketPolicy", "DeleteBucket"));
        for (JsonNode record : records) {
            assertThat(record.path("eventCategory").asText(), equalTo("Management"));
            assertThat(record.path("managementEvent").asBoolean(), equalTo(true));
            assertThat(record.path("eventSource").asText(), equalTo("s3.amazonaws.com"));
            assertThat(record.path("readOnly").asBoolean(), equalTo(record.path("eventName").asText().startsWith("Get")));
            assertThat(record.path("requestParameters").path("bucketName").asText(), equalTo(bucket));
            assertThat(record.path("responseElements").isNull(), equalTo(true));
        }
        JsonNode versioning = records.get(1).path("requestParameters");
        assertThat(versioning.has("versioning"), equalTo(true));
        assertThat(versioning.path("VersioningConfiguration").path("Status").asText(), equalTo("Suspended"));
        assertThat(versioning.path("VersioningConfiguration").path("xmlns").asText(),
                equalTo("http://s3.amazonaws.com/doc/2006-03-01/"));
        assertThat(records.get(3).path("requestParameters").path("Tagging").path("TagSet").path("Tag").size(),
                equalTo(2));
        JsonNode policy = records.get(4).path("requestParameters");
        assertThat(policy.path("policy").asText(), equalTo(""));
        assertThat(policy.path("bucketPolicy").path("Statement").get(0).path("Effect").asText(), equalTo("Deny"));
        assertThat(records.get(0).has("resources"), equalTo(false));
        assertThat(records.get(1).path("resources").get(0).path("type").asText(), equalTo("AWS::S3::Bucket"));
        assertThat(records.get(1).path("resources").get(0).path("ARN").asText(), equalTo("arn:aws:s3:::" + bucket));
        assertThat(records.get(1).path("additionalEventData").path("bytesTransferredIn").asLong() > 0,
                equalTo(true));
    }

    @Test
    void bucketCallsReachTheEventHistoryWithoutATrail() {
        String account = String.valueOf(ThreadLocalRandom.current().nextLong(100_000_000_000L, 1_000_000_000_000L));
        String bucket = "ct-s3-history-" + UUID.randomUUID().toString().substring(0, 8);
        String s3 = auth(account, "s3");
        given().header("Authorization", s3).when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), s3, bucket));
        given().header("Authorization", s3)
                .body("<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>")
                .when().put("/" + bucket + "?versioning").then().statusCode(200);
        given().header("Authorization", s3).body("x").when().put("/" + bucket + "/a.txt").then().statusCode(200);

        List<JsonNode> events = CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), "LookupEvents",
                        "{\"LookupAttributes\":[{\"AttributeKey\":\"EventSource\","
                                + "\"AttributeValue\":\"s3.amazonaws.com\"}]}")
                .then().statusCode(200).extract().jsonPath().getList("Events.CloudTrailEvent", String.class).stream()
                .map(CloudTrailS3CoverageIntegrationTest::json).toList();
        assertThat(names(events), containsInAnyOrder("CreateBucket", "PutBucketVersioning"));
        JsonNode versioning = events.stream()
                .filter(event -> "PutBucketVersioning".equals(event.path("eventName").asText())).findFirst()
                .orElseThrow().path("requestParameters");
        assertThat(versioning.path("bucketName").asText(), equalTo(bucket));
        assertThat(versioning.path("VersioningConfiguration").path("Status").asText(), equalTo("Suspended"));
    }

    @Test
    void objectLevelCallsBeyondTheBasicOnesAreDataEvents() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-data-" + suffix;
        given().when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        String logs = startTrail(suffix, bucket);
        given().body("a").when().put("/" + bucket + "/a.txt").then().statusCode(200);
        given().body("b").when().put("/" + bucket + "/b.txt").then().statusCode(200);
        String copyEncryption = given().header("x-amz-copy-source", "/" + bucket + "/a.txt")
                .when().put("/" + bucket + "/c.txt").then().statusCode(200)
                .extract().header("x-amz-server-side-encryption");
        given().body("<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag></TagSet></Tagging>")
                .when().put("/" + bucket + "/a.txt?tagging").then().statusCode(200);
        given().when().head("/" + bucket).then().statusCode(200);
        given().when().get("/" + bucket + "?versions").then().statusCode(200);
        String uploadId = given().when().post("/" + bucket + "/big.bin?uploads")
                .then().statusCode(200).extract().xmlPath().getString("InitiateMultipartUploadResult.UploadId");
        String etag = given().body("part").when().put("/" + bucket + "/big.bin?partNumber=1&uploadId=" + uploadId)
                .then().statusCode(200).extract().header("ETag");
        String completeEncryption = given().body("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"
                        + etag + "</ETag></Part></CompleteMultipartUpload>")
                .when().post("/" + bucket + "/big.bin?uploadId=" + uploadId).then().statusCode(200)
                .extract().header("x-amz-server-side-encryption");
        given().body("<Delete><Object><Key>a.txt</Key></Object><Object><Key>b.txt</Key></Object></Delete>")
                .when().post("/" + bucket + "?delete").then().statusCode(200);

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("PutObject", "PutObject", "CopyObject", "PutObjectTagging", "HeadBucket",
                "ListObjectVersions", "CreateMultipartUpload", "UploadPart", "CompleteMultipartUpload",
                "DeleteObjects", "DeleteObject", "DeleteObject"));
        for (JsonNode record : records) {
            assertThat(record.path("eventCategory").asText(), equalTo("Data"));
            assertThat(record.path("managementEvent").asBoolean(), equalTo(false));
        }
        JsonNode batch = records.get(9);
        assertThat(batch.path("requestParameters").has("delete"), equalTo(true));
        assertThat(batch.path("readOnly").asBoolean(), equalTo(false));
        List<String> deleted = records.subList(10, 12).stream()
                .map(record -> record.path("requestParameters").path("key").asText()).toList();
        assertThat(deleted, containsInAnyOrder("a.txt", "b.txt"));
        assertThat(records.get(5).path("readOnly").asBoolean(), equalTo(true));
        assertThat(copyEncryption, not(nullValue()));
        assertThat(records.get(2).path("responseElements").path("x-amz-server-side-encryption").asText(),
                equalTo(copyEncryption));
        assertThat(records.get(8).path("responseElements").path("x-amz-server-side-encryption").asText(),
                equalTo(completeEncryption));
        assertThat(records.get(8).path("requestParameters").path("uploadId").asText(), equalTo(uploadId));
        assertThat(records.get(7).path("requestParameters").path("partNumber").asText(), equalTo("1"));
        assertThat(records.get(4).path("responseElements").isNull(), equalTo(true));
        assertThat(batch.path("responseElements").isNull(), equalTo(true));
    }

    @Test
    void objectLockCallsAreRecordedWithTheRetentionAndLegalHoldTheyLeave() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-lock-" + suffix;
        String logs = startTrail(suffix, bucket);
        given().header("x-amz-bucket-object-lock-enabled", "true")
                .when().put("/" + bucket).then().statusCode(200);
        given().body("x").when().put("/" + bucket + "/held.txt").then().statusCode(200);
        given().body("<LegalHold><Status>ON</Status></LegalHold>")
                .when().put("/" + bucket + "/held.txt?legal-hold").then().statusCode(200);
        given().body("<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2099-01-01T00:00:00Z</RetainUntilDate>"
                        + "</Retention>")
                .when().put("/" + bucket + "/held.txt?retention").then().statusCode(200);
        given().when().get("/" + bucket + "/held.txt?retention").then().statusCode(200);

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("CreateBucket", "PutObject", "PutObjectLockLegalHold",
                "PutObjectLockRetention", "GetObjectLockRetention"));
        JsonNode hold = records.get(2).path("additionalEventData").path("objectRetentionInfo");
        assertThat(hold.path("legalHoldInfo").path("isUnderLegalHold").asBoolean(), equalTo(true));
        assertThat(hold.path("legalHoldInfo").path("lastModifiedTime").isNumber(), equalTo(true));
        assertThat(hold.has("retentionInfo"), equalTo(false));
        JsonNode set = records.get(3);
        assertThat(set.path("requestParameters").has("retention"), equalTo(true));
        JsonNode retention = set.path("additionalEventData").path("objectRetentionInfo");
        assertThat(retention.path("retentionInfo").path("retainUntilMode").asText(), equalTo("GOVERNANCE"));
        assertThat(retention.path("retentionInfo").path("retainUntilTime").asLong(), equalTo(4070908800000L));
        assertThat(retention.path("retentionInfo").path("lastModifiedTime").isNumber(), equalTo(true));
        assertThat(retention.path("legalHoldInfo").path("isUnderLegalHold").asBoolean(), equalTo(true));
        JsonNode read = records.get(4).path("additionalEventData").path("objectRetentionInfo");
        assertThat(read.has("retentionInfo"), equalTo(true));
        assertThat(read.has("legalHoldInfo"), equalTo(false));
        assertThat(records.get(4).path("readOnly").asBoolean(), equalTo(true));
        assertThat(records.stream().filter(record -> "PutObjectRetention".equals(record.path("eventName").asText()))
                .toList(), empty());
    }

    @Test
    void objectWritesRecordTheVersionTheyLeaveAndEveryCallItsQueryParameters() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-versions-" + suffix;
        given().when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        given().body("<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>")
                .when().put("/" + bucket + "?versioning").then().statusCode(200);
        String logs = startTrail(suffix, bucket);
        String first = given().body("one").when().put("/" + bucket + "/doc.txt")
                .then().statusCode(200).extract().header("x-amz-version-id");
        String encryption = given().when().head("/" + bucket + "/doc.txt?versionId=" + first)
                .then().statusCode(200).extract().header("x-amz-server-side-encryption");
        given().when().get("/" + bucket + "/doc.txt?versionId=" + first).then().statusCode(200);
        given().body("<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag></TagSet></Tagging>")
                .when().put("/" + bucket + "/doc.txt?tagging&versionId=" + first).then().statusCode(200);
        String marker = given().when().delete("/" + bucket + "/doc.txt")
                .then().statusCode(204).extract().header("x-amz-version-id");
        given().when().delete("/" + bucket + "/doc.txt?versionId=" + first).then().statusCode(204);
        given().when().get("/" + bucket + "?list-type=2&prefix=doc").then().statusCode(200);
        given().when().get("/" + bucket + "/missing.txt").then().statusCode(404);

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("PutObject", "HeadObject", "GetObject", "PutObjectTagging",
                "DeleteObject", "DeleteObject", "ListObjects", "GetObject"));
        JsonNode put = records.get(0).path("responseElements");
        assertThat(put.path("x-amz-version-id").asText(), equalTo(first));
        assertThat(put.path("x-amz-server-side-encryption").asText(""),
                equalTo(encryption == null ? "" : encryption));
        for (JsonNode read : records.subList(1, 3)) {
            assertThat(read.path("requestParameters").path("versionId").asText(), equalTo(first));
            assertThat(read.path("responseElements").isNull(), equalTo(true));
        }
        assertThat(records.get(3).path("requestParameters").path("versionId").asText(), equalTo(first));
        assertThat(records.get(3).path("requestParameters").has("tagging"), equalTo(true));
        assertThat(records.get(3).path("responseElements").path("x-amz-version-id").asText(), equalTo(first));
        JsonNode deleteMarker = records.get(4).path("responseElements");
        assertThat(deleteMarker.path("x-amz-delete-marker").asText(), equalTo("true"));
        assertThat(deleteMarker.path("x-amz-version-id").asText(), equalTo(marker));
        JsonNode versionDelete = records.get(5);
        assertThat(versionDelete.path("requestParameters").path("versionId").asText(), equalTo(first));
        assertThat(versionDelete.path("responseElements").path("x-amz-version-id").asText(), equalTo(first));
        assertThat(versionDelete.path("responseElements").has("x-amz-delete-marker"), equalTo(false));
        JsonNode list = records.get(6).path("requestParameters");
        assertThat(list.path("list-type").asText(), equalTo("2"));
        assertThat(list.path("prefix").asText(), equalTo("doc"));
        assertThat(records.get(7).path("errorCode").asText(), equalTo("NoSuchKey"));
        assertThat(records.get(7).path("responseElements").isNull(), equalTo(true));
    }

    @Test
    void anUnversionedWriteRecordsNoVersionAndALegalHoldTheVersionItNamed() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-plain-" + suffix;
        String locked = "ct-s3-held-" + suffix;
        given().when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        given().header("x-amz-bucket-object-lock-enabled", "true")
                .when().put("/" + locked).then().statusCode(200);
        removeBucketAfterTest(locked);
        String logs = startTrail(suffix, bucket);
        given().body("x").when().put("/" + bucket + "/plain.txt").then().statusCode(200);
        given().when().delete("/" + bucket + "/plain.txt").then().statusCode(204);
        List<JsonNode> plain = records(logs, bucket);
        assertThat(names(plain), contains("PutObject", "DeleteObject"));
        assertThat(plain.get(0).path("responseElements").has("x-amz-version-id"), equalTo(false));
        assertThat(plain.get(1).path("responseElements").isNull(), equalTo(true));

        cloudTrail("PutEventSelectors", "{\"TrailName\":\"ct-s3-" + suffix + "\",\"EventSelectors\":[{"
                + "\"ReadWriteType\":\"All\",\"IncludeManagementEvents\":true,\"DataResources\":[{\"Type\":"
                + "\"AWS::S3::Object\",\"Values\":[\"arn:aws:s3:::" + locked + "/\"]}]}]}");
        String version = given().body("x").when().put("/" + locked + "/held.txt")
                .then().statusCode(200).extract().header("x-amz-version-id");
        given().body("<LegalHold><Status>ON</Status></LegalHold>")
                .when().put("/" + locked + "/held.txt?legal-hold&versionId=" + version).then().statusCode(200);
        given().body("<LegalHold><Status>OFF</Status></LegalHold>")
                .when().put("/" + locked + "/held.txt?legal-hold").then().statusCode(200);
        List<JsonNode> held = records(logs, locked);
        assertThat(names(held), contains("PutObject", "PutObjectLockLegalHold", "PutObjectLockLegalHold"));
        assertThat(held.get(1).path("requestParameters").path("versionId").asText(), equalTo(version));
        assertThat(held.get(1).path("responseElements").path("x-amz-version-id").asText(), equalTo(version));
    }

    @Test
    void recordsCarryTheRequestHeadersS3RecordsAndNoOther() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-headers-" + suffix;
        String logs = startTrail(suffix, bucket);
        String grant = "id=\"" + "0123456789abcdef".repeat(4) + "\"";
        given().header("x-amz-object-ownership", "ObjectWriter").header("x-amz-grant-read", grant)
                .when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        given().header("x-amz-request-payer", "requester").header("x-amz-expected-bucket-owner", "000000000000")
                .when().get("/" + bucket + "?versioning").then().statusCode(200);
        String first = given().body("one").when().put("/" + bucket + "/a.txt")
                .then().statusCode(200).extract().header("ETag");
        String second = given().header("If-Match", first).header("x-amz-server-side-encryption", "AES256")
                .header("x-amz-storage-class", "STANDARD").header("x-amz-acl", "bucket-owner-full-control")
                .header("x-amz-tagging", "k=v").header("x-amz-meta-note", "left out")
                .body("two").when().put("/" + bucket + "/a.txt").then().statusCode(200).extract().header("ETag");
        given().header("x-amz-copy-source", bucket + "/a.txt").header("x-amz-copy-source-if-match", second)
                .header("x-amz-metadata-directive", "COPY")
                .when().put("/" + bucket + "/b.txt").then().statusCode(200);
        given().header("x-amz-copy-source", "/" + bucket + "/a.txt").header("If-None-Match", "*")
                .when().put("/" + bucket + "/c.txt").then().statusCode(200);
        given().header("If-Match", second).when().get("/" + bucket + "/a.txt").then().statusCode(200);

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("CreateBucket", "GetBucketVersioning", "PutObject", "PutObject",
                "CopyObject", "CopyObject", "GetObject"));
        JsonNode create = records.get(0).path("requestParameters");
        assertThat(create.path("x-amz-object-ownership").asText(), equalTo("ObjectWriter"));
        assertThat(create.path("accessControlList").path("x-amz-grant-read").asText(), equalTo(grant));
        JsonNode versioning = records.get(1).path("requestParameters");
        assertThat(versioning.path("x-amz-request-payer").asText(), equalTo("requester"));
        assertThat(versioning.has("x-amz-expected-bucket-owner"), equalTo(false));
        assertThat(records.get(2).path("requestParameters").has("If-Match"), equalTo(false));
        JsonNode put = records.get(3).path("requestParameters");
        assertThat(put.path("If-Match").asText(), equalTo(first));
        assertThat(put.path("x-amz-server-side-encryption").asText(), equalTo("AES256"));
        assertThat(put.path("x-amz-storage-class").asText(), equalTo("STANDARD"));
        assertThat(put.path("x-amz-acl").asText(), equalTo("bucket-owner-full-control"));
        assertThat(put.has("x-amz-tagging") || put.has("x-amz-meta-note"), equalTo(false));
        JsonNode copy = records.get(4).path("requestParameters");
        assertThat(copy.path("x-amz-copy-source").asText(), equalTo(bucket + "/a.txt"));
        assertThat(copy.path("x-amz-copy-source-if-match").asText(), equalTo(second));
        assertThat(copy.has("x-amz-metadata-directive"), equalTo(false));
        JsonNode conditional = records.get(5).path("requestParameters");
        assertThat(conditional.path("x-amz-copy-source").asText(), equalTo("/" + bucket + "/a.txt"));
        assertThat(conditional.path("If-None-Match").asText(), equalTo("*"));
        assertThat(records.get(6).path("requestParameters").has("If-Match"), equalTo(false));
    }

    @Test
    void listingsRecordTheQueryParametersTheyWereSent() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-lists-" + suffix;
        given().when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        given().body("a").when().put("/" + bucket + "/exports/a.csv").then().statusCode(200);
        given().body("b").when().put("/" + bucket + "/exports/b.csv").then().statusCode(200);
        String uploadId = given().when().post("/" + bucket + "/big.bin?uploads")
                .then().statusCode(200).extract().xmlPath().getString("InitiateMultipartUploadResult.UploadId");
        String logs = startTrail(suffix, bucket);
        String token = given().header("Host", bucket + ".localhost")
                .queryParam("list-type", "2").queryParam("prefix", "exports/").queryParam("delimiter", "/")
                .queryParam("max-keys", "1").queryParam("start-after", "exports/").queryParam("encoding-type", "url")
                .queryParam("fetch-owner", "true")
                .when().get("/").then().statusCode(200)
                .extract().xmlPath().getString("ListBucketResult.NextContinuationToken");
        given().queryParam("list-type", "2").queryParam("continuation-token", token)
                .when().get("/" + bucket).then().statusCode(200);
        given().queryParam("prefix", "exports/").queryParam("marker", "exports/a.csv").queryParam("max-keys", "10")
                .when().get("/" + bucket).then().statusCode(200);
        given().queryParam("prefix", "exports/").queryParam("key-marker", "exports/a.csv")
                .queryParam("max-keys", "10").queryParam("encoding-type", "url")
                .when().get("/" + bucket + "?versions").then().statusCode(200);
        given().queryParam("uploadId", uploadId).queryParam("max-parts", "1")
                .when().get("/" + bucket + "/big.bin").then().statusCode(200);
        String listingPrefix = "ct-s3-lists-" + suffix;
        given().header("Authorization", auth("test", "s3")).queryParam("max-buckets", "1000")
                .queryParam("bucket-region", "us-east-1").queryParam("prefix", listingPrefix)
                .when().get("/").then().statusCode(200);

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("ListObjects", "ListObjects", "ListObjects", "ListObjectVersions",
                "ListParts"));
        JsonNode v2 = records.get(0).path("requestParameters");
        assertThat(v2.path("Host").asText(), equalTo(bucket + ".s3.amazonaws.com"));
        assertThat(v2.path("list-type").asText(), equalTo("2"));
        assertThat(v2.path("prefix").asText(), equalTo("exports/"));
        assertThat(v2.path("delimiter").asText(), equalTo("/"));
        assertThat(v2.path("max-keys").asText(), equalTo("1"));
        assertThat(v2.path("start-after").asText(), equalTo("exports/"));
        assertThat(v2.path("encoding-type").asText(), equalTo("url"));
        assertThat(v2.path("fetch-owner").asText(), equalTo("true"));
        assertThat(records.get(1).path("requestParameters").path("continuation-token").asText(), equalTo(token));
        JsonNode v1 = records.get(2).path("requestParameters");
        assertThat(v1.has("list-type"), equalTo(false));
        assertThat(v1.path("marker").asText(), equalTo("exports/a.csv"));
        assertThat(v1.path("max-keys").asText(), equalTo("10"));
        JsonNode versions = records.get(3).path("requestParameters");
        assertThat(versions.path("versions").asText(), equalTo(""));
        assertThat(versions.path("prefix").asText(), equalTo("exports/"));
        assertThat(versions.path("key-marker").asText(), equalTo("exports/a.csv"));
        assertThat(versions.path("encoding-type").asText(), equalTo("url"));
        JsonNode parts = records.get(4).path("requestParameters");
        assertThat(parts.path("uploadId").asText(), equalTo(uploadId));
        assertThat(parts.path("max-parts").asText(), equalTo("1"));
        JsonNode buckets = CloudTrailLogFiles.records(logs).stream()
                .filter(record -> "ListBuckets".equals(record.path("eventName").asText())
                        && listingPrefix.equals(record.path("requestParameters").path("prefix").asText()))
                .findFirst().orElseThrow().path("requestParameters");
        assertThat(buckets.path("max-buckets").asText(), equalTo("1000"));
        assertThat(buckets.path("bucket-region").asText(), equalTo("us-east-1"));
        assertThat(buckets.has("bucketName"), equalTo(false));
    }

    @Test
    void listMultipartUploadsIsAManagementEventWithItsQueryParameters() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-uploads-" + suffix;
        given().when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        given().when().post("/" + bucket + "/big.bin?uploads").then().statusCode(200);
        String logs = startTrail(suffix, bucket);
        given().header("x-amz-request-payer", "requester").queryParam("max-uploads", "2").queryParam("prefix", "big")
                .when().get("/" + bucket + "?uploads").then().statusCode(200);
        given().when().get("/ct-s3-missing-" + suffix + "?uploads").then().statusCode(404);

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("ListMultipartUploads"));
        JsonNode record = records.get(0);
        assertThat(record.path("eventCategory").asText(), equalTo("Management"));
        assertThat(record.path("managementEvent").asBoolean(), equalTo(true));
        assertThat(record.path("readOnly").asBoolean(), equalTo(true));
        JsonNode parameters = record.path("requestParameters");
        assertThat(parameters.path("Host").asText(), equalTo(bucket + ".s3.amazonaws.com"));
        assertThat(parameters.path("uploads").asText(), equalTo(""));
        assertThat(parameters.path("max-uploads").asText(), equalTo("2"));
        assertThat(parameters.path("prefix").asText(), equalTo("big"));
        assertThat(parameters.path("x-amz-request-payer").asText(), equalTo("requester"));
        assertThat(record.path("responseElements").isNull(), equalTo(true));
        assertThat(record.path("resources").get(0).path("ARN").asText(), equalTo("arn:aws:s3:::" + bucket));
        List<JsonNode> missing = records(logs, "ct-s3-missing-" + suffix);
        assertThat(names(missing), contains("ListMultipartUploads"));
        assertThat(missing.get(0).path("errorCode").asText(), equalTo("NoSuchBucket"));
    }

    private String startTrail(String suffix, String bucket) {
        String logs = "ct-s3-logs-" + suffix;
        String trail = "ct-s3-" + suffix;
        given().when().put("/" + logs).then().statusCode(200);
        removeBucketAfterTest(logs);
        cloudTrail("CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + logs + "\"}");
        // The trail records every management event of the account: it outlives the class on the shared
        // emulator unless deleted, which runs before its buckets are emptied.
        cleanup.register(() -> cloudTrail("DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        cloudTrail("PutEventSelectors", "{\"TrailName\":\"" + trail + "\",\"EventSelectors\":[{\"ReadWriteType\":"
                + "\"All\",\"IncludeManagementEvents\":true,\"DataResources\":[{\"Type\":\"AWS::S3::Object\","
                + "\"Values\":[\"arn:aws:s3:::" + bucket + "/\"]}]}]}");
        cloudTrail("StartLogging", "{\"Name\":\"" + trail + "\"}");
        return logs;
    }

    private void removeBucketAfterTest(String bucket) {
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth("test", "s3"), bucket));
    }

    private static void cloudTrail(String action, String body) {
        CloudTrailRequests.invokeCloudTrail(action, body).then().statusCode(200);
    }

    /** The records naming {@code bucket}, in the order the trail buffered them, from every delivered file. */
    private List<JsonNode> records(String logs, String bucket) throws IOException {
        writer.flushNow();
        List<JsonNode> records = CloudTrailLogFiles.records(logs).stream()
                .filter(record -> bucket.equals(record.path("requestParameters").path("bucketName").asText()))
                .toList();
        assertThat(records, not(empty()));
        return records;
    }

    private static JsonNode json(String text) {
        try {
            return new ObjectMapper().readTree(text);
        } catch (JsonProcessingException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static List<String> names(List<JsonNode> records) {
        return records.stream().map(record -> record.path("eventName").asText()).toList();
    }
}
