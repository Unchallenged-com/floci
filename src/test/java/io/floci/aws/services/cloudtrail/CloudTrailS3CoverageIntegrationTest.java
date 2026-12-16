package io.floci.aws.services.cloudtrail;

import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.floci.aws.testutil.S3RequestSigner;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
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

    /** Signs a request whose record's signature fields are checked: an unsigned one's carries none. */
    private static final S3RequestSigner SIGNED = S3RequestSigner.signedAs("test", "test");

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
        removeBucketAfterTest(bucket);
        given().body("<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
                        + "<Status>Suspended</Status></VersioningConfiguration>")
                .when().put("/" + bucket + "?versioning").then().statusCode(200);
        given().when().get("/" + bucket + "?versioning").then().statusCode(200);
        given().body("<Tagging><TagSet><Tag><Key>owner</Key><Value>  it  </Value></Tag>"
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
            assertThat(record.path("eventCategory").asString(), equalTo("Management"));
            assertThat(record.path("managementEvent").asBoolean(), equalTo(true));
            assertThat(record.path("eventSource").asString(), equalTo("s3.amazonaws.com"));
            assertThat(record.path("readOnly").asBoolean(), equalTo(record.path("eventName").asString().startsWith("Get")));
            assertThat(record.path("requestParameters").path("bucketName").asString(), equalTo(bucket));
            assertThat(record.path("responseElements").isNull(), equalTo(true));
        }
        JsonNode versioning = records.get(1).path("requestParameters");
        assertThat(versioning.has("versioning"), equalTo(true));
        assertThat(versioning.path("VersioningConfiguration").path("Status").asString(), equalTo("Suspended"));
        assertThat(versioning.path("VersioningConfiguration").path("xmlns").asString(),
                equalTo("http://s3.amazonaws.com/doc/2006-03-01/"));
        JsonNode tags = records.get(3).path("requestParameters").path("Tagging").path("TagSet").path("Tag");
        assertThat(tags.size(), equalTo(2));
        assertThat(tags.get(0).path("Value").asString(), equalTo("  it  "));
        JsonNode policy = records.get(4).path("requestParameters");
        assertThat(policy.path("policy").asString(), equalTo(""));
        assertThat(policy.path("bucketPolicy").path("Statement").get(0).path("Effect").asString(), equalTo("Deny"));
        assertThat(records.get(0).has("resources"), equalTo(false));
        assertThat(records.get(1).path("resources").get(0).path("type").asString(), equalTo("AWS::S3::Bucket"));
        assertThat(records.get(1).path("resources").get(0).path("ARN").asString(), equalTo("arn:aws:s3:::" + bucket));
        assertThat(records.get(1).path("additionalEventData").path("bytesTransferredIn").asLong() > 0,
                equalTo(true));
    }

    @Test
    void createBucketRecordsTheConfigurationItWasSent() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String located = "ct-s3-located-" + suffix;
        String plain = "ct-s3-plain-" + suffix;
        String logs = startTrail(suffix, located);
        given().body("<CreateBucketConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
                        + "<LocationConstraint>eu-west-1</LocationConstraint></CreateBucketConfiguration>")
                .when().put("/" + located).then().statusCode(200);
        // S3 answers a request for a bucket in another Region with a redirect, so it is removed in its own.
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth("test", "eu-west-1", "s3"),
                located));
        given().when().put("/" + plain).then().statusCode(200);
        removeBucketAfterTest(plain);

        List<JsonNode> records = records(logs, located);
        assertThat(names(records), contains("CreateBucket"));
        JsonNode configuration = records.get(0).path("requestParameters").path("CreateBucketConfiguration");
        assertThat(configuration.path("LocationConstraint").asString(), equalTo("eu-west-1"));
        assertThat(configuration.path("xmlns").asString(), equalTo("http://s3.amazonaws.com/doc/2006-03-01/"));
        List<JsonNode> unconfigured = records(logs, plain);
        assertThat(names(unconfigured), contains("CreateBucket"));
        assertThat(unconfigured.get(0).path("requestParameters").has("CreateBucketConfiguration"), equalTo(false));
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
                .filter(event -> "PutBucketVersioning".equals(event.path("eventName").asString())).findFirst()
                .orElseThrow().path("requestParameters");
        assertThat(versioning.path("bucketName").asString(), equalTo(bucket));
        assertThat(versioning.path("VersioningConfiguration").path("Status").asString(), equalTo("Suspended"));
    }

    @Test
    void aConfigurationOverTheRecordedLimitIsAppliedWholeAndRecordedWithoutItsBody() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-large-" + suffix;
        given().when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        String logs = startTrail(suffix, bucket);
        given().body("<Tagging><TagSet>" + " ".repeat(70 * 1024) + "<Tag><Key>owner</Key><Value>it</Value></Tag>"
                        + "</TagSet></Tagging>")
                .when().put("/" + bucket + "?tagging").then().statusCode(lessThan(300));
        given().when().get("/" + bucket + "?tagging").then().statusCode(200)
                .body("Tagging.TagSet.Tag.Key", equalTo("owner"));

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("PutBucketTagging", "GetBucketTagging"));
        assertThat(records.get(0).path("requestParameters").has("Tagging"), equalTo(false));
        assertThat(records.get(0).path("requestParameters").has("tagging"), equalTo(true));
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
            assertThat(record.path("eventCategory").asString(), equalTo("Data"));
            assertThat(record.path("managementEvent").asBoolean(), equalTo(false));
        }
        JsonNode batch = records.get(9);
        assertThat(batch.path("requestParameters").has("delete"), equalTo(true));
        assertThat(batch.path("readOnly").asBoolean(), equalTo(false));
        List<String> deleted = records.subList(10, 12).stream()
                .map(record -> record.path("requestParameters").path("key").asString()).toList();
        assertThat(deleted, containsInAnyOrder("a.txt", "b.txt"));
        assertThat(records.get(5).path("readOnly").asBoolean(), equalTo(true));
        assertThat(copyEncryption, not(nullValue()));
        assertThat(records.get(2).path("responseElements").path("x-amz-server-side-encryption").asString(),
                equalTo(copyEncryption));
        assertThat(records.get(8).path("responseElements").path("x-amz-server-side-encryption").asString(),
                equalTo(completeEncryption));
        assertThat(records.get(8).path("requestParameters").path("uploadId").asString(), equalTo(uploadId));
        assertThat(records.get(7).path("requestParameters").path("partNumber").asString(), equalTo("1"));
        assertThat(records.get(4).path("responseElements").isNull(), equalTo(true));
        assertThat(batch.path("responseElements").isNull(), equalTo(true));
    }

    @Test
    void aQuietDeleteObjectsRecordsADeleteObjectForEachObjectItDeleted() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-quiet-" + suffix;
        given().when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        given().body("a").when().put("/" + bucket + "/a.txt").then().statusCode(200);
        given().body("b").when().put("/" + bucket + "/b.txt").then().statusCode(200);
        String logs = startTrail(suffix, bucket);
        given().body("<Delete><Quiet>true</Quiet><Object><Key>a.txt</Key></Object><Object><Key>b.txt</Key></Object>"
                        + "</Delete>")
                .when().post("/" + bucket + "?delete").then().statusCode(200);

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("DeleteObjects", "DeleteObject", "DeleteObject"));
        assertThat(records.subList(1, 3).stream().map(record -> record.path("requestParameters").path("key")
                .asString()).toList(), containsInAnyOrder("a.txt", "b.txt"));
    }

    @Test
    void aQueryParameterNamedAfterTheTargetDoesNotReplaceIt() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-target-" + suffix;
        given().when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        String logs = startTrail(suffix, bucket);
        given().body("x").when().put("/" + bucket + "/real.txt").then().statusCode(200);
        given().when().get("/" + bucket + "/real.txt?tagging&bucketName=other&key=hidden&Host=elsewhere")
                .then().statusCode(200);
        given().when().get("/" + bucket + "?versioning&bucketName=other&Host=elsewhere").then().statusCode(200);

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("PutObject", "GetObjectTagging", "GetBucketVersioning"));
        assertThat(records.get(1).path("requestParameters").path("key").asString(), equalTo("real.txt"));
        for (JsonNode record : records.subList(1, 3)) {
            assertThat(record.path("requestParameters").path("Host").asString(), not(equalTo("elsewhere")));
        }
    }

    @Test
    void aBucketSubResourceTheGuideListsNoEventForIsNotRecordedAsTheBucketsOwnCall() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-abac-" + suffix;
        given().when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        String logs = startTrail(suffix, bucket);
        given().body("<AbacStatus><Status>Enabled</Status></AbacStatus>")
                .when().put("/" + bucket + "?abac").then().statusCode(200);
        given().when().get("/" + bucket + "?abac").then().statusCode(200);
        given().when().get("/" + bucket + "?versioning").then().statusCode(200);

        assertThat(names(records(logs, bucket)), contains("GetBucketVersioning"));
    }

    @Test
    void aKeyThatStartsWithASlashIsRecordedAsTheKeyS3Served() throws IOException, InterruptedException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-slash-" + suffix;
        given().when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        String logs = startTrail(suffix, bucket);
        // RestAssured collapses the double slash that names the key "/lead.txt"; the JDK client sends it as is.
        String object = baseUri.toString().replaceAll("/$", "") + "/" + bucket + "//lead.txt";
        HttpClient client = HttpClient.newHttpClient();
        HttpResponse<String> put = client.send(HttpRequest.newBuilder(URI.create(object))
                .PUT(HttpRequest.BodyPublishers.ofString("x")).build(), HttpResponse.BodyHandlers.ofString());
        assertThat(put.statusCode(), equalTo(200));
        HttpResponse<String> tag = client.send(HttpRequest.newBuilder(URI.create(object + "?tagging"))
                .PUT(HttpRequest.BodyPublishers.ofString(
                        "<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag></TagSet></Tagging>")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(tag.statusCode(), equalTo(200));

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("PutObject", "PutObjectTagging"));
        for (JsonNode record : records) {
            assertThat(record.path("requestParameters").path("key").asString(), equalTo("/lead.txt"));
        }
    }

    @Test
    void annotationReadsAreRecordedAsTheReadTheRequestNames() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-notes-" + suffix;
        given().when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        String logs = startTrail(suffix, bucket);
        given().body("x").when().put("/" + bucket + "/doc.txt").then().statusCode(200);
        given().body("{\"classification\": \"report\"}")
                .when().put("/" + bucket + "/doc.txt?annotation&annotationName=labels").then().statusCode(200);
        given().when().get("/" + bucket + "/doc.txt?annotation").then().statusCode(200);
        given().when().get("/" + bucket + "/doc.txt?annotation&annotationName=labels").then().statusCode(200);

        assertThat(names(records(logs, bucket)), contains("PutObject", "PutObjectAnnotation",
                "ListObjectAnnotations", "GetObjectAnnotation"));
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
        assertThat(retention.path("retentionInfo").path("retainUntilMode").asString(), equalTo("GOVERNANCE"));
        assertThat(retention.path("retentionInfo").path("retainUntilTime").asLong(), equalTo(4070908800000L));
        assertThat(retention.path("retentionInfo").path("lastModifiedTime").isNumber(), equalTo(true));
        assertThat(retention.path("legalHoldInfo").path("isUnderLegalHold").asBoolean(), equalTo(true));
        JsonNode read = records.get(4).path("additionalEventData").path("objectRetentionInfo");
        assertThat(read.has("retentionInfo"), equalTo(true));
        assertThat(read.has("legalHoldInfo"), equalTo(false));
        assertThat(records.get(4).path("readOnly").asBoolean(), equalTo(true));
        assertThat(records.stream().filter(record -> "PutObjectRetention".equals(record.path("eventName").asString()))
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
        assertThat(put.path("x-amz-version-id").asString(), equalTo(first));
        assertThat(put.path("x-amz-server-side-encryption").asString(""),
                equalTo(encryption == null ? "" : encryption));
        for (JsonNode read : records.subList(1, 3)) {
            assertThat(read.path("requestParameters").path("versionId").asString(), equalTo(first));
            assertThat(read.path("responseElements").isNull(), equalTo(true));
        }
        assertThat(records.get(3).path("requestParameters").path("versionId").asString(), equalTo(first));
        assertThat(records.get(3).path("requestParameters").has("tagging"), equalTo(true));
        assertThat(records.get(3).path("responseElements").path("x-amz-version-id").asString(), equalTo(first));
        JsonNode deleteMarker = records.get(4).path("responseElements");
        assertThat(deleteMarker.path("x-amz-delete-marker").asString(), equalTo("true"));
        assertThat(deleteMarker.path("x-amz-version-id").asString(), equalTo(marker));
        JsonNode versionDelete = records.get(5);
        assertThat(versionDelete.path("requestParameters").path("versionId").asString(), equalTo(first));
        assertThat(versionDelete.path("responseElements").path("x-amz-version-id").asString(), equalTo(first));
        assertThat(versionDelete.path("responseElements").has("x-amz-delete-marker"), equalTo(false));
        JsonNode list = records.get(6).path("requestParameters");
        assertThat(list.path("list-type").asString(), equalTo("2"));
        assertThat(list.path("prefix").asString(), equalTo("doc"));
        assertThat(records.get(7).path("errorCode").asString(), equalTo("NoSuchKey"));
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

        CloudTrailRequests.selectS3Data(null, "ct-s3-" + suffix, locked);
        String version = given().body("x").when().put("/" + locked + "/held.txt")
                .then().statusCode(200).extract().header("x-amz-version-id");
        given().body("<LegalHold><Status>ON</Status></LegalHold>")
                .when().put("/" + locked + "/held.txt?legal-hold&versionId=" + version).then().statusCode(200);
        given().body("<LegalHold><Status>OFF</Status></LegalHold>")
                .when().put("/" + locked + "/held.txt?legal-hold").then().statusCode(200);
        List<JsonNode> held = records(logs, locked);
        assertThat(names(held), contains("PutObject", "PutObjectLockLegalHold", "PutObjectLockLegalHold"));
        assertThat(held.get(1).path("requestParameters").path("versionId").asString(), equalTo(version));
        assertThat(held.get(1).path("responseElements").path("x-amz-version-id").asString(), equalTo(version));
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
        assertThat(create.path("x-amz-object-ownership").asString(), equalTo("ObjectWriter"));
        assertThat(create.path("accessControlList").path("x-amz-grant-read").asString(), equalTo(grant));
        JsonNode versioning = records.get(1).path("requestParameters");
        assertThat(versioning.path("x-amz-request-payer").asString(), equalTo("requester"));
        assertThat(versioning.has("x-amz-expected-bucket-owner"), equalTo(false));
        assertThat(records.get(2).path("requestParameters").has("If-Match"), equalTo(false));
        JsonNode put = records.get(3).path("requestParameters");
        assertThat(put.path("If-Match").asString(), equalTo(first));
        assertThat(put.path("x-amz-server-side-encryption").asString(), equalTo("AES256"));
        assertThat(put.path("x-amz-storage-class").asString(), equalTo("STANDARD"));
        assertThat(put.path("x-amz-acl").asString(), equalTo("bucket-owner-full-control"));
        assertThat(put.has("x-amz-tagging") || put.has("x-amz-meta-note"), equalTo(false));
        JsonNode copy = records.get(4).path("requestParameters");
        assertThat(copy.path("x-amz-copy-source").asString(), equalTo(bucket + "/a.txt"));
        assertThat(copy.path("x-amz-copy-source-if-match").asString(), equalTo(second));
        assertThat(copy.has("x-amz-metadata-directive"), equalTo(false));
        JsonNode conditional = records.get(5).path("requestParameters");
        assertThat(conditional.path("x-amz-copy-source").asString(), equalTo("/" + bucket + "/a.txt"));
        assertThat(conditional.path("If-None-Match").asString(), equalTo("*"));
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
        assertThat(v2.path("Host").asString(), equalTo(bucket + ".s3.amazonaws.com"));
        assertThat(v2.path("list-type").asString(), equalTo("2"));
        assertThat(v2.path("prefix").asString(), equalTo("exports/"));
        assertThat(v2.path("delimiter").asString(), equalTo("/"));
        assertThat(v2.path("max-keys").asString(), equalTo("1"));
        assertThat(v2.path("start-after").asString(), equalTo("exports/"));
        assertThat(v2.path("encoding-type").asString(), equalTo("url"));
        assertThat(v2.path("fetch-owner").asString(), equalTo("true"));
        assertThat(records.get(1).path("requestParameters").path("continuation-token").asString(), equalTo(token));
        JsonNode v1 = records.get(2).path("requestParameters");
        assertThat(v1.has("list-type"), equalTo(false));
        assertThat(v1.path("marker").asString(), equalTo("exports/a.csv"));
        assertThat(v1.path("max-keys").asString(), equalTo("10"));
        JsonNode versions = records.get(3).path("requestParameters");
        assertThat(versions.path("versions").asString(), equalTo(""));
        assertThat(versions.path("prefix").asString(), equalTo("exports/"));
        assertThat(versions.path("key-marker").asString(), equalTo("exports/a.csv"));
        assertThat(versions.path("encoding-type").asString(), equalTo("url"));
        JsonNode parts = records.get(4).path("requestParameters");
        assertThat(parts.path("uploadId").asString(), equalTo(uploadId));
        assertThat(parts.path("max-parts").asString(), equalTo("1"));
        JsonNode buckets = CloudTrailLogFiles.records(logs).stream()
                .filter(record -> "ListBuckets".equals(record.path("eventName").asString())
                        && listingPrefix.equals(record.path("requestParameters").path("prefix").asString()))
                .findFirst().orElseThrow().path("requestParameters");
        assertThat(buckets.path("max-buckets").asString(), equalTo("1000"));
        assertThat(buckets.path("bucket-region").asString(), equalTo("us-east-1"));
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
        assertThat(record.path("eventCategory").asString(), equalTo("Management"));
        assertThat(record.path("managementEvent").asBoolean(), equalTo(true));
        assertThat(record.path("readOnly").asBoolean(), equalTo(true));
        JsonNode parameters = record.path("requestParameters");
        assertThat(parameters.path("Host").asString(), equalTo(bucket + ".s3.amazonaws.com"));
        assertThat(parameters.path("uploads").asString(), equalTo(""));
        assertThat(parameters.path("max-uploads").asString(), equalTo("2"));
        assertThat(parameters.path("prefix").asString(), equalTo("big"));
        assertThat(parameters.path("x-amz-request-payer").asString(), equalTo("requester"));
        assertThat(record.path("responseElements").isNull(), equalTo(true));
        assertThat(record.path("resources").get(0).path("ARN").asString(), equalTo("arn:aws:s3:::" + bucket));
        List<JsonNode> missing = records(logs, "ct-s3-missing-" + suffix);
        assertThat(names(missing), contains("ListMultipartUploads"));
        assertThat(missing.get(0).path("errorCode").asString(), equalTo("NoSuchBucket"));
    }

    @Test
    void recordsWriteTheCallersUserAgentInBrackets() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-agent-" + suffix;
        String logs = startTrail(suffix, bucket);
        String agent = "aws-cli/2.43.7 md/awscrt#0.38.1 ua/2.1 os/linux#6.12 md/prompt#off md/command#s3.ls";
        given().header("User-Agent", agent).when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        given().header("User-Agent", agent).body("x").when().put("/" + bucket + "/a.txt").then().statusCode(200);
        given().header("User-Agent", agent).when().head("/" + bucket).then().statusCode(200);
        given().header("User-Agent", agent).when().get("/" + bucket + "?list-type=2").then().statusCode(200);
        given().header("User-Agent", agent).when().get("/" + bucket + "/missing.txt").then().statusCode(404);

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("CreateBucket", "PutObject", "HeadBucket", "ListObjects", "GetObject"));
        for (JsonNode record : records) {
            assertThat(record.path("userAgent").asString(), equalTo("[" + agent + "]"));
        }
    }

    @Test
    void listingsAndBucketWideCallsNameTheObjectPrefixTheyCover() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-prefix-" + suffix;
        given().when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        String logs = startTrail(suffix, bucket);
        given().body("x").when().put("/" + bucket + "/data/a.txt").then().statusCode(200);
        given().when().get("/" + bucket + "?list-type=2&prefix=data/&delimiter=/&encoding-type=url")
                .then().statusCode(200);
        given().when().get("/" + bucket + "?list-type=2").then().statusCode(200);
        given().when().get("/" + bucket + "?versions&prefix=data/a").then().statusCode(200);
        given().when().head("/" + bucket).then().statusCode(200);
        given().body("<Delete><Quiet>true</Quiet><Object><Key>data/a.txt</Key></Object></Delete>")
                .when().post("/" + bucket + "?delete").then().statusCode(200);

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("PutObject", "ListObjects", "ListObjects", "ListObjectVersions",
                "HeadBucket", "DeleteObjects", "DeleteObject"));
        JsonNode listed = records.get(1).path("requestParameters");
        assertThat(listed.path("list-type").asString(), equalTo("2"));
        assertThat(listed.path("prefix").asString(), equalTo("data/"));
        assertThat(listed.path("delimiter").asString(), equalTo("/"));
        assertThat(listed.path("encoding-type").asString(), equalTo("url"));
        String bucketArn = "arn:aws:s3:::" + bucket;
        assertThat(objectPrefix(records.get(1)), equalTo(bucketArn + "/data/"));
        assertThat(objectPrefix(records.get(2)), equalTo(bucketArn + "/"));
        assertThat(objectPrefix(records.get(3)), equalTo(bucketArn + "/data/a"));
        assertThat(objectPrefix(records.get(4)), equalTo(bucketArn + "/"));
        assertThat(objectPrefix(records.get(5)), equalTo(bucketArn + "/"));
        for (JsonNode record : records.subList(1, 6)) {
            JsonNode resources = record.path("resources");
            assertThat(resources.size(), equalTo(2));
            assertThat(resources.get(0).path("type").asString(), equalTo("AWS::S3::Bucket"));
            assertThat(resources.get(0).path("ARN").asString(), equalTo(bucketArn));
            assertThat(resources.get(1).has("accountId") || resources.get(1).has("ARN"), equalTo(false));
        }
        assertThat(records.get(0).path("resources").get(1).path("ARN").asString(), equalTo(bucketArn + "/data/a.txt"));
        assertThat(records.get(6).path("resources").get(1).path("ARN").asString(), equalTo(bucketArn + "/data/a.txt"));
    }

    /**
     * "CloudTrail still logs partial TLS details if expected information is missing or empty" (CloudTrail record
     * contents, {@code tlsDetails}): S3's record of a request sent over plain HTTP carries only the host it named in
     * {@code tlsDetails}, and no {@code CipherSuite} in {@code additionalEventData}. The tests call over plain HTTP.
     */
    @Test
    void aPlainHttpRequestsRecordCarriesItsHostAndNoTls() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-plain-http-" + suffix;
        given().when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        String logs = startTrail(suffix, bucket);
        given().filter(SIGNED).body("plain").when().put("/" + bucket + "/a.txt").then().statusCode(200);
        given().filter(SIGNED).when().get("/" + bucket + "/a.txt").then().statusCode(200);

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("PutObject", "GetObject"));
        for (JsonNode record : records) {
            String host = record.path("requestParameters").path("Host").asString();
            assertThat(record.path("tlsDetails"), equalTo(json("{\"clientProvidedHostHeader\":\"" + host + "\"}")));
            assertThat(record.path("additionalEventData").has("CipherSuite"), equalTo(false));
        }
    }

    @Test
    void recordsCarryTheTimesStatusAndExtendedRequestIdOfTheCall() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-timing-" + suffix;
        given().when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        String logs = startTrail(suffix, bucket);
        long before = System.currentTimeMillis();
        List<String> hostIds = List.of(
                given().filter(SIGNED).body("x").when().put("/" + bucket + "/a.txt").then().statusCode(200)
                        .extract().header("x-amz-id-2"),
                given().when().get("/" + bucket + "/a.txt").then().statusCode(200).extract().header("x-amz-id-2"),
                given().when().head("/" + bucket + "/a.txt").then().statusCode(200).extract().header("x-amz-id-2"),
                given().when().get("/" + bucket + "/missing.txt").then().statusCode(404)
                        .extract().header("x-amz-id-2"),
                given().when().get("/" + bucket + "?list-type=2").then().statusCode(200)
                        .extract().header("x-amz-id-2"),
                given().when().delete("/" + bucket + "/a.txt").then().statusCode(204)
                        .extract().header("x-amz-id-2"),
                given().when().get("/" + bucket + "?versioning").then().statusCode(200)
                        .extract().header("x-amz-id-2"),
                given().when().get("/" + bucket + "?policy").then().statusCode(404).extract().header("x-amz-id-2"));
        long after = System.currentTimeMillis();

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("PutObject", "GetObject", "HeadObject", "GetObject", "ListObjects",
                "DeleteObject", "GetBucketVersioning", "GetBucketPolicy"));
        List<Integer> statuses = List.of(200, 200, 200, 404, 200, 204, 200, 404);
        List<Boolean> turnAround = List.of(true, true, false, false, true, false, false, false);
        for (int i = 0; i < records.size(); i++) {
            JsonNode data = records.get(i).path("additionalEventData");
            assertThat(data.path("x-amz-id-2").asString(), equalTo(hostIds.get(i)));
            assertThat(data.path("x-amz-id-2").asString().matches("[A-Za-z0-9+/]{96}"), equalTo(true));
            assertThat(data.path("httpStatusCode").asInt(), equalTo(statuses.get(i)));
            long start = data.path("startTime").asLong();
            long end = data.path("endTime").asLong();
            assertThat(before <= start && start <= end && end <= after, equalTo(true));
            assertThat(data.has("turnAroundTime"), equalTo(turnAround.get(i)));
            if (turnAround.get(i)) {
                assertThat(data.path("turnAroundTime").asLong(), equalTo(end - start));
            }
        }
        assertThat(records.get(7).path("errorCode").asString(), equalTo("NoSuchBucketPolicy"));
        assertThat(String.join(",", records.get(0).path("additionalEventData").propertyNames()),
                equalTo("SignatureVersion,objectSize,bytesTransferredIn,SSEApplied,startTime,"
                        + "AuthenticationMethod,endTime,x-amz-id-2,turnAroundTime,httpStatusCode,bytesTransferredOut"));
    }

    @Test
    void objectCallsRecordTheSizeOfTheObjectTheyRead() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-size-" + suffix;
        given().when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        String logs = startTrail(suffix, bucket);
        given().body("hello").when().put("/" + bucket + "/a.txt").then().statusCode(200);
        given().when().get("/" + bucket + "/a.txt").then().statusCode(200);
        given().header("Range", "bytes=0-1").when().get("/" + bucket + "/a.txt").then().statusCode(206);
        given().when().head("/" + bucket + "/a.txt").then().statusCode(200);
        given().when().get("/" + bucket + "/missing.txt").then().statusCode(404);
        given().header("x-amz-copy-source", "/" + bucket + "/a.txt").when().put("/" + bucket + "/b.txt")
                .then().statusCode(200);
        given().when().get("/" + bucket + "/a.txt?tagging").then().statusCode(200);
        String uploadId = given().when().post("/" + bucket + "/m.bin?uploads").then().statusCode(200)
                .extract().xmlPath().getString("InitiateMultipartUploadResult.UploadId");
        String etag = given().body("multi").when().put("/" + bucket + "/m.bin?partNumber=1&uploadId=" + uploadId)
                .then().statusCode(200).extract().header("ETag");
        given().body("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + etag
                        + "</ETag></Part></CompleteMultipartUpload>")
                .when().post("/" + bucket + "/m.bin?uploadId=" + uploadId).then().statusCode(200);
        given().when().delete("/" + bucket + "/b.txt").then().statusCode(204);

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("PutObject", "GetObject", "GetObject", "HeadObject", "GetObject",
                "CopyObject", "GetObjectTagging", "CreateMultipartUpload", "UploadPart", "CompleteMultipartUpload",
                "DeleteObject"));
        List<Long> sizes = List.of(5L, 5L, 5L, 5L, -1L, 5L, -1L, -1L, 5L, 5L, -1L);
        for (int i = 0; i < records.size(); i++) {
            JsonNode data = records.get(i).path("additionalEventData");
            assertThat(records.get(i).path("eventName").asString(), data.path("objectSize").asLong(-1L),
                    equalTo(sizes.get(i)));
        }
        assertThat(records.get(2).path("additionalEventData").path("bytesTransferredOut").asLong(), equalTo(2L));
        // A HEAD answers headers alone: no byte of the object goes out.
        assertThat(records.get(3).path("additionalEventData").path("bytesTransferredOut").asLong(-1L),
                equalTo(0L));
    }

    /**
     * A failed call counts the error document S3 answers with as sent, a HEAD too, which sends it to a GET alone:
     * S3's records of a failed HeadObject carry the size of the error a GetObject of the key is answered with.
     */
    @Test
    void aFailedCallRecordsTheErrorDocumentAsTransferredOut() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-error-" + suffix;
        given().when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        String logs = startTrail(suffix, bucket);
        int missingKey = given().when().get("/" + bucket + "/missing.txt").then().statusCode(404)
                .extract().asByteArray().length;
        given().when().head("/" + bucket + "/missing.txt").then().statusCode(404);
        int missingPolicy = given().when().get("/" + bucket + "?policy").then().statusCode(404)
                .extract().asByteArray().length;

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("GetObject", "HeadObject", "GetBucketPolicy"));
        List<Integer> sizes = List.of(missingKey, missingKey, missingPolicy);
        for (int i = 0; i < records.size(); i++) {
            assertThat(records.get(i).path("eventName").asString(), records.get(i).path("errorCode").asString(""),
                    not(equalTo("")));
            assertThat(records.get(i).path("eventName").asString(),
                    records.get(i).path("additionalEventData").path("bytesTransferredOut").asLong(-1L),
                    equalTo((long) sizes.get(i)));
        }
    }

    @Test
    void writesRecordTheEncryptionTheyAppliedAndTheAclTheyGranted() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-s3-sse-" + suffix;
        given().header("x-amz-object-ownership", "ObjectWriter").when().put("/" + bucket).then().statusCode(200);
        removeBucketAfterTest(bucket);
        String logs = startTrail(suffix, bucket);
        given().body("a").when().put("/" + bucket + "/default.txt").then().statusCode(200);
        given().header("x-amz-server-side-encryption", "AES256").body("a")
                .when().put("/" + bucket + "/explicit.txt").then().statusCode(200);
        given().header("x-amz-acl", "bucket-owner-full-control").body("a")
                .when().put("/" + bucket + "/owner.txt").then().statusCode(200);
        given().header("x-amz-acl", "bucket-owner-read").body("a")
                .when().put("/" + bucket + "/granted.txt").then().statusCode(200);
        given().filter(SIGNED).header("x-amz-acl", "private").when().put("/" + bucket + "/granted.txt?acl")
                .then().statusCode(200);
        given().header("x-amz-acl", "private").when().put("/" + bucket + "?acl").then().statusCode(200);
        given().header("x-amz-copy-source", "/" + bucket + "/default.txt").when().put("/" + bucket + "/copy.txt")
                .then().statusCode(200);
        given().when().post("/" + bucket + "/m.bin?uploads").then().statusCode(200);
        given().when().get("/" + bucket + "/default.txt").then().statusCode(200);

        List<JsonNode> records = records(logs, bucket);
        assertThat(names(records), contains("PutObject", "PutObject", "PutObject", "PutObject", "PutObjectAcl",
                "PutBucketAcl", "CopyObject", "CreateMultipartUpload", "GetObject"));
        List<String> sse = List.of("Default_SSE_S3", "SSE_S3", "Default_SSE_S3", "Default_SSE_S3", "", "", 
                "Default_SSE_S3", "Default_SSE_S3", "");
        List<Boolean> acl = List.of(false, false, false, true, true, true, false, false, false);
        for (int i = 0; i < records.size(); i++) {
            JsonNode data = records.get(i).path("additionalEventData");
            String name = i + " " + records.get(i).path("eventName").asString();
            assertThat(name, data.path("SSEApplied").asString(""), equalTo(sse.get(i)));
            assertThat(name, data.has("aclRequired"), equalTo(acl.get(i)));
            if (acl.get(i)) {
                assertThat(name, data.path("aclRequired").asString(), equalTo("Yes"));
            }
        }
        assertThat(String.join(",", records.get(4).path("additionalEventData").propertyNames()),
                equalTo("SignatureVersion,aclRequired,bytesTransferredIn,startTime,AuthenticationMethod,"
                        + "endTime,x-amz-id-2,httpStatusCode,bytesTransferredOut"));
    }

    private static String objectPrefix(JsonNode record) {
        for (JsonNode resource : record.path("resources")) {
            if ("AWS::S3::Object".equals(resource.path("type").asString())) {
                return resource.path("ARNPrefix").asString(null);
            }
        }
        return null;
    }

    private String startTrail(String suffix, String bucket) {
        String logs = "ct-s3-logs-" + suffix;
        given().when().put("/" + logs).then().statusCode(200);
        removeBucketAfterTest(logs);
        CloudTrailRequests.startS3Trail(cleanup, null, "ct-s3-" + suffix, logs, bucket);
        return logs;
    }

    private void removeBucketAfterTest(String bucket) {
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth("test", "s3"), bucket));
    }

    /** The records naming {@code bucket}, in the order the trail buffered them, from every delivered file. */
    private List<JsonNode> records(String logs, String bucket) throws IOException {
        writer.flushNow();
        List<JsonNode> records = CloudTrailLogFiles.records(logs).stream()
                .filter(record -> bucket.equals(record.path("requestParameters").path("bucketName").asString()))
                .toList();
        assertThat(records, not(empty()));
        return records;
    }

    private static JsonNode json(String text) {
        return JacksonConfig.jsonMapper().readTree(text);
    }

    private static List<String> names(List<JsonNode> records) {
        return records.stream().map(record -> record.path("eventName").asString()).toList();
    }
}
