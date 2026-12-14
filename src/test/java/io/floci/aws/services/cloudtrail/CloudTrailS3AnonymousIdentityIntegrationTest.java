package io.floci.aws.services.cloudtrail;

import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.floci.aws.testutil.S3RequestSigner;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.RestAssured;
import io.restassured.path.xml.XmlPath;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Configuration;
import software.amazon.awssdk.services.s3.presigner.S3Presigner;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.zip.GZIPInputStream;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * An unsigned S3 request is recorded with the anonymous caller CloudTrail names, not as one of the
 * account's identities; a presigned one as its signer, authenticated by its query string.
 */
@QuarkusTest
class CloudTrailS3AnonymousIdentityIntegrationTest {

    private static final String CT_TARGET = "CloudTrail_20131101.";
    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();
    private static final String IAM_AUTH = "AWS4-HMAC-SHA256 Credential=test/20260101/us-east-1/iam/aws4_request, "
            + "SignedHeaders=host, Signature=abc";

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
    void anUnsignedRequestIsRecordedAsTheAnonymousAccount() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String sourceBucket = "anon-source-" + suffix;
        String destBucket = "anon-dest-" + suffix;
        startTrail("anon-" + suffix, destBucket, sourceBucket);

        given().body("public").when().put("/" + sourceBucket + "/public.txt").then().statusCode(200);
        given().when().get("/" + sourceBucket + "/public.txt").then().statusCode(200);
        given().when().get("/" + sourceBucket + "/missing.txt").then().statusCode(404);
        writer.flushNow();

        List<JsonNode> records = records(destBucket, sourceBucket);
        JsonNode read = only(records, "GetObject", false);
        JsonNode identity = read.path("userIdentity");
        assertEquals("AWSAccount", identity.path("type").asString(), read.toString());
        assertEquals("", identity.path("principalId").asString(null), read.toString());
        assertEquals("anonymous", identity.path("accountId").asString(), read.toString());
        assertFalse(identity.has("arn"), read.toString());
        assertFalse(identity.has("userName"), read.toString());
        assertFalse(identity.has("accessKeyId"), read.toString());
        assertTrue(read.hasNonNull("sharedEventID"), read.toString());
        assertFalse(read.path("additionalEventData").has("SignatureVersion"), read.toString());
        assertFalse(read.path("additionalEventData").has("AuthenticationMethod"), read.toString());
        assertTrue(read.path("additionalEventData").has("bytesTransferredOut"), read.toString());

        JsonNode missing = only(records, "GetObject", true);
        assertEquals("NoSuchKey", missing.path("errorCode").asString(), missing.toString());
        assertEquals("AWSAccount", missing.path("userIdentity").path("type").asString(), missing.toString());
        assertEquals("ANONYMOUS_PRINCIPAL", missing.path("userIdentity").path("accountId").asString(),
                missing.toString());
        assertFalse(missing.has("sharedEventID"), missing.toString());
    }

    @Test
    void aSignedRequestKeepsItsCallerAndSignature() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String sourceBucket = "signed-source-" + suffix;
        String destBucket = "signed-dest-" + suffix;
        String userName = "signer-" + suffix;
        startTrail("signed-" + suffix, destBucket, sourceBucket);
        String[] key = accessKey(userName);
        String keyId = key[0];
        String secret = key[1];

        given().filter(S3RequestSigner.signedAs(keyId, secret)).body("signed")
                .when().put("/" + sourceBucket + "/signed.txt").then().statusCode(200);
        writer.flushNow();

        JsonNode put = only(records(destBucket, sourceBucket), "PutObject", false);
        assertEquals("IAMUser", put.path("userIdentity").path("type").asString(), put.toString());
        assertEquals(userName, put.path("userIdentity").path("userName").asString(), put.toString());
        assertEquals("SigV4", put.path("additionalEventData").path("SignatureVersion").asString(), put.toString());
        assertFalse(put.has("sharedEventID"), put.toString());
    }

    @Test
    void anUnsignedBucketCallIsRecordedAsTheAnonymousAccount() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String sourceBucket = "anon-mgmt-source-" + suffix;
        String destBucket = "anon-mgmt-dest-" + suffix;
        startTrail("anon-mgmt-" + suffix, destBucket, sourceBucket);

        given().when().get("/" + sourceBucket + "?versioning").then().statusCode(200);
        given().when().get("/" + sourceBucket + "?policy").then().statusCode(404);
        writer.flushNow();

        List<JsonNode> records = records(destBucket, sourceBucket);
        for (JsonNode call : List.of(only(records, "GetBucketVersioning", false),
                only(records, "GetBucketPolicy", true))) {
            JsonNode identity = call.path("userIdentity");
            assertEquals("AWSAccount", identity.path("type").asString(), call.toString());
            assertEquals("", identity.path("principalId").asString(null), call.toString());
            assertEquals("anonymous", identity.path("accountId").asString(), call.toString());
            assertFalse(identity.has("arn"), call.toString());
            assertTrue(call.hasNonNull("sharedEventID"), call.toString());
            assertFalse(call.path("additionalEventData").has("SignatureVersion"), call.toString());
            assertFalse(call.path("additionalEventData").has("AuthenticationMethod"), call.toString());
        }
    }

    @Test
    void aPresignedRequestIsRecordedAsItsSignerAuthenticatedByItsQueryString() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String sourceBucket = "presigned-source-" + suffix;
        String destBucket = "presigned-dest-" + suffix;
        String userName = "presigner-" + suffix;
        startTrail("presigned-" + suffix, destBucket, sourceBucket);
        String[] key = accessKey(userName);
        given().body("presigned").when().put("/" + sourceBucket + "/presigned.txt").then().statusCode(200);

        try (S3Presigner presigner = presigner(key[0], key[1])) {
            URI read = URI.create(presigner.presignGetObject(r -> r.signatureDuration(Duration.ofMinutes(10))
                    .getObjectRequest(o -> o.bucket(sourceBucket).key("presigned.txt"))).url().toString());
            URI upload = URI.create(presigner.presignCreateMultipartUpload(r -> r
                    .signatureDuration(Duration.ofMinutes(10))
                    .createMultipartUploadRequest(o -> o.bucket(sourceBucket).key("upload.bin"))).url().toString());
            given().urlEncodingEnabled(false).when().get(read).then().statusCode(200);
            given().urlEncodingEnabled(false).when().post(upload).then().statusCode(200);
        }
        writer.flushNow();

        List<JsonNode> records = records(destBucket, sourceBucket);
        for (JsonNode call : List.of(only(records, "GetObject", false),
                only(records, "CreateMultipartUpload", false))) {
            assertEquals("IAMUser", call.path("userIdentity").path("type").asString(), call.toString());
            assertEquals(userName, call.path("userIdentity").path("userName").asString(), call.toString());
            assertEquals(key[0], call.path("userIdentity").path("accessKeyId").asString(), call.toString());
            assertEquals("SigV4", call.path("additionalEventData").path("SignatureVersion").asString(),
                    call.toString());
            assertEquals("QueryString", call.path("additionalEventData").path("AuthenticationMethod").asString(),
                    call.toString());
            assertFalse(call.has("sharedEventID"), call.toString());
        }
    }

    /** A new IAM user's access key ID and secret. */
    private static String[] accessKey(String userName) {
        given().formParam("Action", "CreateUser").formParam("UserName", userName)
                .header("Authorization", IAM_AUTH).when().post("/").then().statusCode(200);
        XmlPath key = given().formParam("Action", "CreateAccessKey").formParam("UserName", userName)
                .header("Authorization", IAM_AUTH).when().post("/").then().statusCode(200).extract().xmlPath();
        return new String[] {
            key.getString("CreateAccessKeyResponse.CreateAccessKeyResult.AccessKey.AccessKeyId"),
            key.getString("CreateAccessKeyResponse.CreateAccessKeyResult.AccessKey.SecretAccessKey")
        };
    }

    private static S3Presigner presigner(String accessKeyId, String secret) {
        return S3Presigner.builder()
                .region(Region.US_EAST_1)
                .endpointOverride(URI.create("http://localhost:" + RestAssured.port))
                .serviceConfiguration(S3Configuration.builder().pathStyleAccessEnabled(true).build())
                .credentialsProvider(StaticCredentialsProvider.create(AwsBasicCredentials.create(accessKeyId, secret)))
                .build();
    }

    private void startTrail(String trailName, String destBucket, String sourceBucket) {
        for (String bucket : List.of(sourceBucket, destBucket)) {
            given().when().put("/" + bucket).then().statusCode(200);
            cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth("test", "s3"), bucket));
        }
        cloudTrail("CreateTrail", "{\"Name\":\"" + trailName + "\",\"S3BucketName\":\"" + destBucket + "\"}");
        // The trail records every management event of the account: it outlives the class on the shared
        // emulator unless deleted, which runs before its buckets are emptied.
        cleanup.register(() -> cloudTrail("DeleteTrail", "{\"Name\":\"" + trailName + "\"}"));
        cloudTrail("PutEventSelectors", "{\"TrailName\":\"" + trailName + "\",\"EventSelectors\":[{\"ReadWriteType\":"
                + "\"All\",\"DataResources\":[{\"Type\":\"AWS::S3::Object\",\"Values\":[\"arn:aws:s3:::"
                + sourceBucket + "/\"]}]}]}");
        cloudTrail("StartLogging", "{\"Name\":\"" + trailName + "\"}");
    }

    private static void cloudTrail(String action, String body) {
        given().header("X-Amz-Target", CT_TARGET + action).contentType("application/x-amz-json-1.1").body(body)
                .when().post("/").then().statusCode(200);
    }

    /** The records delivered to {@code destBucket} for requests on {@code sourceBucket}. */
    private static List<JsonNode> records(String destBucket, String sourceBucket) throws Exception {
        String listing = given().when().get("/" + destBucket + "?list-type=2").then().statusCode(200)
                .extract().asString();
        List<JsonNode> records = new ArrayList<>();
        for (String logKey : XmlPath.from(listing).getList("ListBucketResult.Contents.Key", String.class)) {
            byte[] gz = given().when().get("/" + destBucket + "/" + logKey).then().statusCode(200)
                    .extract().asByteArray();
            try (GZIPInputStream in = new GZIPInputStream(new ByteArrayInputStream(gz))) {
                for (JsonNode record : MAPPER.readTree(in.readAllBytes()).path("Records")) {
                    if (sourceBucket.equals(record.path("requestParameters").path("bucketName").asString())) {
                        records.add(record);
                    }
                }
            }
        }
        return records;
    }

    private static JsonNode only(List<JsonNode> records, String eventName, boolean failed) {
        List<JsonNode> found = records.stream()
                .filter(record -> eventName.equals(record.path("eventName").asString()))
                .filter(record -> record.has("errorCode") == failed)
                .toList();
        assertEquals(1, found.size(), eventName + " in " + records);
        return found.getFirst();
    }
}
