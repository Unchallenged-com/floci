package io.floci.aws.services.s3;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;

@QuarkusTest
class S3BucketErrorResponseIntegrationTest {

    private static final String DECLARATION = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";

    /**
     * S3's error document as S3 sends it, as captured in 2026: the declaration on its own line, then the error, ending
     * with the request ID S3 answers in {@code x-amz-request-id} and the extended request ID it answers in
     * {@code x-amz-id-2}, as {@code HostId}.
     */
    @Test
    void anErrorDocumentEndsWithTheRequestIdsItIsAnsweredWith() {
        String bucket = "error-response-host-id";
        given().when().put("/" + bucket).then().statusCode(200);

        Response missingKey = given().when().get("/" + bucket + "/missing-key.txt").then().statusCode(404)
                .extract().response();
        assertThat(missingKey.header("x-amz-request-id"), matchesPattern("[0-9A-Z]{16}"));
        assertThat(missingKey.asString(), equalTo(DECLARATION + "<Error><Code>NoSuchKey</Code>"
                + "<Message>The specified key does not exist.</Message><Key>missing-key.txt</Key>"
                + ids(missingKey) + "</Error>"));
        // S3's records count NoSuchKey's document as 195 bytes, the key and the extended request ID.
        assertThat(missingKey.asByteArray().length, equalTo(195 + "missing-key.txt".length()
                + missingKey.header("x-amz-id-2").getBytes(StandardCharsets.UTF_8).length));

        Response missingBucket = given().when().get("/" + bucket + "-absent").then().statusCode(404)
                .extract().response();
        assertThat(missingBucket.asString(), equalTo(DECLARATION + "<Error><Code>NoSuchBucket</Code>"
                + "<Message>The specified bucket does not exist</Message><BucketName>" + bucket
                + "-absent</BucketName>" + ids(missingBucket) + "</Error>"));
        given().when().delete("/" + bucket).then().statusCode(204);
    }

    /**
     * A refusal a filter answers before S3 serves the request is the same document, its message's apostrophes left
     * as S3 writes them: "the region 'us-east-1' is wrong" in the documents captured in 2026.
     */
    @Test
    void aFilterRefusalIsTheSameDocumentWithItsMessageAsWritten() {
        Response refused = given()
                .header("Authorization", "AWS4-HMAC-SHA256 Credential=test/20260617/polygondwanaland-west-1/s3/"
                        + "aws4_request, SignedHeaders=host, Signature=abc")
                .when().get("/error-response-region").then().statusCode(400).extract().response();
        assertThat(refused.asString(), startsWith(DECLARATION + "<Error><Code>AuthorizationHeaderMalformed</Code>"
                + "<Message>The authorization header is malformed; the region 'polygondwanaland-west-1' is wrong;"));
        assertThat(refused.asString(), endsWith(ids(refused) + "</Error>"));
    }

    /** The {@code RequestId} and {@code HostId} elements that end the error document {@code response} carries. */
    private static String ids(Response response) {
        return "<RequestId>" + response.header("x-amz-request-id") + "</RequestId><HostId>"
                + response.header("x-amz-id-2") + "</HostId>";
    }

    @Test
    void missingBucketIncludesBucketNameForBucketAndObjectRequests() {
        String bucket = "error-response-missing-bucket";

        given().when().get("/" + bucket).then().statusCode(404)
                .body(containsString("<Code>NoSuchBucket</Code>"))
                .body(containsString("<BucketName>" + bucket + "</BucketName>"));

        given().when().get("/" + bucket + "/key").then().statusCode(404)
                .body(containsString("<Code>NoSuchBucket</Code>"))
                .body(containsString("<BucketName>" + bucket + "</BucketName>"));
    }

    @Test
    void noSuchBucketAndNoSuchUploadCarryAwsMessages() {
        String bucket = "error-message-bucket";

        given().when().get("/" + bucket).then().statusCode(404)
                .body(containsString("<Code>NoSuchBucket</Code>"))
                .body(containsString("<Message>The specified bucket does not exist</Message>"));

        given().when().put("/" + bucket).then().statusCode(200);
        given().when().delete("/" + bucket + "/key?uploadId=missing").then().statusCode(404)
                .body(containsString("<Code>NoSuchUpload</Code>"))
                .body(containsString("<Message>The specified upload does not exist. The upload ID may be invalid, "
                        + "or the upload may have been aborted or completed.</Message>"));
        given().when().delete("/" + bucket).then().statusCode(204);
    }

    @Test
    void bucketNotEmptyMessageDependsOnVersioningState() {
        String plain = "error-message-not-empty";
        given().when().put("/" + plain).then().statusCode(200);
        given().body("data").when().put("/" + plain + "/key").then().statusCode(200);
        given().when().delete("/" + plain).then().statusCode(409)
                .body(containsString("<Code>BucketNotEmpty</Code>"))
                .body(containsString("<Message>The bucket you tried to delete is not empty</Message>"));
        given().when().delete("/" + plain + "/key").then().statusCode(204);
        given().when().delete("/" + plain).then().statusCode(204);

        String versioned = "error-message-not-empty-versioned";
        given().when().put("/" + versioned).then().statusCode(200);
        given().contentType("application/xml")
                .body("<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>")
                .when().put("/" + versioned + "?versioning").then().statusCode(200);
        given().when().delete("/" + versioned + "/never-written").then().statusCode(204);
        given().when().delete("/" + versioned).then().statusCode(409)
                .body(containsString("<Code>BucketNotEmpty</Code>"))
                .body(containsString("<Message>The bucket you tried to delete is not empty. "
                        + "You must delete all versions in the bucket.</Message>"));
    }

    @Test
    void invalidAnnotationPrefixMessage() {
        String bucket = "error-message-annotation-prefix";
        given().when().put("/" + bucket).then().statusCode(200);
        given().body("data").when().put("/" + bucket + "/key").then().statusCode(200);
        given().when().get("/" + bucket + "/key?annotation&annotation-prefix=bad%20prefix")
                .then().statusCode(400).body(containsString("<Code>InvalidPrefix</Code>"))
                .body(containsString("<Message>The annotation prefix you have provided is invalid.</Message>"));
    }

    @Test
    void bucketConfigurationErrorsIncludeBucketName() {
        String bucket = "error-response-config-bucket";
        given().when().put("/" + bucket).then().statusCode(200);

        given().when().get("/" + bucket + "?tagging").then().statusCode(404)
                .body(containsString("<Code>NoSuchTagSet</Code>"))
                .body(containsString("<BucketName>" + bucket + "</BucketName>"));

        given().when().get("/" + bucket + "?policy").then().statusCode(404)
                .body(containsString("<Code>NoSuchBucketPolicy</Code>"))
                .body(containsString("<BucketName>" + bucket + "</BucketName>"));

        given().body("data").when().put("/" + bucket + "/key").then().statusCode(200);
        given().when().delete("/" + bucket).then().statusCode(409)
                .body(containsString("<Code>BucketNotEmpty</Code>"))
                .body(containsString("<BucketName>" + bucket + "</BucketName>"));

        given().when().delete("/" + bucket + "/key").then().statusCode(204);
        given().when().delete("/" + bucket).then().statusCode(204);
    }

    @Test
    void missingCorsConfigurationIncludesBucketNameButMissingMetricsDoesNot() {
        String bucket = "error-response-cors-bucket";
        String corsXml = "<CORSConfiguration><CORSRule><AllowedOrigin>*</AllowedOrigin>"
                + "<AllowedMethod>GET</AllowedMethod></CORSRule></CORSConfiguration>";
        given().when().put("/" + bucket).then().statusCode(200);

        given().when().get("/" + bucket + "?cors").then().statusCode(404)
                .body(containsString("<Code>NoSuchCORSConfiguration</Code>"))
                .body(containsString("<BucketName>" + bucket + "</BucketName>"));

        given().contentType("application/xml").body(corsXml)
                .when().put("/" + bucket + "?cors").then().statusCode(200);
        given().when().delete("/" + bucket + "?cors").then().statusCode(204);
        given().when().get("/" + bucket + "?cors").then().statusCode(404)
                .body(containsString("<Code>NoSuchCORSConfiguration</Code>"))
                .body(containsString("<BucketName>" + bucket + "</BucketName>"));

        given().when().get("/" + bucket + "?metrics&id=absent").then().statusCode(404)
                .body(containsString("<Code>NoSuchConfiguration</Code>"))
                .body(not(containsString("<BucketName>")));

        given().when().delete("/" + bucket).then().statusCode(204);
    }

    @Test
    void objectAndRequestErrorsDoNotIncludeBucketName() {
        String bucket = "error-response-object-bucket";
        given().when().put("/" + bucket).then().statusCode(200);

        given().when().get("/" + bucket + "/missing-key").then().statusCode(404)
                .body(containsString("<Code>NoSuchKey</Code>"))
                .body(not(containsString("<BucketName>")));

        given().when().post("/" + bucket).then().statusCode(400)
                .body(containsString("<Code>InvalidArgument</Code>"))
                .body(not(containsString("<BucketName>")));

        given().when().delete("/" + bucket).then().statusCode(204);
    }

    @Test
    void virtualHostedMissingBucketUsesResolvedName() {
        String bucket = "error-response-vhost-bucket";

        given().header("Host", bucket + ".localhost").when().get("/").then().statusCode(404)
                .body(containsString("<Code>NoSuchBucket</Code>"))
                .body(containsString("<BucketName>" + bucket + "</BucketName>"));
    }

    @Test
    void multipartPreconditionErrorRetainsCondition() {
        String bucket = "error-response-multipart-bucket";
        String key = "key";
        given().when().put("/" + bucket).then().statusCode(200);
        String eTag = given().body("existing").when().put("/" + bucket + "/" + key)
                .then().statusCode(200).extract().header("ETag");
        String uploadId = given().when().post("/" + bucket + "/" + key + "?uploads")
                .then().statusCode(200).extract().xmlPath().getString("InitiateMultipartUploadResult.UploadId");
        String completeXml = "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber>"
                + "<ETag>unused</ETag></Part></CompleteMultipartUpload>";

        given().header("If-Match", "wrong-etag").body(completeXml)
                .when().post("/" + bucket + "/" + key + "?uploadId=" + uploadId)
                .then().statusCode(412)
                .body(containsString("<Code>PreconditionFailed</Code>"))
                .body(containsString("<Condition>If-Match</Condition>"))
                .body(not(containsString("<BucketName>")));
        given().header("If-None-Match", eTag).body(completeXml)
                .when().post("/" + bucket + "/" + key + "?uploadId=" + uploadId)
                .then().statusCode(412)
                .body(containsString("<Condition>If-None-Match</Condition>"));

        given().when().delete("/" + bucket + "/" + key + "?uploadId=" + uploadId).then().statusCode(204);
        given().when().delete("/" + bucket + "/" + key).then().statusCode(204);
        given().when().delete("/" + bucket).then().statusCode(204);
    }
}
