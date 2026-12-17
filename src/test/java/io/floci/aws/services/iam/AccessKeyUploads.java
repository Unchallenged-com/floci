package io.floci.aws.services.iam;

import io.floci.aws.testutil.S3RequestSigner;
import io.restassured.RestAssured;
import io.restassured.response.Response;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Base64;

import static io.restassured.RestAssured.given;

/**
 * The S3 uploads a browser makes with an access key, in us-east-1: a PUT through a presigned URL, the CORS preflight
 * that goes before it, and a POST form whose policy the key signs.
 */
final class AccessKeyUploads {

    private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("yyyyMMdd").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter AMZ_DATE =
            DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);

    private AccessKeyUploads() {
    }

    /** A path-style URL presigned with the key for a PUT of {@code objectKey}, valid ten minutes. */
    static URI presignedPut(String accessKeyId, String secret, String bucket, String objectKey) {
        URI url = URI.create("http://localhost:" + RestAssured.port + "/" + bucket + "/" + objectKey);
        try {
            return URI.create(url + "?" + S3RequestSigner.signedAs(accessKeyId, secret)
                    .presignedQuery("PUT", url, 600));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** The preflight a browser sends to {@code url} before a cross-origin {@code method}. */
    static Response preflight(URI url, String method) {
        return given().urlEncodingEnabled(false)
                .header("Origin", "http://www.example.com")
                .header("Access-Control-Request-Method", method)
                .options(url);
    }

    static Response put(URI url) {
        return given().urlEncodingEnabled(false)
                .body("uploaded through a presigned URL".getBytes(StandardCharsets.UTF_8))
                .put(url);
    }

    /** A browser POST upload of {@code objectKey}, its policy signed with {@code secret}. */
    static Response postUpload(String bucket, String objectKey, String accessKeyId, String secret) {
        Instant now = Instant.now();
        String date = DATE.format(now);
        String policy = Base64.getEncoder().encodeToString("""
                {"expiration":"%s","conditions":[{"bucket":"%s"},{"key":"%s"}]}
                """.formatted(now.plus(Duration.ofHours(1)), bucket, objectKey).getBytes(StandardCharsets.UTF_8));
        String credential = accessKeyId + "/" + date + "/us-east-1/s3/aws4_request";
        return given()
                .multiPart("key", objectKey)
                .multiPart("policy", policy)
                .multiPart("x-amz-algorithm", "AWS4-HMAC-SHA256")
                .multiPart("x-amz-credential", credential)
                .multiPart("x-amz-date", AMZ_DATE.format(now))
                .multiPart("x-amz-signature", S3RequestSigner.postPolicySignature(credential, secret, policy))
                .multiPart("file", objectKey, "uploaded through a POST form".getBytes(StandardCharsets.UTF_8),
                        "text/plain")
                .post("/" + bucket);
    }
}
