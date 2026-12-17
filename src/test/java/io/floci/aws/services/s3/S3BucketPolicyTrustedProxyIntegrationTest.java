package io.floci.aws.services.s3;

import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.S3TestClients;
import io.floci.aws.testing.TrustedProxyS3EnforceAuthProfile;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.S3Exception;

import java.net.URI;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * {@code aws:SecureTransport} and {@code aws:SourceIp} in the bucket policy S3 evaluates itself for a signed request
 * under {@code s3.enforce-auth}, with IAM enforcement off, behind a reverse proxy that terminates TLS and that
 * Quarkus's proxy settings trust: the scheme it forwards in {@code X-Forwarded-Proto} is the one the client used, and
 * the address it forwards in {@code X-Forwarded-For} the client's. The tests reach Floci over plain HTTP from the
 * loopback address, which the profile trusts as the proxy; each forwarding request also names, in
 * {@code X-Forwarded-Host}, the host its client signed for, as a proxy does.
 */
@QuarkusTest
@TestProfile(TrustedProxyS3EnforceAuthProfile.class)
class S3BucketPolicyTrustedProxyIntegrationTest {
    private static final String READER_ACCOUNT = "222233334444";
    private static final String LOOPBACK = "[\"127.0.0.0/8\",\"::1/128\"]";
    private static final String DOCUMENTATION_RANGE = "\"203.0.113.0/24\"";

    @TestHTTPResource("/")
    URI baseUri;
    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    private String readerArn;
    private UserCredentials readerKeys;

    /**
     * The S3 user guide's policy that "explicitly denies HTTP requests": every action on the bucket and its objects,
     * for every principal, when {@code aws:SecureTransport} is {@code false}.
     */
    @Test
    void theUserGuidesTlsOnlyPolicyRefusesOnlyWhatTheProxyReceivedOverHttp() {
        try (S3Client overTls = owner(forwarded("X-Forwarded-Proto", "https"));
             S3Client overHttp = owner(forwarded("X-Forwarded-Proto", "http"));
             S3Client direct = owner(Map.of())) {
            String bucket = bucketWithObject(overTls);
            overTls.putBucketPolicy(request -> request.bucket(bucket).policy("""
                    {"Version":"2012-10-17","Statement":[{"Sid":"RestrictToTLSRequestsOnly","Action":"s3:*",
                    "Effect":"Deny","Resource":["arn:aws:s3:::%1$s","arn:aws:s3:::%1$s/*"],
                    "Condition":{"Bool":{"aws:SecureTransport":"false"}},"Principal":"*"}]}""".formatted(bucket)));
            getObject(overTls, bucket);
            denied(() -> getObject(overHttp, bucket));
            denied(() -> getObject(direct, bucket));
            // The bucket owner's root manages its bucket policy whatever the policy denies, so it is not refused.
            overHttp.deleteBucketPolicy(request -> request.bucket(bucket));
        }
    }

    @Test
    void anAllowOnSecureTransportTrueAdmitsWhatTheProxyReceivedOverTls() {
        try (S3Client owner = owner(Map.of()); S3Client overTls = reader(forwarded("X-Forwarded-Proto", "https"));
             S3Client overHttp = reader(forwarded("X-Forwarded-Proto", "http"))) {
            String bucket = bucketWithObject(owner);
            putAllowReader(owner, bucket, "{\"Bool\":{\"aws:SecureTransport\":\"true\"}}");
            getObject(overTls, bucket);
            denied(() -> getObject(overHttp, bucket));
        }
    }

    /** The guide's IP address example: "the request must come from the IP range" the policy names. */
    @Test
    void anAllowOnSourceIpAdmitsTheAddressTheRequestComesFrom() {
        try (S3Client owner = owner(Map.of()); S3Client reader = reader(Map.of())) {
            String bucket = bucketWithObject(owner);
            putAllowReader(owner, bucket, sourceIpIn(LOOPBACK));
            getObject(reader, bucket);
            putAllowReader(owner, bucket, sourceIpIn(DOCUMENTATION_RANGE));
            denied(() -> getObject(reader, bucket));
        }
    }

    @Test
    void sourceIpIsTheAddressATrustedProxyForwards() {
        try (S3Client owner = owner(Map.of()); S3Client forwarded = reader(forwarded("X-Forwarded-For", "203.0.113.7"));
             S3Client direct = reader(Map.of())) {
            String bucket = bucketWithObject(owner);
            putAllowReader(owner, bucket, sourceIpIn(DOCUMENTATION_RANGE));
            getObject(forwarded, bucket);
            denied(() -> getObject(direct, bucket));
        }
    }

    /** What the proxy adds to a request it passes on: {@code header}, and the host its client signed for. */
    private Map<String, String> forwarded(String header, String value) {
        Map<String, String> headers = new HashMap<>();
        headers.put("X-Forwarded-Host", "localhost:" + baseUri.getPort());
        headers.put(header, value);
        return headers;
    }

    private S3Client owner(Map<String, String> headers) {
        return S3TestClients.signedAs(baseUri.getPort(), "test", "test", headers);
    }

    /** A user of another account, which reads the owner's bucket only where its bucket policy allows it. */
    private S3Client reader(Map<String, String> headers) {
        if (readerKeys == null) {
            String name = "proxy-reader-" + UUID.randomUUID().toString().substring(0, 8);
            readerKeys = EnforcementFixtures.createUser(cleanup, baseUri.getPort(), auth(READER_ACCOUNT, "iam"), name);
            readerArn = "arn:aws:iam::" + READER_ACCOUNT + ":user/" + name;
        }
        return S3TestClients.signedAs(baseUri.getPort(), readerKeys.accessKeyId(), readerKeys.secretAccessKey(),
                headers);
    }

    /** A bucket with one object, removed after the test over TLS, which the user guide's policy lets through. */
    private String bucketWithObject(S3Client owner) {
        String bucket = "proxy-transport-" + UUID.randomUUID().toString().substring(0, 8);
        owner.createBucket(request -> request.bucket(bucket));
        cleanup.register(() -> {
            try (S3Client client = owner(forwarded("X-Forwarded-Proto", "https"))) {
                client.deleteBucketPolicy(request -> request.bucket(bucket));
                S3TestClients.deleteBucket(client, bucket);
            }
        });
        owner.putObject(request -> request.bucket(bucket).key("object.txt"), RequestBody.fromString("hello"));
        return bucket;
    }

    private static String sourceIpIn(String ranges) {
        return "{\"IpAddress\":{\"aws:SourceIp\":" + ranges + "}}";
    }

    private void putAllowReader(S3Client owner, String bucket, String condition) {
        owner.putBucketPolicy(request -> request.bucket(bucket).policy(
                "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\""
                        + readerArn + "\"},\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::" + bucket
                        + "/*\",\"Condition\":" + condition + "}]}"));
    }

    private static void getObject(S3Client client, String bucket) {
        assertEquals("hello", client.getObjectAsBytes(request -> request.bucket(bucket).key("object.txt"))
                .asUtf8String());
    }

    private static void denied(Runnable operation) {
        S3Exception error = assertThrows(S3Exception.class, operation::run);
        assertEquals(403, error.statusCode());
        assertEquals("AccessDenied", error.awsErrorDetails().errorCode());
    }
}
