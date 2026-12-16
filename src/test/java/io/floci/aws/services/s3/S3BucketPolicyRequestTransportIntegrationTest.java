package io.floci.aws.services.s3;

import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.S3EnforceAuthProfile;
import io.floci.aws.testing.S3TestClients;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.S3Exception;

import java.net.URI;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The global condition keys the IAM User Guide takes from the request itself, {@code aws:SourceIp}, "the requester's
 * IP address", and {@code aws:SecureTransport}, "whether the request was sent using TLS", in the bucket policy S3
 * evaluates itself for a signed request under {@code s3.enforce-auth}, with IAM enforcement off. The tests reach Floci
 * over plain HTTP from the loopback address, through no proxy Quarkus trusts, as the bucket owner, whom only an
 * explicit {@code Deny} refuses.
 */
@QuarkusTest
@TestProfile(S3EnforceAuthProfile.class)
class S3BucketPolicyRequestTransportIntegrationTest {
    private static final String LOOPBACK = "[\"127.0.0.0/8\",\"::1/128\"]";
    private static final String DOCUMENTATION_RANGE = "\"203.0.113.0/24\"";
    private static final String NOT_OVER_TLS = "{\"Bool\":{\"aws:SecureTransport\":\"false\"}}";

    @TestHTTPResource("/")
    URI baseUri;
    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    /** The guide's IP address example: "the request must come from the IP range" the policy names. */
    @Test
    void aBucketPolicyDeniesTheAddressTheRequestComesFrom() {
        try (S3Client owner = owner(Map.of())) {
            String bucket = bucketWithObject(owner);
            putDenyGetObject(owner, bucket, sourceIpIn(LOOPBACK));
            denied(() -> getObject(owner, bucket));
            putDenyGetObject(owner, bucket, sourceIpIn(DOCUMENTATION_RANGE));
            getObject(owner, bucket);
        }
    }

    @Test
    void sourceIpIsNotTakenFromAForwardedForHeader() {
        try (S3Client owner = owner(Map.of()); S3Client claimsAnother = owner(Map.of("X-Forwarded-For", "203.0.113.7"))) {
            String bucket = bucketWithObject(owner);
            putDenyGetObject(owner, bucket, sourceIpIn(LOOPBACK));
            denied(() -> getObject(claimsAnother, bucket));
        }
    }

    /** The guide's Boolean example denies a request "if the request is not over SSL". */
    @Test
    void aDenyOnSecureTransportFalseRefusesPlainHttp() {
        try (S3Client owner = owner(Map.of())) {
            String bucket = bucketWithObject(owner);
            putDenyGetObject(owner, bucket, NOT_OVER_TLS);
            denied(() -> getObject(owner, bucket));
        }
    }

    /** Without a proxy Quarkus trusts, the scheme a client claims in {@code X-Forwarded-Proto} is not the one it used. */
    @Test
    void secureTransportIsNotTakenFromAForwardedProtoHeader() {
        try (S3Client owner = owner(Map.of()); S3Client claimsTls = owner(Map.of("X-Forwarded-Proto", "https"))) {
            String bucket = bucketWithObject(owner);
            putDenyGetObject(owner, bucket, NOT_OVER_TLS);
            denied(() -> getObject(claimsTls, bucket));
        }
    }

    private S3Client owner(Map<String, String> headers) {
        return S3TestClients.signedAs(baseUri.getPort(), "test", "test", headers);
    }

    private String bucketWithObject(S3Client owner) {
        String bucket = "transport-keys-" + UUID.randomUUID().toString().substring(0, 8);
        owner.createBucket(request -> request.bucket(bucket));
        cleanup.register(() -> {
            try (S3Client client = owner(Map.of())) {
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

    private static void putDenyGetObject(S3Client owner, String bucket, String condition) {
        owner.putBucketPolicy(request -> request.bucket(bucket).policy(
                "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Deny\",\"Principal\":\"*\","
                        + "\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::" + bucket + "/*\",\"Condition\":"
                        + condition + "}]}"));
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
