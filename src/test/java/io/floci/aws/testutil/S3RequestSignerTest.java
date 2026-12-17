package io.floci.aws.testutil;

import io.floci.aws.testing.ParallelLocks;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;

import java.net.URI;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@ResourceLock(ParallelLocks.PORTS)
class S3RequestSignerTest {

    private static final S3RequestSigner SIGNER =
            S3RequestSigner.signedAs("AKIDEXAMPLE", "secret").signedAt(Instant.parse("2026-10-17T00:00:00Z"));

    @Test
    void presignedQuerySignsTheUrisOwnQueryAndLeadsWithIt() throws Exception {
        URI plain = URI.create("http://localhost:4566/bucket/key");
        URI part = URI.create("http://localhost:4566/bucket/key?partNumber=1&uploadId=abc");

        String plainQuery = SIGNER.presignedQuery("PUT", plain, 300);
        String partQuery = SIGNER.presignedQuery("PUT", part, 300);

        assertTrue(partQuery.startsWith("partNumber=1&uploadId=abc&X-Amz-Algorithm="), partQuery);
        assertEquals(plainQuery.substring(0, plainQuery.indexOf("&X-Amz-Signature=")),
                partQuery.substring("partNumber=1&uploadId=abc&".length(), partQuery.indexOf("&X-Amz-Signature=")));
        assertNotEquals(signature(plainQuery), signature(partQuery), "the upload id is part of what is signed");
    }

    @Test
    void presignedQueryRefusesAUriThatIsAlreadyPresigned() throws Exception {
        URI uri = URI.create("http://localhost:4566/bucket/key");
        URI presigned = URI.create(uri + "?" + SIGNER.presignedQuery("GET", uri, 300));

        IllegalArgumentException e =
                assertThrows(IllegalArgumentException.class, () -> SIGNER.presignedQuery("GET", presigned, 300));
        assertTrue(e.getMessage().contains("X-Amz-Algorithm"), e.getMessage());
    }

    /** The example of "Example: Browser-Based Upload using HTTP POST (Using AWS Signature Version 4)". */
    @Test
    void postPolicySignatureMatchesTheS3UserGuideExample() {
        String policy =
                "eyAiZXhwaXJhdGlvbiI6ICIyMDE1LTEyLTMwVDEyOjAwOjAwLjAwMFoiLA0KICAiY29uZGl0aW9ucyI6IFsNCiAgICB7ImJ1"
                + "Y2tldCI6ICJzaWd2NGV4YW1wbGVidWNrZXQifSwNCiAgICBbInN0YXJ0cy13aXRoIiwgIiRrZXkiLCAidXNlci91c2VyMS8i"
                + "XSwNCiAgICB7ImFjbCI6ICJwdWJsaWMtcmVhZCJ9LA0KICAgIHsic3VjY2Vzc19hY3Rpb25fcmVkaXJlY3QiOiAiaHR0cDov"
                + "L3NpZ3Y0ZXhhbXBsZWJ1Y2tldC5zMy5hbWF6b25hd3MuY29tL3N1Y2Nlc3NmdWxfdXBsb2FkLmh0bWwifSwNCiAgICBbInN0"
                + "YXJ0cy13aXRoIiwgIiRDb250ZW50LVR5cGUiLCAiaW1hZ2UvIl0sDQogICAgeyJ4LWFtei1tZXRhLXV1aWQiOiAiMTQzNjUx"
                + "MjM2NTEyNzQifSwNCiAgICB7IngtYW16LXNlcnZlci1zaWRlLWVuY3J5cHRpb24iOiAiQUVTMjU2In0sDQogICAgWyJzdGFy"
                + "dHMtd2l0aCIsICIkeC1hbXotbWV0YS10YWciLCAiIl0sDQoNCiAgICB7IngtYW16LWNyZWRlbnRpYWwiOiAiQUtJQUlPU0ZP"
                + "RE5ON0VYQU1QTEUvMjAxNTEyMjkvdXMtZWFzdC0xL3MzL2F3czRfcmVxdWVzdCJ9LA0KICAgIHsieC1hbXotYWxnb3JpdGht"
                + "IjogIkFXUzQtSE1BQy1TSEEyNTYifSwNCiAgICB7IngtYW16LWRhdGUiOiAiMjAxNTEyMjlUMDAwMDAwWiIgfQ0KICBdDQp9";

        assertEquals("8afdbf4008c03f22c2cd3cdb72e4afbb1f6a588f3255ac628749a66d7f09699e",
                S3RequestSigner.postPolicySignature("AKIAIOSFODNN7EXAMPLE/20151229/us-east-1/s3/aws4_request",
                        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", policy));
    }

    private static String signature(String query) {
        return query.substring(query.indexOf("&X-Amz-Signature=") + "&X-Amz-Signature=".length());
    }
}
