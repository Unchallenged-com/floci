package io.floci.aws.testing;

import io.quarkus.test.junit.QuarkusTestProfile;

import java.util.Map;

/**
 * S3's own access checks behind a reverse proxy that Quarkus trusts, with IAM enforcement off, for the classes that
 * check what such a proxy forwards about the request to a bucket policy. The tests' own loopback connection stands for
 * the proxy.
 *
 * <p>The overrides, and who relies on them:
 * <ul>
 *   <li>{@code floci.services.s3.enforce-auth=true} makes S3 verify every signature and evaluate bucket policies
 *   itself. {@code S3BucketPolicyTrustedProxyIntegrationTest} asserts the decisions it makes.</li>
 *   <li>{@code floci.services.s3.global-bucket-namespace=true} lets a caller of another account reach a bucket, which
 *   only the bucket policy then lets it read. {@code S3BucketPolicyTrustedProxyIntegrationTest} relies on it.</li>
 *   <li>{@code quarkus.http.proxy.proxy-address-forwarding}, {@code quarkus.http.proxy.allow-x-forwarded} and
 *   {@code quarkus.http.proxy.trusted-proxies} take the scheme and address a proxy on the loopback forwards in
 *   {@code X-Forwarded-Proto} and {@code X-Forwarded-For}, as the CloudTrail page documents for a proxy.
 *   {@code S3BucketPolicyTrustedProxyIntegrationTest} relies on them.</li>
 * </ul>
 */
public class TrustedProxyS3EnforceAuthProfile implements QuarkusTestProfile {

    @Override
    public Map<String, String> getConfigOverrides() {
        return Map.of(
                "floci.services.s3.enforce-auth", "true",
                "floci.services.s3.global-bucket-namespace", "true",
                "quarkus.http.proxy.proxy-address-forwarding", "true",
                "quarkus.http.proxy.allow-x-forwarded", "true",
                "quarkus.http.proxy.trusted-proxies", "127.0.0.0/8,::1/128");
    }
}
