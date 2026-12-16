package io.floci.aws.testing;

import io.quarkus.test.junit.QuarkusTestProfile;

import java.util.Map;

/**
 * IAM policy enforcement behind a reverse proxy that Quarkus trusts, for the classes that check what such a proxy
 * forwards about the request. The tests' own loopback connection stands for the proxy.
 *
 * <p>The overrides, and who relies on them:
 * <ul>
 *   <li>{@code floci.services.iam.enforcement-enabled=true} evaluates every request against the caller's IAM
 *   policies. {@code RequestTransportTrustedProxyIntegrationTest} asserts the decisions it makes.</li>
 *   <li>{@code quarkus.http.proxy.proxy-address-forwarding}, {@code quarkus.http.proxy.allow-x-forwarded} and
 *   {@code quarkus.http.proxy.trusted-proxies} take the scheme and address a proxy on the loopback forwards in
 *   {@code X-Forwarded-Proto} and {@code X-Forwarded-For}, as the CloudTrail page documents for a proxy.
 *   {@code RequestTransportTrustedProxyIntegrationTest} relies on them.</li>
 * </ul>
 */
public class TrustedProxyIamEnforcementProfile implements QuarkusTestProfile {

    @Override
    public Map<String, String> getConfigOverrides() {
        return Map.of(
                "floci.services.iam.enforcement-enabled", "true",
                "quarkus.http.proxy.proxy-address-forwarding", "true",
                "quarkus.http.proxy.allow-x-forwarded", "true",
                "quarkus.http.proxy.trusted-proxies", "127.0.0.0/8,::1/128");
    }
}
