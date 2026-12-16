package io.floci.aws.services.iam;

import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.TrustedProxyIamEnforcementProfile;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.net.URI;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;

/**
 * {@code aws:SecureTransport}, "whether the request was sent using TLS", behind a reverse proxy that terminates TLS
 * and that Quarkus's proxy settings trust: the scheme it forwards in {@code X-Forwarded-Proto} is the one the client
 * used. The tests reach Floci over plain HTTP from the loopback address, which the profile trusts as the proxy.
 */
@QuarkusTest
@TestProfile(TrustedProxyIamEnforcementProfile.class)
class RequestTransportTrustedProxyIntegrationTest {
    private static final String ACCOUNT = "111111111111";

    @TestHTTPResource("/")
    URI baseUri;
    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void secureTransportIsTheSchemeATrustedProxyForwards() {
        UserCredentials keys = user(allowListUsers("{\"Bool\":{\"aws:SecureTransport\":\"true\"}}"));
        listUsers(keys).header("X-Forwarded-Proto", "https").when().post("/").then().statusCode(200);
        listUsers(keys).header("X-Forwarded-Proto", "http").when().post("/").then().statusCode(403);
        listUsers(keys).when().post("/").then().statusCode(403);
    }

    /** The guide's Boolean example denies a request "if the request is not over SSL". */
    @Test
    void aTlsOnlyDenyLetsThroughWhatATrustedProxyReceivedOverTls() {
        String name = "transport-proxy-user-" + suffix();
        UserCredentials keys = user(name, allowListUsers(null));
        EnforcementFixtures.putUserPolicy(baseUri.getPort(), auth(ACCOUNT, "iam"), name, "tls", """
                {"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*",
                "Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}""");
        listUsers(keys).header("X-Forwarded-Proto", "https").when().post("/").then().statusCode(200);
        listUsers(keys).header("X-Forwarded-Proto", "http").when().post("/").then().statusCode(403);
    }

    private static String allowListUsers(String condition) {
        return "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"iam:ListUsers\","
                + "\"Resource\":\"*\"" + (condition == null ? "" : ",\"Condition\":" + condition) + "}]}";
    }

    private RequestSpecification listUsers(UserCredentials keys) {
        return given().port(baseUri.getPort()).contentType("application/x-www-form-urlencoded")
                .formParam("Action", "ListUsers").formParam("Version", "2010-05-08")
                .header("Authorization", auth(keys.accessKeyId(), "iam"));
    }

    private UserCredentials user(String policy) {
        return user("transport-proxy-user-" + suffix(), policy);
    }

    private UserCredentials user(String name, String policy) {
        UserCredentials keys = EnforcementFixtures.createUser(cleanup, baseUri.getPort(), auth(ACCOUNT, "iam"), name);
        EnforcementFixtures.putUserPolicy(baseUri.getPort(), auth(ACCOUNT, "iam"), name, "base", policy);
        return keys;
    }

    private static String suffix() {
        return UUID.randomUUID().toString().substring(0, 8);
    }
}
