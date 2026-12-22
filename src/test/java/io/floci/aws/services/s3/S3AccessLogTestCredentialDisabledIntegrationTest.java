package io.floci.aws.services.s3;

import io.floci.aws.testing.UnsignedDisabledTestCredentialProfile;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;

import static io.restassured.RestAssured.given;
import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * With {@code floci.auth.test-credential-enabled=false}, a server access log names the requester of a request
 * signed with {@code test} as it names that of a key that exists nowhere, rather than as the account's root.
 * IAM enforcement refuses both, and a refused request is recorded as answered.
 */
@QuarkusTest
@TestProfile(UnsignedDisabledTestCredentialProfile.class)
class S3AccessLogTestCredentialDisabledIntegrationTest {

    private static final String KEY_AUTH =
            "AWS4-HMAC-SHA256 Credential=%s/20260101/us-east-1/s3/aws4_request, "
                    + "SignedHeaders=host, Signature=not-a-real-signature";
    // An account's ID used as its access key acts as that account's root, as Floci takes it.
    private static final String ROOT_AUTH = KEY_AUTH.formatted("000000000000");

    @Inject
    S3AccessLogs accessLogs;

    @Test
    void theRequesterOfTheTestCredentialIsRecordedAsOfAKeyThatExistsNowhere() {
        String source = "test-credential-logged";
        String target = "test-credential-logs";
        given().header("Authorization", ROOT_AUTH).when().put("/" + source).then().statusCode(200);
        given().header("Authorization", ROOT_AUTH).when().put("/" + target).then().statusCode(200);
        given()
                .header("Authorization", ROOT_AUTH)
                .body("<BucketLoggingStatus xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><LoggingEnabled>"
                        + "<TargetBucket>" + target + "</TargetBucket><TargetPrefix>logs/</TargetPrefix>"
                        + "</LoggingEnabled></BucketLoggingStatus>")
        .when()
                .put("/" + source + "?logging")
        .then()
                .statusCode(200);

        given().header("Authorization", KEY_AUTH.formatted("test"))
                .when().get("/" + source + "/test.txt").then().statusCode(403);
        given().header("Authorization", KEY_AUTH.formatted("AKIAUNKNOWNACCESSKEY"))
                .when().get("/" + source + "/unknown.txt").then().statusCode(403);

        List<String> lines = await("access records in " + target).atMost(Duration.ofSeconds(8)).until(() -> {
            accessLogs.deliver();
            return deliveredLines(target);
        }, found -> found.stream().filter(line -> line.contains(" REST.GET.OBJECT ")).count() >= 2);

        assertEquals(requester(lines, " REST.GET.OBJECT unknown.txt "),
                requester(lines, " REST.GET.OBJECT test.txt "));
    }

    private static List<String> deliveredLines(String bucket) {
        List<String> keys = given().header("Authorization", ROOT_AUTH).when().get("/" + bucket + "?list-type=2")
                .then().statusCode(200).extract().xmlPath().getList("ListBucketResult.Contents.Key", String.class);
        return keys.stream().flatMap(key -> given().header("Authorization", ROOT_AUTH)
                .when().get("/" + bucket + "/" + key).then().statusCode(200).extract().asString().lines()).toList();
    }

    // The requester is a record's sixth field, after the owner, the bucket, the bracketed time and the remote IP.
    private static String requester(List<String> lines, String operation) {
        List<String> matching = lines.stream().filter(line -> line.contains(operation)).toList();
        assertEquals(1, matching.size(), lines.toString());
        return matching.get(0).split(" ")[5];
    }
}
