package io.floci.aws.services.sns;

import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;

/**
 * DeleteTopic is idempotent: "deleting a topic that does not exist does not result in an error"
 * (SNS API reference, DeleteTopic).
 */
@QuarkusTest
class SnsDeleteTopicIntegrationTest {

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void queryProtocolDeletesAMissingTopicWithoutError() {
        given()
            .contentType("application/x-www-form-urlencoded")
            .formParam("Action", "DeleteTopic")
            .formParam("Version", "2010-03-31")
            .formParam("TopicArn", missingTopicArn())
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .body(containsString("<DeleteTopicResponse"))
            .body(not(containsString("<Error>")));
    }

    @Test
    void jsonProtocolDeletesAMissingTopicWithoutError() {
        given()
            .contentType("application/x-amz-json-1.0")
            .header("X-Amz-Target", "SNS_20100331.DeleteTopic")
            .body("{\"TopicArn\": \"" + missingTopicArn() + "\"}")
        .when()
            .post("/")
        .then()
            .statusCode(200);
    }

    @Test
    void deletingATopicTwiceSucceedsBothTimes() {
        String topicArn = given()
            .contentType("application/x-www-form-urlencoded")
            .formParam("Action", "CreateTopic")
            .formParam("Name", "delete-twice-" + UUID.randomUUID())
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .extract().xmlPath().getString("CreateTopicResponse.CreateTopicResult.TopicArn");

        for (int i = 0; i < 2; i++) {
            given()
                .contentType("application/x-www-form-urlencoded")
                .formParam("Action", "DeleteTopic")
                .formParam("TopicArn", topicArn)
            .when()
                .post("/")
            .then()
                .statusCode(200);
        }

        given()
            .contentType("application/x-www-form-urlencoded")
            .formParam("Action", "ListTopics")
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .body(not(containsString(topicArn)));
    }

    private static String missingTopicArn() {
        return "arn:aws:sns:us-east-1:000000000000:missing-" + UUID.randomUUID();
    }
}
