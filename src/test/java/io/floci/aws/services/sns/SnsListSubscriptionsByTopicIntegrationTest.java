package io.floci.aws.services.sns;

import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;

/**
 * ListSubscriptionsByTopic on a topic that does not exist answers {@code NotFound} (404), which the
 * SNS API reference lists among its errors ("Indicates that the requested resource does not exist").
 */
@QuarkusTest
class SnsListSubscriptionsByTopicIntegrationTest {

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void queryProtocolAnswersNotFoundForAMissingTopic() {
        given()
            .contentType("application/x-www-form-urlencoded")
            .formParam("Action", "ListSubscriptionsByTopic")
            .formParam("Version", "2010-03-31")
            .formParam("TopicArn", missingTopicArn())
        .when()
            .post("/")
        .then()
            .statusCode(404)
            .body("ErrorResponse.Error.Code", equalTo("NotFound"))
            .body("ErrorResponse.Error.Message", equalTo("Topic does not exist"));
    }

    @Test
    void jsonProtocolAnswersNotFoundForAMissingTopic() {
        given()
            .contentType("application/x-amz-json-1.0")
            .header("X-Amz-Target", "SNS_20100331.ListSubscriptionsByTopic")
            .body("{\"TopicArn\": \"" + missingTopicArn() + "\"}")
        .when()
            .post("/")
        .then()
            .statusCode(404)
            .body("__type", equalTo("NotFound"))
            .body("message", equalTo("Topic does not exist"));
    }

    @Test
    void aTopicWithoutSubscriptionsListsNone() {
        String topicArn = given()
            .contentType("application/x-www-form-urlencoded")
            .formParam("Action", "CreateTopic")
            .formParam("Name", "no-subscriptions-" + UUID.randomUUID())
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .extract().xmlPath().getString("CreateTopicResponse.CreateTopicResult.TopicArn");

        given()
            .contentType("application/x-amz-json-1.0")
            .header("X-Amz-Target", "SNS_20100331.ListSubscriptionsByTopic")
            .body("{\"TopicArn\": \"" + topicArn + "\"}")
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .body("Subscriptions", empty());

        given()
            .contentType("application/x-www-form-urlencoded")
            .formParam("Action", "ListSubscriptionsByTopic")
            .formParam("TopicArn", topicArn)
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .body(containsString("<ListSubscriptionsByTopicResponse"))
            .body(not(containsString("<Error>")));
    }

    private static String missingTopicArn() {
        return "arn:aws:sns:us-east-1:000000000000:missing-" + UUID.randomUUID();
    }
}
