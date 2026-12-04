package io.floci.aws.services.sns;

import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.ValidatableResponse;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Subscribe answers "pending confirmation" for a subscription that needs confirming, unless the caller sets
 * ReturnSubscriptionArn: https://docs.aws.amazon.com/sns/latest/api/API_Subscribe.html
 */
@QuarkusTest
class SnsSubscribePendingConfirmationIntegrationTest {

    private static final String PENDING = "pending confirmation";

    @BeforeAll
    static void configureAwsContentTypes() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    static Stream<Arguments> confirmationProtocols() {
        return Stream.of(
                        new String[] {"email", "pending@example.com"},
                        new String[] {"email-json", "pending-json@example.com"},
                        new String[] {"http", "http://localhost:1/pending"},
                        new String[] {"https", "https://localhost:1/pending"})
                .flatMap(protocol -> Stream.of(Arguments.of(protocol[0], protocol[1], false),
                        Arguments.of(protocol[0], protocol[1], true)));
    }

    @ParameterizedTest
    @MethodSource("confirmationProtocols")
    void subscribe_needingConfirmation_answersPendingConfirmationUnlessReturnSubscriptionArn(
            String protocol, String endpoint, boolean json) {
        String topicArn = createTopic();
        try {
            subscribe(json, topicArn, protocol, endpoint, null).body(json ? "SubscriptionArn"
                    : "SubscribeResponse.SubscribeResult.SubscriptionArn", equalTo(PENDING));
            subscribe(json, topicArn, protocol, endpoint, false).body(json ? "SubscriptionArn"
                    : "SubscribeResponse.SubscribeResult.SubscriptionArn", equalTo(PENDING));
            subscribe(json, topicArn, protocol, endpoint, true).body(json ? "SubscriptionArn"
                    : "SubscribeResponse.SubscribeResult.SubscriptionArn", startsWith(topicArn + ":"));

            List<String> listed = given().contentType("application/x-www-form-urlencoded")
                    .formParam("Action", "ListSubscriptionsByTopic")
                    .formParam("TopicArn", topicArn)
                    .when().post("/").then().statusCode(200)
                    .extract().xmlPath().getList("**.findAll { it.name() == 'Protocol' }", String.class);
            assertEquals(List.of(protocol), listed);
        } finally {
            deleteTopic(topicArn);
        }
    }

    @Test
    void subscribe_sameAccountQueue_answersSubscriptionArnWithoutReturnSubscriptionArn() {
        String topicArn = createTopic();
        try {
            subscribe(false, topicArn, "sqs", "arn:aws:sqs:us-east-1:000000000000:pending-" + UUID.randomUUID(),
                    null).body("SubscribeResponse.SubscribeResult.SubscriptionArn", startsWith(topicArn + ":"));
        } finally {
            deleteTopic(topicArn);
        }
    }

    @Test
    void subscribe_returnSubscriptionArn_answersTheArnListSubscriptionsByTopicKnows() {
        String topicArn = createTopic();
        try {
            String arn = subscribe(false, topicArn, "email", "listed@example.com", true)
                    .extract().xmlPath().getString("SubscribeResponse.SubscribeResult.SubscriptionArn");
            given().contentType("application/x-www-form-urlencoded")
                    .formParam("Action", "GetSubscriptionAttributes")
                    .formParam("SubscriptionArn", arn)
                    .when().post("/").then().statusCode(200)
                    .body("**.find { it.key == 'PendingConfirmation' }.value", equalTo("true"));
        } finally {
            deleteTopic(topicArn);
        }
    }

    private static ValidatableResponse subscribe(boolean json, String topicArn, String protocol, String endpoint,
                                                 Boolean returnSubscriptionArn) {
        if (json) {
            Map<String, Object> body = new HashMap<>();
            body.put("TopicArn", topicArn);
            body.put("Protocol", protocol);
            body.put("Endpoint", endpoint);
            if (returnSubscriptionArn != null) {
                body.put("ReturnSubscriptionArn", returnSubscriptionArn);
            }
            return given().contentType("application/x-amz-json-1.0")
                    .header("X-Amz-Target", "SNS_20100331.Subscribe")
                    .body(body)
                    .when().post("/").then().statusCode(200);
        }
        Map<String, String> params = new HashMap<>();
        params.put("Action", "Subscribe");
        params.put("TopicArn", topicArn);
        params.put("Protocol", protocol);
        params.put("Endpoint", endpoint);
        if (returnSubscriptionArn != null) {
            params.put("ReturnSubscriptionArn", returnSubscriptionArn.toString());
        }
        return given().contentType("application/x-www-form-urlencoded")
                .formParams(params)
                .when().post("/").then().statusCode(200);
    }

    private static String createTopic() {
        return given().contentType("application/x-www-form-urlencoded")
                .formParam("Action", "CreateTopic")
                .formParam("Name", "pending-" + UUID.randomUUID())
                .when().post("/").then().statusCode(200)
                .extract().xmlPath().getString("CreateTopicResponse.CreateTopicResult.TopicArn");
    }

    private static void deleteTopic(String topicArn) {
        given().contentType("application/x-www-form-urlencoded")
                .formParam("Action", "DeleteTopic")
                .formParam("TopicArn", topicArn)
                .when().post("/").then().statusCode(200);
    }
}
