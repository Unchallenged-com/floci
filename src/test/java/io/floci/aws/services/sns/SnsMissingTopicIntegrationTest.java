package io.floci.aws.services.sns;

import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.ValidatableResponse;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;

/**
 * The answer to a call naming a topic that does not exist: {@code NotFound}, with the message AWS
 * writes without a trailing period ("Topic does not exist", as a 2024 CloudTrail record of a
 * failed {@code Publish} shows in its {@code errorMessage}).
 */
@QuarkusTest
class SnsMissingTopicIntegrationTest {

    private static final String MESSAGE = "Topic does not exist";

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    static Stream<Arguments> callsOnAMissingTopic() {
        return Stream.of(
                Arguments.of("GetTopicAttributes", Map.of()),
                Arguments.of("SetTopicAttributes", Map.of("AttributeName", "DisplayName", "AttributeValue", "x")),
                Arguments.of("Subscribe", Map.of("Protocol", "sqs",
                        "Endpoint", "arn:aws:sqs:us-east-1:000000000000:any")),
                Arguments.of("ConfirmSubscription", Map.of("Token", "any")),
                Arguments.of("Publish", Map.of("Message", "hello")),
                Arguments.of("PublishBatch", Map.of(
                        "PublishBatchRequestEntries.member.1.Id", "one",
                        "PublishBatchRequestEntries.member.1.Message", "hello")));
    }

    @ParameterizedTest
    @MethodSource("callsOnAMissingTopic")
    void queryProtocolAnswersAwsMessage(String action, Map<String, String> params) {
        RequestSpecification spec = given()
                .contentType("application/x-www-form-urlencoded")
                .formParam("Action", action)
                .formParam("Version", "2010-03-31")
                .formParam("TopicArn", missingTopicArn());
        params.forEach(spec::formParam);

        spec.when().post("/").then()
                .statusCode(404)
                .body("ErrorResponse.Error.Code", equalTo("NotFound"))
                .body("ErrorResponse.Error.Message", equalTo(MESSAGE));
    }

    @ParameterizedTest
    @MethodSource("callsOnAMissingTopic")
    void jsonProtocolAnswersAwsMessage(String action, Map<String, String> params) {
        StringBuilder body = new StringBuilder("{\"TopicArn\": \"" + missingTopicArn() + "\"");
        if (action.equals("PublishBatch")) {
            body.append(", \"PublishBatchRequestEntries\": [{\"Id\": \"one\", \"Message\": \"hello\"}]");
        } else {
            params.forEach((k, v) -> body.append(", \"").append(k).append("\": \"").append(v).append('"'));
        }
        body.append('}');

        ValidatableResponse response = given()
                .contentType("application/x-amz-json-1.0")
                .header("X-Amz-Target", "SNS_20100331." + action)
                .body(body.toString())
                .when().post("/").then();
        response.statusCode(404)
                .body("__type", equalTo("NotFound"))
                .body("message", equalTo(MESSAGE));
    }

    private static String missingTopicArn() {
        return "arn:aws:sns:us-east-1:000000000000:missing-" + UUID.randomUUID();
    }
}
