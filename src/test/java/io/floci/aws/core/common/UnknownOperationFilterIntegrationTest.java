package io.floci.aws.core.common;

import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * CloudWatch and CloudWatch Logs answer an operation they do not have before they read the key, as AWS's front end
 * answered on 2026-12-23: signed with a key AWS does not know or not signed at all, the answer is the unknown
 * operation's, with IAM enforcement on.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class UnknownOperationFilterIntegrationTest {

    private static final String UNKNOWN_KEY_AUTH =
            "AWS4-HMAC-SHA256 Credential=AKIADOESNOTEXIST0000/20260101/us-east-1/%s/aws4_request, "
                    + "SignedHeaders=host, Signature=not-a-real-signature";

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    private static RequestSpecification signed(boolean signed, String service) {
        RequestSpecification request = given();
        return signed ? request.header("Authorization", UNKNOWN_KEY_AUTH.formatted(service)) : request;
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void logsAnswersAnUnknownJsonOperationBeforeTheKey(boolean signed) {
        signed(signed, "logs")
                .contentType("application/x-amz-json-1.1")
                .header("X-Amz-Target", "Logs_20140328.NoSuchOperation")
                .body("{}")
        .when()
                .post("/")
        .then()
                .statusCode(400)
                .body(equalTo("{\"__type\":\"UnknownOperationException\"}"));
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void cloudWatchAnswersAnUnknownJsonOperationInTheCoralNamespace(boolean signed) {
        signed(signed, "monitoring")
                .contentType("application/x-amz-json-1.0")
                .header("X-Amz-Target", "GraniteServiceVersion20100801.NoSuchOperation")
                .body("{}")
        .when()
                .post("/")
        .then()
                .statusCode(404)
                .body(equalTo("{\"__type\":\"com.amazon.coral.service#UnknownOperationException\"}"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"GraniteServiceVersion20100801", "Logs_20140328"})
    void anUnknownCborOperationIsA404InTheCoralNamespace(String service) throws Exception {
        Response response = signed(true, service.startsWith("Logs") ? "logs" : "monitoring")
                .contentType("application/cbor")
                .header("smithy-protocol", "rpc-v2-cbor")
                .body(new byte[] {(byte) 0xa0})
        .when()
                .post("/service/" + service + "/operation/NoSuchOperation");
        response.then()
                .statusCode(404)
                .contentType(containsString("application/cbor"))
                .header("smithy-protocol", "rpc-v2-cbor");

        JsonNode body = JacksonConfig.cborMapper().readTree(response.asByteArray());
        assertEquals("{\"__type\":\"com.amazon.coral.service#UnknownOperationException\"}", body.toString());
    }

    @Test
    void cloudWatchQueryAnswersAnotherServicesActionWithInvalidAction() {
        signed(true, "monitoring")
                .contentType("application/x-www-form-urlencoded")
                .formParam("Action", "GetCallerIdentity")
                .formParam("Version", "2011-06-15")
        .when()
                .post("/")
        .then()
                .statusCode(404)
                .body(containsString("<ErrorResponse xmlns=\"http://webservices.amazon.com/AWSFault/2005-15-09\">"))
                .body("ErrorResponse.Error.Type", equalTo("Sender"))
                .body("ErrorResponse.Error.Code", equalTo("InvalidAction"))
                .body("ErrorResponse.Error.Message",
                        equalTo("Could not find operation GetCallerIdentity for version 2011-06-15"));
    }

    @Test
    void cloudWatchQueryGetAnswersAnActionItsVersionLacksWithInvalidAction() {
        signed(true, "monitoring")
                .queryParam("Action", "ListMetricStreams")
        .when()
                .get("/")
        .then()
                .statusCode(404)
                .body(containsString("<ErrorResponse xmlns=\"http://webservices.amazon.com/AWSFault/2005-15-09\">"))
                .body("ErrorResponse.Error.Message",
                        equalTo("Could not find operation ListMetricStreams for version 2009-05-15"));
    }

    @Test
    void anOperationTheModelDefinesStillHasItsKeyChecked() {
        signed(true, "logs")
                .contentType("application/x-amz-json-1.1")
                .header("X-Amz-Target", "Logs_20140328.DescribeLogGroups")
                .body("{}")
        .when()
                .post("/")
        .then()
                .body(containsString("UnrecognizedClientException"))
                .body(not(containsString("UnknownOperationException")));
    }
}
