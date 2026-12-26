package io.floci.aws.core.common;

import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * An rpcv2Cbor or restJson1 error body names its message as the model of the service names the error's member, as an
 * awsJson one does ({@link JsonErrorMessageMemberIntegrationTest}): {@code Message} for Translate's
 * {@code UnsupportedDisplayLanguageCodeException}, Lambda's and Athena's errors, {@code message} for Kinesis's
 * {@code ResourceNotFoundException} and for API Gateway V2's {@code NotFoundException}, whose member {@code Message}
 * is written as {@code message}. The SDKs read either, so these requests are sent raw.
 */
@QuarkusTest
class ModeledErrorMessageMemberIntegrationTest {

    private static final String ACCOUNT = "741680900002";
    private static final String REGION = "us-east-1";
    private static final ObjectMapper JSON = JacksonConfig.jsonMapper();
    private static final ObjectMapper CBOR = JacksonConfig.cborMapper();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void translateOverRpcV2Cbor_isAnsweredWithMessage() throws Exception {
        JsonNode body = rpcV2Cbor("translate", "AWSShineFrontendService_20170701", "ListLanguages",
                "{\"DisplayLanguageCode\":\"xx\"}", 400);

        assertEquals("UnsupportedDisplayLanguageCodeException", body.path("__type").asString());
        assertTrue(body.path("Message").isString(), body.toString());
        assertFalse(body.has("message"), body.toString());
    }

    @Test
    void kinesisOverRpcV2Cbor_keepsLowercaseMessage() throws Exception {
        JsonNode body = rpcV2Cbor("kinesis", "Kinesis_20131202", "DescribeStream",
                "{\"StreamName\":\"missing-" + UUID.randomUUID() + "\"}", 400);

        assertTrue(body.path("__type").asString().endsWith("ResourceNotFoundException"), body.toString());
        assertTrue(body.path("message").isString(), body.toString());
        assertFalse(body.has("Message"), body.toString());
    }

    @Test
    void lambdaMissingFunction_isAnsweredWithMessage() {
        signedFor("lambda").when().get("/2015-03-31/functions/missing-" + UUID.randomUUID())
                .then().statusCode(404)
                .header("X-Amzn-Errortype", equalTo("ResourceNotFoundException"))
                .body("Message", containsString("Function not found"))
                .body("message", nullValue());
    }

    @Test
    void apiGatewayV2MissingApi_keepsTheMessageItsModelWritesLowercase() {
        signedFor("apigateway").when().get("/v2/apis/" + UUID.randomUUID().toString().substring(0, 10))
                .then().statusCode(404)
                .body("message", notNullValue())
                .body("Message", nullValue());
    }

    @Test
    void athenaMissingWorkGroup_isAnsweredWithMessageOverRestJsonAndJson11() {
        signedFor("athena").contentType("application/json").when().get("/workgroups/missing-rest")
                .then().statusCode(400)
                .header("X-Amzn-Errortype", equalTo("InvalidRequestException"))
                .body("Message", equalTo("WorkGroup missing-rest is not found."))
                .body("message", nullValue());

        signedFor("athena").contentType("application/x-amz-json-1.1")
                .header("X-Amz-Target", "AmazonAthena.GetWorkGroup")
                .body("{\"WorkGroup\":\"missing-json\"}")
                .when().post("/")
                .then().statusCode(400)
                .body("__type", equalTo("InvalidRequestException"))
                .body("Message", equalTo("WorkGroup missing-json is not found."))
                .body("message", nullValue());
    }

    private static JsonNode rpcV2Cbor(String scope, String service, String operation, String request, int status)
            throws Exception {
        Response response = signedFor(scope)
                .contentType("application/cbor")
                .accept("application/cbor")
                .header("smithy-protocol", "rpc-v2-cbor")
                .body(CBOR.writeValueAsBytes(JSON.readTree(request)))
                .when().post("/service/" + service + "/operation/" + operation);
        assertEquals(status, response.statusCode(), response.asString());
        return CBOR.readTree(response.asByteArray());
    }

    private static RequestSpecification signedFor(String service) {
        return given().header("Authorization", EnforcementFixtures.auth(ACCOUNT, REGION, service));
    }
}
