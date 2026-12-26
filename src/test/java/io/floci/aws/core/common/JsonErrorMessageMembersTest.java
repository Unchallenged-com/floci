package io.floci.aws.core.common;

import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;

class JsonErrorMessageMembersTest {

    private static final ObjectMapper JSON = JacksonConfig.jsonMapper();

    @Test
    void memberFor_errorModeledWithMessage_isCapitalized() {
        assertEquals("Message", JsonErrorMessageMembers.memberFor("AWSIdentityStore.", "ResourceNotFoundException"));
        assertEquals("Message", JsonErrorMessageMembers.memberFor("secretsmanager", "ResourceNotFoundException"));
    }

    @Test
    void memberFor_followsEachErrorOfAMixedService() {
        assertEquals("Message", JsonErrorMessageMembers.memberFor("DynamoDB_20120810.",
                "com.amazonaws.dynamodb.v20120810#TransactionCanceledException"));
        assertEquals("message", JsonErrorMessageMembers.memberFor("DynamoDB_20120810.", "ResourceNotFoundException"));
        assertEquals("Message", JsonErrorMessageMembers.memberFor("AmazonSSM.", "InvalidDocument"));
        assertEquals("message", JsonErrorMessageMembers.memberFor("AmazonSSM.", "ParameterNotFound"));
    }

    @Test
    void memberFor_errorModeledWithMessageInLowercaseOrNotModeled_staysLowercase() {
        assertEquals("message", JsonErrorMessageMembers.memberFor("TrentService.", "NotFoundException"));
        assertEquals("message", JsonErrorMessageMembers.memberFor("AWSIdentityStore.", "UnrecognizedClientException"));
        assertEquals("message", JsonErrorMessageMembers.memberFor("NoSuchService.", "ResourceNotFoundException"));
        assertEquals("message", JsonErrorMessageMembers.memberFor(null, "ResourceNotFoundException"));
    }

    @Test
    void memberFor_rpcV2CborService_followsItsModelBySmithyServiceName() {
        assertEquals("Message", JsonErrorMessageMembers.memberFor("AWSEventsV2", "ResourceNotFoundException"));
        assertEquals("Message", JsonErrorMessageMembers.memberFor("AWSShineFrontendService_20170701",
                "ResourceNotFoundException"));
        assertEquals("message", JsonErrorMessageMembers.memberFor("AWSShineFrontendService_20170701",
                "TooManyTagsException"));
        assertEquals("Message", JsonErrorMessageMembers.memberFor("GraniteServiceVersion20100801", "ConflictException"));
        assertEquals("message", JsonErrorMessageMembers.memberFor("GraniteServiceVersion20100801", "ResourceNotFound"));
    }

    @Test
    void restJsonMemberFor_followsTheModelAndTheNameItsBodyWrites() {
        assertEquals("Message", JsonErrorMessageMembers.restJsonMemberFor("lambda", "ResourceNotFoundException"));
        assertEquals("message", JsonErrorMessageMembers.restJsonMemberFor("lambda", "ResourceConflictException"));
        assertEquals("message", JsonErrorMessageMembers.restJsonMemberFor("lambda-microvms",
                "ResourceNotFoundException"));
        // API Gateway V2's member is Message, written as message.
        assertEquals("message", JsonErrorMessageMembers.restJsonMemberFor("apigatewayv2", "NotFoundException"));
        assertEquals("message", JsonErrorMessageMembers.restJsonMemberFor("no-such-model", "NotFoundException"));
        assertEquals("message", JsonErrorMessageMembers.restJsonMemberFor(null, "NotFoundException"));
    }

    @Test
    void scopeMemberFor_isCapitalizedOnlyWhenEveryModelOfTheScopeWritesMessage() {
        assertEquals("Message", JsonErrorMessageMembers.scopeMemberFor("athena", "InvalidRequestException"));
        assertEquals("message", JsonErrorMessageMembers.scopeMemberFor("lambda", "ResourceNotFoundException"));
        assertEquals("message", JsonErrorMessageMembers.scopeMemberFor("kms", "NotFoundException"));
        assertEquals("message", JsonErrorMessageMembers.scopeMemberFor("athena", null));
    }

    @Test
    void memberFor_targetPrefixNoModelGives_readsTheRestJsonModelsOfItsScopes() {
        assertEquals("Message", JsonErrorMessageMembers.memberFor("AmazonAthena.", List.of("athena"),
                "InvalidRequestException"));
        assertEquals("message", JsonErrorMessageMembers.memberFor("AmazonAthena.", "InvalidRequestException"));
        assertEquals("message", JsonErrorMessageMembers.memberFor("TrentService.", List.of("kms"),
                "NotFoundException"));
    }

    @Test
    void apply_athenaJsonError_isRenamedThroughItsScope() {
        Response response = JsonErrorResponseUtils.createErrorResponse(
                new AwsException("InvalidRequestException", "WorkGroup is not found.", 400));

        JsonNode body = JSON.valueToTree(JsonErrorMessageMembers.apply("AmazonAthena.", List.of("athena"), response,
                JSON).getEntity());

        assertEquals("WorkGroup is not found.", body.path("Message").asString());
        assertFalse(body.has("message"), body.toString());
    }

    @Test
    void apply_renamesTheMessageInPlaceAndKeepsTheOtherMembers() {
        ObjectNode error = JSON.createObjectNode();
        error.put("__type", "TransactionCanceledException");
        error.put("message", "Transaction cancelled");
        error.putArray("CancellationReasons").addObject().put("Code", "ConditionalCheckFailed");
        Response response = Response.status(400).header("x-amzn-query-error", "TransactionCanceledException;Sender")
                .entity(error).build();

        Response applied = JsonErrorMessageMembers.apply("DynamoDB_20120810.", response, JSON);

        JsonNode body = JSON.valueToTree(applied.getEntity());
        assertEquals(List.of("__type", "Message", "CancellationReasons"), List.copyOf(body.propertyNames()));
        assertEquals("Transaction cancelled", body.path("Message").asString());
        assertEquals(400, applied.getStatus());
        assertEquals("TransactionCanceledException;Sender", applied.getHeaderString("x-amzn-query-error"));
    }

    @Test
    void apply_errorResponseOfTheSharedBuilder_isRenamed() {
        Response response = JsonErrorResponseUtils.createErrorResponse(
                new AwsException("ResourceNotFoundException", "User not found", 400));

        JsonNode body = JSON.valueToTree(JsonErrorMessageMembers.apply("AWSIdentityStore.", response, JSON).getEntity());

        assertEquals("User not found", body.path("Message").asString());
        assertFalse(body.has("message"), body.toString());
    }

    @Test
    void apply_constraintViolation_keepsLowercase() {
        Response violation = JsonErrorResponseUtils.createErrorResponse(new AwsException("ValidationException",
                "1 validation error detected: Value null at 'name' failed to satisfy constraint: Member must not be null",
                400));
        Response violations = JsonErrorResponseUtils.createErrorResponse(new AwsException("ValidationException",
                "2 validation errors detected: Value null at 'name' failed to satisfy constraint", 400));
        Response member = JsonErrorResponseUtils.createErrorResponse(new AwsException("ValidationException",
                "Invalid parameter at 'KeyAttributes' failed to satisfy constraint: 'Member must not be null'", 400));

        assertSame(violation, JsonErrorMessageMembers.apply("AmazonSSM.", violation, JSON));
        assertSame(violations, JsonErrorMessageMembers.apply("AmazonSSM.", violations, JSON));
        assertSame(member, JsonErrorMessageMembers.apply("PaymentCryptographyControlPlane.", member, JSON));
    }

    @Test
    void apply_lowercaseErrorOrSuccess_isReturnedAsItIs() {
        Response lowercase = JsonErrorResponseUtils.createErrorResponse(
                new AwsException("ResourceNotFoundException", "Requested resource not found", 400));
        Response success = Response.ok(JSON.createObjectNode().put("message", "kept")).build();

        assertSame(lowercase, JsonErrorMessageMembers.apply("DynamoDB_20120810.", lowercase, JSON));
        assertSame(success, JsonErrorMessageMembers.apply("AWSIdentityStore.", success, JSON));
    }
}
