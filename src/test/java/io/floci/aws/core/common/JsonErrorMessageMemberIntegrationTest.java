package io.floci.aws.core.common;

import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.ValidatableResponse;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;

/**
 * An awsJson error body names its message as the service's model names the error's member: {@code Message} for
 * Identity Store, Secrets Manager, SSM's {@code InvalidDocument} and DynamoDB's {@code TransactionCanceledException},
 * {@code message} for KMS, SSM's {@code ParameterNotFound} and DynamoDB's {@code ResourceNotFoundException}. The SDKs
 * read either, so these requests are sent raw.
 */
@QuarkusTest
class JsonErrorMessageMemberIntegrationTest {

    private static final String JSON_1_0 = "application/x-amz-json-1.0";
    private static final String JSON_1_1 = "application/x-amz-json-1.1";

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void identityStoreMissingUser_isAnsweredWithMessage() {
        call(JSON_1_1, "identitystore", "AWSIdentityStore.DescribeUser",
                "{\"IdentityStoreId\":\"d-1234567890\",\"UserId\":\"" + UUID.randomUUID() + "\"}")
                .statusCode(400)
                .body("__type", equalTo("ResourceNotFoundException"))
                .body("Message", notNullValue())
                .body("message", nullValue());
    }

    @Test
    void secretsManagerMissingSecret_isAnsweredWithMessage() {
        call(JSON_1_1, "secretsmanager", "secretsmanager.GetSecretValue",
                "{\"SecretId\":\"missing-" + UUID.randomUUID() + "\"}")
                .statusCode(400)
                .body("__type", equalTo("ResourceNotFoundException"))
                .body("Message", notNullValue())
                .body("message", nullValue());
    }

    @Test
    void ssmErrors_followEachErrorsModeledMember() {
        String name = "missing-" + UUID.randomUUID();
        call(JSON_1_1, "ssm", "AmazonSSM.GetDocument", "{\"Name\":\"" + name + "\"}")
                .statusCode(400)
                .body("__type", equalTo("InvalidDocument"))
                .body("Message", equalTo("Document " + name + " does not exist."))
                .body("message", nullValue());
        call(JSON_1_1, "ssm", "AmazonSSM.GetParameter", "{\"Name\":\"/" + name + "\"}")
                .statusCode(400)
                .body("__type", equalTo("ParameterNotFound"))
                .body("Message", nullValue());
    }

    @Test
    void kmsMissingKey_keepsLowercaseMessage() {
        call(JSON_1_1, "kms", "TrentService.DescribeKey", "{\"KeyId\":\"" + UUID.randomUUID() + "\"}")
                .statusCode(400)
                .body("__type", equalTo("NotFoundException"))
                .body("message", notNullValue())
                .body("Message", nullValue());
    }

    @Test
    void dynamoDbErrors_followEachErrorsModeledMember() {
        String table = "json-error-member-" + UUID.randomUUID();
        call(JSON_1_0, "dynamodb", "DynamoDB_20120810.DescribeTable", "{\"TableName\":\"" + table + "\"}")
                .statusCode(400)
                .body("__type", endsWith("ResourceNotFoundException"))
                .body("message", notNullValue())
                .body("Message", nullValue());

        call(JSON_1_0, "dynamodb", "DynamoDB_20120810.CreateTable", "{\"TableName\":\"" + table + "\","
                + "\"AttributeDefinitions\":[{\"AttributeName\":\"pk\",\"AttributeType\":\"S\"}],"
                + "\"KeySchema\":[{\"AttributeName\":\"pk\",\"KeyType\":\"HASH\"}],"
                + "\"BillingMode\":\"PAY_PER_REQUEST\"}")
                .statusCode(200);
        call(JSON_1_0, "dynamodb", "DynamoDB_20120810.TransactWriteItems", "{\"TransactItems\":[{\"ConditionCheck\":{"
                + "\"TableName\":\"" + table + "\",\"Key\":{\"pk\":{\"S\":\"absent\"}},"
                + "\"ConditionExpression\":\"attribute_exists(pk)\"}}]}")
                .statusCode(400)
                .body("__type", endsWith("TransactionCanceledException"))
                .body("Message", equalTo(
                        "Transaction cancelled, please refer cancellation reasons for specific reasons [ConditionalCheckFailed]"))
                .body("message", nullValue())
                .body("CancellationReasons[0].Code", equalTo("ConditionalCheckFailed"));
    }

    private static ValidatableResponse call(String contentType, String scope, String target, String body) {
        return given()
                .contentType(contentType)
                .header("X-Amz-Target", target)
                .header("Authorization",
                        "AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/" + scope + "/aws4_request")
                .body(body)
                .when().post("/")
                .then();
    }
}
