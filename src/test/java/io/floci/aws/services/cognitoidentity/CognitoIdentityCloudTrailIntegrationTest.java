package io.floci.aws.services.cognitoidentity;

import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.ValidatableResponse;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;

/**
 * Amazon Cognito identity pools' data plane calls reach a trail's log files as CloudTrail data events when an
 * advanced event selector selects the {@code AWS::Cognito::IdentityPool} resource type, as the Amazon Cognito
 * Developer Guide's examples write them
 * (https://docs.aws.amazon.com/cognito/latest/developerguide/understanding-amazon-cognito-entries.html).
 */
@QuarkusTest
class CognitoIdentityCloudTrailIntegrationTest {

    /** The account an unsigned call is served in. */
    private static final String ACCOUNT = "000000000000";
    private static final String REGION = "us-east-1";
    private static final String HIDDEN = "HIDDEN_DUE_TO_SECURITY_REASONS";
    private static final String DEVELOPER_PROVIDER = "login.ct.test";

    @TestHTTPResource("/")
    static URI baseUri;

    @Inject
    CloudTrailLogWriter writer;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void identityPoolDataCallsAreRecordedAsTheGuideWritesThem() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String pool = signed("CreateIdentityPool", """
                {"IdentityPoolName": "ct_pool_%s", "AllowUnauthenticatedIdentities": true,
                 "DeveloperProviderName": "%s"}""".formatted(suffix, DEVELOPER_PROVIDER))
                .statusCode(200).extract().path("IdentityPoolId");
        cleanup.register(() -> signed("DeleteIdentityPool", "{\"IdentityPoolId\": \"" + pool + "\"}"));
        String poolArn = "arn:aws:cognito-identity:" + REGION + ":" + ACCOUNT + ":identitypool/" + pool;
        String logs = "ct-cognito-identity-logs-" + suffix;
        startTrail("ct-cognito-identity-" + suffix, logs, """
                [{"Name":"identity pools","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::Cognito::IdentityPool"]},
                  {"Field":"resources.ARN","Equals":["%s"]}]}]""".formatted(poolArn));

        String guest = unsigned("GetId", "{\"IdentityPoolId\": \"" + pool + "\"}").statusCode(200)
                .extract().path("IdentityId");
        String developer = signed("GetOpenIdTokenForDeveloperIdentity", """
                {"IdentityPoolId": "%s", "Logins": {"%s": "workload-%s"}, "TokenDuration": 900}"""
                .formatted(pool, DEVELOPER_PROVIDER, suffix)).statusCode(200).extract().path("IdentityId");
        String refusal = unsigned("GetId", """
                {"IdentityPoolId": "%s", "Logins": {"%s": "workload-%s"}}"""
                .formatted(pool, DEVELOPER_PROVIDER, suffix)).statusCode(400).extract().path("__type");
        signed("DescribeIdentityPool", "{\"IdentityPoolId\": \"" + pool + "\"}").statusCode(200);

        List<JsonNode> records = identityRecords(logs);
        assertThat(records.toString(), records, hasSize(3));

        // The guide's GetId example: an unsigned caller, the pool in resources, the identity it answered.
        JsonNode getId = only(records, "GetId", false);
        assertThat(getId.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(getId.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(getId.path("userIdentity").toString(), equalTo("{\"type\":\"Unknown\"}"));
        assertThat(getId.path("eventSource").asString(), equalTo("cognito-identity.amazonaws.com"));
        assertThat(getId.path("eventType").asString(), equalTo("AwsApiCall"));
        assertThat(getId.path("eventCategory").asString(), equalTo("Data"));
        assertThat(getId.path("managementEvent").asBoolean(), equalTo(false));
        assertThat(getId.path("readOnly").asBoolean(), equalTo(false));
        assertThat(getId.path("awsRegion").asString(), equalTo(REGION));
        assertThat(getId.path("recipientAccountId").asString(), equalTo(ACCOUNT));
        assertThat(getId.path("requestParameters").toString(), equalTo("{\"identityPoolId\":\"" + pool + "\"}"));
        assertThat(getId.path("responseElements").toString(), equalTo("{\"identityId\":\"" + guest + "\"}"));
        assertThat(getId.path("resources").toString(), equalTo("[{\"accountId\":\"" + ACCOUNT
                + "\",\"type\":\"AWS::Cognito::IdentityPool\",\"ARN\":\"" + poolArn + "\"}]"));

        // The guide's GetOpenIdTokenForDeveloperIdentity example: the signed caller, the logins hidden, the
        // token left out of the response.
        JsonNode token = only(records, "GetOpenIdTokenForDeveloperIdentity", false);
        assertThat(token.path("userIdentity").path("accountId").asString(), equalTo(ACCOUNT));
        assertThat(token.path("requestParameters").path("identityPoolId").asString(), equalTo(pool));
        assertThat(token.path("requestParameters").path("tokenDuration").asInt(), equalTo(900));
        assertThat(token.path("requestParameters").path("logins").toString(),
                equalTo("{\"" + DEVELOPER_PROVIDER + "\":\"" + HIDDEN + "\"}"));
        assertThat(token.path("responseElements").toString(), equalTo("{\"identityId\":\"" + developer + "\"}"));
        assertThat(token.path("resources").path(0).path("ARN").asString(), equalTo(poolArn));

        // A refused call keeps its parameters, the logins hidden, and answers nothing.
        JsonNode refused = only(records, "GetId", true);
        assertThat(refused.path("errorCode").asString(), equalTo(refusal));
        assertThat(refused.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(refused.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(refused.path("requestParameters").path("logins").toString(),
                equalTo("{\"" + DEVELOPER_PROVIDER + "\":\"" + HIDDEN + "\"}"));
        assertThat(refused.path("responseElements").isNull(), equalTo(true));
    }

    private void startTrail(String trail, String bucket, String advancedSelectors) {
        given().port(baseUri.getPort()).header("Authorization", auth(ACCOUNT, "s3"))
                .when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth(ACCOUNT, "s3"), bucket));
        cloudTrail("CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + bucket + "\"}");
        cleanup.register(() -> cloudTrail("DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        cloudTrail("PutEventSelectors", "{\"TrailName\":\"" + trail + "\",\"AdvancedEventSelectors\":"
                + advancedSelectors + "}");
        cloudTrail("StartLogging", "{\"Name\":\"" + trail + "\"}");
    }

    private static void cloudTrail(String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(ACCOUNT, "cloudtrail"), action, body).then().statusCode(200);
    }

    private ValidatableResponse signed(String action, String body) {
        return send(given().header("Authorization", auth(ACCOUNT, REGION, "cognito-identity")), action, body);
    }

    /** A call made without credentials, as an app's guest users make GetId. */
    private ValidatableResponse unsigned(String action, String body) {
        return send(given(), action, body);
    }

    private ValidatableResponse send(RequestSpecification request, String action, String body) {
        return request.port(baseUri.getPort())
                .header("X-Amz-Target", "AWSCognitoIdentityService." + action)
                .contentType("application/x-amz-json-1.1")
                .body(body)
                .when().post("/")
                .then();
    }

    /** The Cognito identity pools records read from the log files delivered to {@code bucket}. */
    private List<JsonNode> identityRecords(String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(ACCOUNT, "s3")).stream()
                .filter(record -> "cognito-identity.amazonaws.com".equals(record.path("eventSource").asString()))
                .toList();
    }

    private static JsonNode only(List<JsonNode> records, String eventName, boolean failed) {
        List<JsonNode> found = records.stream()
                .filter(record -> eventName.equals(record.path("eventName").asString()))
                .filter(record -> record.has("errorCode") == failed)
                .toList();
        assertThat(eventName + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}
