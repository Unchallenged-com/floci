package io.floci.aws.services.apigateway;

import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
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
import java.util.regex.Pattern;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;

/**
 * The API Gateway calls Floci serves reach a trail's log files as management events, as "Amazon API Gateway logs
 * all API Gateway actions as management events, except for TestInvokeAuthorizer and TestInvokeMethod"
 * (https://docs.aws.amazon.com/apigateway/latest/developerguide/cloudtrail.html), each call made over API Gateway's
 * REST-JSON protocol as an SDK sends it, and each record shaped as records of 2026 of the same calls are.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class ApiGatewayCloudTrailIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String EVENT_SOURCE = "apigateway.amazonaws.com";
    private static final Pattern SECOND = Pattern.compile("\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ");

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
    void restApiCallsAreRecordedWithTheirBodyUnderTheirInputAndTheirLinks() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-apigw-logs-" + suffix;
        startTrail(account, "ct-apigw-" + suffix, bucket);
        String authorization = auth(account, "apigateway");

        call(authorization).get("/account").then().statusCode(200);
        JsonNode api = json(call(authorization)
                .body("{\"name\":\"ct-apigw-" + suffix + "\",\"endpointConfiguration\":{\"types\":[\"REGIONAL\"]}}")
                .post("/restapis").then().statusCode(201).extract().asString());
        String apiId = api.path("id").asString();
        String rootId = api.path("rootResourceId").asString();
        call(authorization).get("/restapis/" + apiId + "/resources").then().statusCode(200);
        String resourceId = json(call(authorization).body("{\"pathPart\":\"echo\"}")
                .post("/restapis/" + apiId + "/resources/" + rootId).then().statusCode(201).extract().asString())
                .path("id").asString();
        String method = "/restapis/" + apiId + "/resources/" + resourceId + "/methods/GET";
        call(authorization).body("{\"authorizationType\":\"NONE\"}").put(method).then().statusCode(201);
        call(authorization).body("{\"type\":\"HTTP\",\"httpMethod\":\"POST\",\"uri\":\"https://example.com/echo\"}")
                .put(method + "/integration").then().statusCode(201);
        String deploymentId = json(call(authorization).body("{\"stageName\":\"dev\"}")
                .post("/restapis/" + apiId + "/deployments").then().statusCode(201).extract().asString())
                .path("id").asString();
        call(authorization).delete("/restapis/" + apiId).then().statusCode(202);
        call(authorization).get("/restapis/" + apiId).then().statusCode(404);

        List<JsonNode> records = apiGatewayRecords(account, bucket);

        // As the 2026 records of GetAccount: a read-only call, "template": false its only member.
        JsonNode account1 = only(records, "GetAccount", false);
        assertThat(account1.path("readOnly").asBoolean(), equalTo(true));
        assertThat(account1.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(account1.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(account1.path("requestParameters").toString(), equalTo("{\"template\":false}"));
        assertThat(account1.path("responseElements").isNull(), equalTo(true));
        assertThat(account1.has("apiVersion"), equalTo(false));
        assertThat(account1.has("resources"), equalTo(false));

        // As the 2026 record of CreateRestApi: the body under "createRestApiInput", disableExecuteApiEndpoint
        // given its default, the answer to the second with the API's links.
        JsonNode created = only(records, "CreateRestApi", false);
        assertThat(created.path("eventCategory").asString(), equalTo("Management"));
        assertThat(created.path("readOnly").asBoolean(), equalTo(false));
        JsonNode input = created.path("requestParameters").path("createRestApiInput");
        assertThat(input.path("name").asString(), equalTo("ct-apigw-" + suffix));
        assertThat(input.path("endpointConfiguration").path("types").get(0).asString(), equalTo("REGIONAL"));
        assertThat(input.path("disableExecuteApiEndpoint").isBoolean(), equalTo(true));
        assertThat(input.path("disableExecuteApiEndpoint").asBoolean(), equalTo(false));
        assertThat(created.path("requestParameters").path("template").asBoolean(true), equalTo(false));
        JsonNode answer = created.path("responseElements");
        assertThat(answer.path("id").asString(), equalTo(apiId));
        assertThat(answer.path("rootResourceId").asString(), equalTo(rootId));
        assertThat(answer.path("createdDate").asString(), matchesPattern(SECOND));
        assertThat(answer.path("self").toString(), equalTo("{\"restApiId\":\"" + apiId + "\",\"template\":false}"));
        assertThat(answer.path("resourceCreate").path("parentId").asString(), equalTo(rootId));
        assertThat(answer.path("restapiResources").path("template").asBoolean(), equalTo(true));
        assertThat(answer.path("restapiResources").path("templateSkipList").get(0).asString(), equalTo("position"));
        assertThat(answer.path("modelByName").path("flatten").isBoolean(), equalTo(true));
        assertThat(answer.path("documentationpartImport").path("failOnWarnings").isBoolean(), equalTo(true));

        JsonNode resources = only(records, "GetResources", false);
        assertThat(resources.path("requestParameters").path("restApiId").asString(), equalTo(apiId));
        assertThat(resources.path("responseElements").isNull(), equalTo(true));

        JsonNode resource = only(records, "CreateResource", false);
        assertThat(resource.path("requestParameters").path("parentId").asString(), equalTo(rootId));
        assertThat(resource.path("requestParameters").path("createResourceInput").path("pathPart").asString(),
                equalTo("echo"));
        assertThat(resource.path("responseElements").path("path").asString(), equalTo("/echo"));
        assertThat(resource.path("responseElements").path("resourceCreateChild").path("parentId").asString(),
                equalTo(resourceId));
        assertThat(resource.path("responseElements").path("methodPut").path("template").asBoolean(), equalTo(true));

        // As the 2026 records of PutMethod: apiKeyRequired given its default, a self link named after the method.
        JsonNode put = only(records, "PutMethod", false);
        assertThat(put.path("requestParameters").path("httpMethod").asString(), equalTo("GET"));
        assertThat(put.path("requestParameters").path("resourceId").asString(), equalTo(resourceId));
        JsonNode putInput = put.path("requestParameters").path("putMethodInput");
        assertThat(putInput.path("authorizationType").asString(), equalTo("NONE"));
        assertThat(putInput.path("apiKeyRequired").isBoolean(), equalTo(true));
        assertThat(put.path("responseElements").path("self").path("title").asString(), equalTo("GET"));
        assertThat(put.path("responseElements").path("methodresponsePut").path("template").asBoolean(),
                equalTo(true));

        // As the 2026 records of PutIntegration: the integration's own method in its body, the method's in its path.
        JsonNode integration = only(records, "PutIntegration", false);
        assertThat(integration.path("requestParameters").path("httpMethod").asString(), equalTo("GET"));
        assertThat(integration.path("requestParameters").path("putIntegrationInput").path("httpMethod").asString(),
                equalTo("POST"));
        assertThat(integration.path("responseElements").path("integrationUpdate").path("resourceId").asString(),
                equalTo(resourceId));

        JsonNode deployment = only(records, "CreateDeployment", false);
        assertThat(deployment.path("requestParameters").path("createDeploymentInput").path("stageName").asString(),
                equalTo("dev"));
        assertThat(deployment.path("responseElements").path("deploymentStages").path("deploymentId").asString(),
                equalTo(deploymentId));

        JsonNode deleted = only(records, "DeleteRestApi", false);
        assertThat(deleted.path("requestParameters").toString(),
                equalTo("{\"restApiId\":\"" + apiId + "\",\"template\":false}"));
        assertThat(deleted.path("responseElements").isNull(), equalTo(true));

        JsonNode missing = only(records, "GetRestApi", true);
        assertThat(missing.path("errorCode").asString(), equalTo("NotFoundException"));
        assertThat(missing.path("errorMessage").isString(), equalTo(true));
        assertThat(missing.path("responseElements").isNull(), equalTo(true));
    }

    @Test
    void httpApiCallsAreRecordedByTheirJsonNames() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-apigw2-logs-" + suffix;
        startTrail(account, "ct-apigw2-" + suffix, bucket);
        String authorization = auth(account, "apigateway");

        String apiId = json(call(authorization)
                .body("{\"name\":\"ct-apigw2-" + suffix + "\",\"protocolType\":\"HTTP\"}")
                .post("/v2/apis").then().statusCode(201).extract().asString()).path("apiId").asString();
        call(authorization).body("{\"stageName\":\"$default\",\"autoDeploy\":false,"
                + "\"stageVariables\":{\"stage\":\"probe\"}}")
                .post("/v2/apis/" + apiId + "/stages").then().statusCode(201);
        call(authorization).body("{\"description\":\"probe\"}")
                .patch("/v2/apis/" + apiId + "/stages/%24default").then().statusCode(200);
        call(authorization).body("{\"routeKey\":\"GET /echo\"}")
                .post("/v2/apis/missing0/routes").then().statusCode(404);
        call(authorization).delete("/v2/apis/" + apiId).then().statusCode(204);
        call(authorization).get("/v2/apis/" + apiId).then().statusCode(404);

        List<JsonNode> records = apiGatewayRecords(account, bucket);

        // As the 2026 record of CreateApi: the members by the names the JSON gives them, no "template".
        JsonNode created = only(records, "CreateApi", false);
        assertThat(created.path("requestParameters").path("name").asString(), equalTo("ct-apigw2-" + suffix));
        assertThat(created.path("requestParameters").path("protocolType").asString(), equalTo("HTTP"));
        assertThat(created.path("requestParameters").has("template"), equalTo(false));
        assertThat(created.path("responseElements").path("apiId").asString(), equalTo(apiId));
        assertThat(created.path("responseElements").path("createdDate").asString(), matchesPattern(SECOND));

        // As the 2026 records of CreateStage and UpdateStage: the stage's variables hidden in the answer.
        JsonNode stage = only(records, "CreateStage", false);
        assertThat(stage.path("requestParameters").path("apiId").asString(), equalTo(apiId));
        assertThat(stage.path("requestParameters").path("stageName").asString(), equalTo("$default"));
        assertThat(stage.path("responseElements").path("stageVariables").asString(), equalTo("***"));

        // As the 2026 record of UpdateStage: the stage's name as its path carried it.
        JsonNode updated = only(records, "UpdateStage", false);
        assertThat(updated.path("requestParameters").path("stageName").asString(), equalTo("%24default"));
        assertThat(updated.path("requestParameters").path("description").asString(), equalTo("probe"));
        assertThat(updated.path("responseElements").path("stageName").asString(), equalTo("$default"));

        // As the 2026 record of a CreateRoute API Gateway refused: no errorMessage, the message as the answer.
        JsonNode route = only(records, "CreateRoute", true);
        assertThat(route.path("errorCode").asString(), equalTo("NotFoundException"));
        assertThat(route.has("errorMessage"), equalTo(false));
        assertThat(route.path("requestParameters").path("routeKey").asString(), equalTo("GET /echo"));
        assertThat(route.path("responseElements").path("message").isString(), equalTo(true));

        JsonNode deleted = only(records, "DeleteApi", false);
        assertThat(deleted.path("requestParameters").toString(), equalTo("{\"apiId\":\"" + apiId + "\"}"));
        assertThat(deleted.path("responseElements").isNull(), equalTo(true));

        // As the 2026 record of a GetApi of a deleted API: no errorMessage, no answer.
        JsonNode missing = only(records, "GetApi", true);
        assertThat(missing.path("readOnly").asBoolean(), equalTo(true));
        assertThat(missing.path("errorCode").asString(), equalTo("NotFoundException"));
        assertThat(missing.has("errorMessage"), equalTo(false));
        assertThat(missing.path("responseElements").isNull(), equalTo(true));
    }

    @Test
    void aCallIamEnforcementRefusesIsRecordedAsAccessDenied() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-apigw-logs-" + suffix;
        startTrail(account, "ct-apigw-" + suffix, bucket);
        String user = "ct-user-" + suffix;
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);

        call(auth(credentials.accessKeyId(), "apigateway")).delete("/restapis/abcdef1234").then().statusCode(403);

        JsonNode refused = only(apiGatewayRecords(account, bucket), "DeleteRestApi", true);
        assertThat(refused.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refused.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(refused.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(refused.path("errorMessage").asString(), containsString("apigateway:DELETE"));
        assertThat(refused.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(refused.path("readOnly").asBoolean(), equalTo(false));
        assertThat(refused.path("requestParameters").isNull(), equalTo(true));
        assertThat(refused.path("responseElements").isNull(), equalTo(true));
    }

    private RequestSpecification call(String authorization) {
        return given().port(baseUri.getPort()).urlEncodingEnabled(false).contentType("application/json")
                .header("Authorization", authorization).when();
    }

    private static JsonNode json(String body) {
        return JacksonConfig.jsonMapper().readTree(body);
    }

    /** An account of its own, so that this test reads only its own records. */
    private static String account() {
        return "6617" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private void startTrail(String account, String trail, String bucket) {
        given().port(baseUri.getPort()).header("Authorization", auth(account, "s3"))
                .when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth(account, "s3"), bucket));
        cloudTrail(account, "CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + bucket + "\"}");
        cleanup.register(() -> cloudTrail(account, "DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        cloudTrail(account, "StartLogging", "{\"Name\":\"" + trail + "\"}");
    }

    private static void cloudTrail(String account, String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), action, body).then().statusCode(200);
    }

    /** The API Gateway records of {@code account}, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> apiGatewayRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> EVENT_SOURCE.equals(record.path("eventSource").asString()))
                .toList();
    }

    /** The one record of {@code eventName}, failed or not. */
    private static JsonNode only(List<JsonNode> records, String eventName, boolean failed) {
        List<JsonNode> found = records.stream()
                .filter(record -> eventName.equals(record.path("eventName").asString()))
                .filter(record -> record.has("errorCode") == failed)
                .toList();
        assertThat(eventName + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}
