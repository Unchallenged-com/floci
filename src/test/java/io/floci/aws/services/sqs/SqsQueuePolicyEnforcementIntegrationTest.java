package io.floci.aws.services.sqs;

import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.OrganizationsFixture;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.floci.aws.testing.SqsTestQueue;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.ValidatableResponse;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.http.urlconnection.UrlConnectionHttpClient;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.sqs.SqsClient;

import java.net.URI;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertEquals;

@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class SqsQueuePolicyEnforcementIntegrationTest {
    private static final String OWNER = "000000000451";
    private static final String OTHER = "000000000452";
    private static final String ORGANIZATION_MANAGEMENT = "000000000453";
    private static final String REGION = "us-east-1";
    private static final String SEND = """
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:SendMessage","Resource":"*"}]}
            """;
    private static final String READ_ONLY = """
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:GetQueueUrl","Resource":"*"}]}
            """;
    private static final String SQS_ADMIN = """
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:*","Resource":"*"}]}
            """;

    @TestHTTPResource
    URI baseUri;

    @Inject
    SqsService sqsService;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    private final OrganizationsFixture organizations = new OrganizationsFixture();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @AfterEach
    void removeTheOrganization() {
        organizations.cleanup();
    }

    @Test
    void queueUrlLookupRequiresTheOwnersArnAndHonorsExplicitDeny() {
        SqsTestQueue queue = queue();
        queue.addPermission("url-scoped", OTHER, "GetQueueUrl");
        String ownerOnly = """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                 "Action":"sqs:GetQueueUrl","Resource":"%s"}]}
                """.formatted(queue.arn());
        ownerRequest(user(OTHER, ownerOnly), queue).statusCode(200).body(containsString(queue.url()));
        String callerOnly = ownerOnly.replace(OWNER, OTHER);
        ownerRequest(user(OTHER, callerOnly), queue).statusCode(403);
        String denied = """
                {"Version":"2012-10-17","Statement":[
                 {"Effect":"Allow","Action":"sqs:GetQueueUrl","Resource":"*"},
                 {"Effect":"Deny","Action":"sqs:GetQueueUrl","Resource":"%s"}]}
                """.formatted(queue.arn());
        ownerRequest(user(OTHER, denied), queue).statusCode(403);
    }

    @Test
    void anEmptyOwnerUsesTheCallersQueueAndStillEnforcesItsPolicy() {
        SqsTestQueue queue = queue();
        String scoped = """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                 "Action":"sqs:GetQueueUrl","Resource":"%s"}]}
                """.formatted(queue.arn());
        String allowed = user(OWNER, scoped);
        String denied = user(OWNER, scoped.replace("\"Allow\"", "\"Deny\""));
        ownerRequest(allowed, queue, "").statusCode(200).body(containsString(queue.url()));
        jsonOwnerRequest(allowed, queueName(queue), "").statusCode(200).body("QueueUrl", is(queue.url()));
        ownerRequest(denied, queue, "").statusCode(403);
        jsonOwnerRequest(denied, queueName(queue), "").statusCode(400).body("__type", is("AccessDeniedException"));
    }

    @Test
    void aMalformedOwnerNeverFallsBackToAnExistingCallersQueue() {
        SqsTestQueue queue = queue();
        String allowed = user(OWNER, READ_ONLY);
        ownerRequest(allowed, queue, "not-an-account").statusCode(400)
                .body(containsString("AWS.SimpleQueueService.NonExistentQueue"));
        jsonOwnerRequest(allowed, queueName(queue), "not-an-account").statusCode(400)
                .body("__type", is("QueueDoesNotExist"));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aQueueNameCannotRedirectTheAuthorizedOwner(boolean json) {
        SqsTestQueue queue = queue();
        queue.setPolicy("""
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*",
                 "Action":"sqs:GetQueueUrl","Resource":"*"}]}
                """);
        String denied = """
                {"Version":"2012-10-17","Statement":[
                 {"Effect":"Allow","Action":"sqs:GetQueueUrl","Resource":"*"},
                 {"Effect":"Deny","Action":"sqs:GetQueueUrl","Resource":"%s"}]}
                """.formatted(queue.arn());
        String caller = user(OTHER, READ_ONLY);
        String name = OWNER + "/" + queueName(queue);
        if (json) {
            jsonOwnerRequest(caller, name, OTHER).statusCode(400).body("__type", is("QueueDoesNotExist"));
        } else {
            given().port(baseUri.getPort()).header("Authorization", auth(caller, "sqs"))
                    .contentType("application/x-www-form-urlencoded")
                    .formParam("Action", "GetQueueUrl").formParam("Version", "2012-11-05")
                    .formParam("QueueName", name).formParam("QueueOwnerAWSAccountId", OTHER)
                    .post("/").then().statusCode(400)
                    .body(containsString("AWS.SimpleQueueService.NonExistentQueue"));
        }
        ownerRequest(user(OTHER, READ_ONLY), queue).statusCode(200).body(containsString(queue.url()));
        ownerRequest(user(OTHER, denied), queue).statusCode(403);
    }

    @Test
    void aStructuredOwnerDoesNotMeanTheCallersAccount() {
        SqsTestQueue queue = queue();
        String caller = user(OWNER, READ_ONLY);
        for (Object owner : List.of(Map.of(), List.of(), true, 451)) {
            jsonOwnerRequest(caller, queueName(queue), owner).statusCode(400)
                    .body("__type", is("com.amazon.coral.service#SerializationException"));
        }
        jsonOwnerRequest(caller, queueName(queue), 451).statusCode(400)
                .body("Message", is("NUMBER_VALUE cannot be converted to String"));
        jsonOwnerRequest(caller, queueName(queue), Map.of()).statusCode(400)
                .body("Message", is("Start of structure or map found where not expected"));
        jsonOwnerRequest(caller, queueName(queue), "").statusCode(200).body("QueueUrl", is(queue.url()));
        jsonOwnerRequest(caller, queueName(queue), null).statusCode(200).body("QueueUrl", is(queue.url()));
    }

    @Test
    void aNonStringQueueNameUsesTheSameDeserializerAsTheOwner() {
        SqsTestQueue queue = queue();
        String caller = user(OWNER, READ_ONLY);
        for (Object name : List.of(Map.of(), List.of(), true, 451)) {
            jsonOwnerRequest(caller, name, OWNER).statusCode(400)
                    .body("__type", is("com.amazon.coral.service#SerializationException"));
        }
        jsonOwnerRequest(caller, 451, OWNER).statusCode(400)
                .body("Message", is("NUMBER_VALUE cannot be converted to String"));
        jsonOwnerRequest(caller, Map.of(), OWNER).statusCode(400)
                .body("Message", is("Start of structure or map found where not expected"));
        jsonOwnerRequest(caller, queueName(queue), OWNER).statusCode(200).body("QueueUrl", is(queue.url()));
    }

    @Test
    void anotherAccountNeedsTheQueueToGrantIt() {
        SqsTestQueue queue = queue();
        String accessKey = user(OTHER, SEND);

        send(accessKey, queue).statusCode(403);

        queue.addPermission("from-other", OTHER, "SendMessage");
        send(accessKey, queue).statusCode(200);
        assertEquals("hello", queue.receive().getFirst().getBody());
    }

    @Test
    void anotherAccountGetsTheQueueUrlByOwnerOnlyWhenTheQueueGrantsIt() {
        // A producer in another account finds a queue it may send to by name and owner (QueueOwnerAWSAccountId),
        // as an SDK client resolving a cross-account queue does.
        SqsTestQueue queue = queue();
        String name = "sqs-owner-" + UUID.randomUUID();
        String authorization = auth(OTHER, REGION, "iam");
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(), authorization, name);
        EnforcementFixtures.putUserPolicy(baseUri.getPort(), authorization, name, "p", READ_ONLY);

        ownerRequest(credentials.accessKeyId(), queue).statusCode(403);

        queue.addPermission("url-from-other", OTHER, "GetQueueUrl");
        ownerRequest(credentials.accessKeyId(), queue).statusCode(200).body(containsString(queue.url()));
        try (SqsClient client = SqsClient.builder().endpointOverride(baseUri).region(Region.of(REGION))
                .credentialsProvider(StaticCredentialsProvider.create(
                        AwsBasicCredentials.create(credentials.accessKeyId(), credentials.secretAccessKey())))
                .httpClientBuilder(UrlConnectionHttpClient.builder())
                .overrideConfiguration(config -> config.apiCallTimeout(Duration.ofSeconds(10)))
                .build()) {
            assertEquals(queue.url(), client.getQueueUrl(request -> request.queueName(queueName(queue))
                    .queueOwnerAWSAccountId(OWNER)).queueUrl());
        }
        // The grant names GetQueueUrl only.
        send(credentials.accessKeyId(), queue).statusCode(403);
    }

    @Test
    void aQueueGrantDoesNotReplaceTheOtherAccountsOwnPolicy() {
        SqsTestQueue queue = queue();
        queue.addPermission("from-other", OTHER, "SendMessage");

        send(user(OTHER, READ_ONLY), queue).statusCode(403);
    }

    @Test
    void aQueuePolicyAloneAllowsAUserOfItsOwnAccount() {
        SqsTestQueue queue = queue();
        String name = "sqs-policy-" + UUID.randomUUID();
        String accessKey = user(OWNER, name, READ_ONLY);

        send(accessKey, queue).statusCode(403);

        queue.setPolicy(policy("Allow", "arn:aws:iam::" + OWNER + ":user/" + name, queue.arn()));
        send(accessKey, queue).statusCode(200);
    }

    @Test
    void aQueuePolicyDenyRefusesAUserAllowedTheAction() {
        SqsTestQueue queue = queue();
        String name = "sqs-policy-" + UUID.randomUUID();
        String accessKey = user(OWNER, name, SEND);

        send(accessKey, queue).statusCode(200);

        queue.setPolicy(policy("Deny", "arn:aws:iam::" + OWNER + ":user/" + name, queue.arn()));
        send(accessKey, queue).statusCode(403);
    }

    /**
     * The IAM User Guide lists "Edit or delete an Amazon SQS resource-based policy that denies all principals" among
     * the tasks that require root user credentials, and names the calls the task makes: ListQueues, GetQueueUrl,
     * GetQueueAttributes and SetQueueAttributes. The root of a member account whose organization enables service
     * control policies is checked like any principal; the queue policy still refuses it every other call, and an
     * administrator of the account all of them.
     */
    @Test
    void theOwnersRootRemovesAQueuePolicyThatDeniesEveryone() {
        String member = memberAccountUnderServiceControlPolicies();
        SqsTestQueue queue = SqsTestQueue.create(sqsService, member, REGION, "sqs-policy-");
        cleanup.register(queue::delete);
        queue.setPolicy("""
                {"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*",
                 "Action":"sqs:*","Resource":"%s"}]}
                """.formatted(queue.arn()));
        String admin = user(member, SQS_ADMIN);

        send(member, queue).statusCode(403);
        getAttributes(admin, queue).statusCode(403);
        setPolicy(admin, queue, "").statusCode(403);

        ownerRequest(member, queue, member).statusCode(200).body(containsString(queue.url()));
        getAttributes(member, queue).statusCode(200).body(containsString("Deny"));
        setPolicy(member, queue, "").statusCode(200);

        send(member, queue).statusCode(200);
        send(admin, queue).statusCode(200);
    }

    private ValidatableResponse ownerRequest(String accessKey, SqsTestQueue queue) {
        return ownerRequest(accessKey, queue, OWNER);
    }

    private ValidatableResponse ownerRequest(String accessKey, SqsTestQueue queue, String owner) {
        return given().port(baseUri.getPort()).header("Authorization", auth(accessKey, "sqs"))
                .contentType("application/x-www-form-urlencoded")
                .formParam("Action", "GetQueueUrl").formParam("Version", "2012-11-05")
                .formParam("QueueName", queueName(queue)).formParam("QueueOwnerAWSAccountId", owner)
                .post("/").then();
    }

    private ValidatableResponse jsonOwnerRequest(String accessKey, Object name, Object owner) {
        Map<String, Object> request = new HashMap<>();
        request.put("QueueName", name);
        request.put("QueueOwnerAWSAccountId", owner);
        return given().port(baseUri.getPort()).header("Authorization", auth(accessKey, "sqs"))
                .header("X-Amz-Target", "AmazonSQS.GetQueueUrl").contentType("application/x-amz-json-1.0")
                .body(request)
                .post("/").then();
    }

    private static String queueName(SqsTestQueue queue) {
        return queue.url().substring(queue.url().lastIndexOf('/') + 1);
    }

    private static String policy(String effect, String principal, String queueArn) {
        return """
                {"Version":"2012-10-17","Statement":[{"Effect":"%s","Principal":{"AWS":"%s"},
                 "Action":"sqs:SendMessage","Resource":"%s"}]}
                """.formatted(effect, principal, queueArn);
    }

    /** A member account of an organization of {@code ORGANIZATION_MANAGEMENT} with service control policies on. */
    private String memberAccountUnderServiceControlPolicies() {
        organizations.request(ORGANIZATION_MANAGEMENT, "CreateOrganization", "{\"FeatureSet\":\"ALL\"}")
                .post("/").then().statusCode(200);
        String rootId = organizations.request(ORGANIZATION_MANAGEMENT, "ListRoots", "{}")
                .post("/").then().statusCode(200).extract().jsonPath().getString("Roots[0].Id");
        // FullAWSAccess is attached to a new root, so enabling the type denies nothing on its own.
        organizations.request(ORGANIZATION_MANAGEMENT, "EnablePolicyType", "{\"RootId\":\"" + rootId
                + "\",\"PolicyType\":\"SERVICE_CONTROL_POLICY\"}").post("/").then().statusCode(200);
        return organizations.createAccount(ORGANIZATION_MANAGEMENT, "queues@example.com", "queues");
    }

    private SqsTestQueue queue() {
        SqsTestQueue queue = SqsTestQueue.create(sqsService, OWNER, REGION, "sqs-policy-");
        cleanup.register(queue::delete);
        return queue;
    }

    private String user(String account, String policy) {
        return user(account, "sqs-policy-" + UUID.randomUUID(), policy);
    }

    private String user(String account, String name, String policy) {
        String authorization = auth(account, "iam");
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(), authorization, name);
        EnforcementFixtures.putUserPolicy(baseUri.getPort(), authorization, name, "p", policy);
        return credentials.accessKeyId();
    }

    private ValidatableResponse getAttributes(String accessKey, SqsTestQueue queue) {
        return given().port(baseUri.getPort()).header("Authorization", auth(accessKey, "sqs"))
                .contentType("application/x-www-form-urlencoded")
                .formParam("Action", "GetQueueAttributes").formParam("Version", "2012-11-05")
                .formParam("QueueUrl", queue.url()).formParam("AttributeName.1", "All")
                .post("/").then();
    }

    private ValidatableResponse setPolicy(String accessKey, SqsTestQueue queue, String policy) {
        return given().port(baseUri.getPort()).header("Authorization", auth(accessKey, "sqs"))
                .contentType("application/x-www-form-urlencoded")
                .formParam("Action", "SetQueueAttributes").formParam("Version", "2012-11-05")
                .formParam("QueueUrl", queue.url()).formParam("Attribute.1.Name", "Policy")
                .formParam("Attribute.1.Value", policy)
                .post("/").then();
    }

    private ValidatableResponse send(String accessKey, SqsTestQueue queue) {
        return given().port(baseUri.getPort()).header("Authorization", auth(accessKey, "sqs"))
                .contentType("application/x-www-form-urlencoded")
                .formParam("Action", "SendMessage").formParam("Version", "2012-11-05")
                .formParam("QueueUrl", queue.url()).formParam("MessageBody", "hello")
                .post("/").then();
    }
}
