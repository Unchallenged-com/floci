package io.floci.aws.services.ecr;

import io.floci.aws.core.common.Digests;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EcrTestImages;
import io.floci.aws.testing.SidecarContainersProfile;
import io.floci.aws.testing.SidecarIamEnforcementProfile;
import io.floci.aws.testing.SignedIamUsers;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.RestAssured;
import io.restassured.builder.RequestSpecBuilder;
import io.restassured.response.Response;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ecr.EcrClient;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Registry requests under IAM enforcement, with registry authentication on, as the ECR user guide puts it: a token
 * "doesn't give you additional Amazon ECR permissions. You must still have permission to perform the requested Amazon
 * ECR actions". Each request made with a token is decided on the policies its caller holds at that request, for the
 * action a Docker client's pull or push calls for it, and a refusal is ECR's {@code DENIED} error carrying IAM's
 * message, as Docker prints it: {@code denied: User: ... is not authorized to perform: ecr:BatchGetImage on resource:
 * arn:aws:ecr:...:repository/... because no identity-based policy allows the ecr:BatchGetImage action}.
 */
@QuarkusTest
@TestProfile(SidecarIamEnforcementProfile.class)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class EcrRegistryIamDockerIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String REGION = "us-east-1";

    private final String repository = "registry-iam/" + UUID.randomUUID().toString().substring(0, 8);
    private final byte[] layer = "a layer behind IAM".getBytes(StandardCharsets.UTF_8);
    private final String digest = "sha256:" + Digests.sha256Hex(layer);
    private EcrClient admin;

    @BeforeAll
    static void requireDocker() {
        SidecarContainersProfile.requireDockerAndImage("floci.services.ecr.registry-image");
    }

    /** Once, but per test: RestAssured has its port only once a test starts. */
    @BeforeEach
    void setUp() {
        if (admin != null) {
            return;
        }
        admin = AwsTestClients.create(EcrClient.builder(), "test", Region.US_EAST_1);
        admin.createRepository(request -> request.repositoryName(repository));
        withToken(token(admin), () -> EcrTestImages.uploadBlob(host(), repository, digest, layer));
    }

    @AfterAll
    void cleanUp() {
        if (admin != null) {
            admin.deleteRepository(request -> request.repositoryName(repository).force(true));
            admin.close();
        }
    }

    @Test
    void aCallerAllowedOnlyTheTokenIsDeniedAPullWithIamsMessage() throws Exception {
        try (SignedIamUsers.User user = SignedIamUsers.createUser(endpoint(), "ecr-token-only-", "token",
                policy("ecr:GetAuthorizationToken", "*"))) {
            String token = token(user);

            Response response = given().header("Host", host()).header("Authorization", "Basic " + token)
                    .get("/v2/" + repository + "/manifests/latest");

            assertEquals(403, response.statusCode());
            assertEquals("registry/2.0", response.header("Docker-Distribution-API-Version"));
            assertEquals("DENIED", response.jsonPath().getString("errors[0].code"));
            assertEquals("User: arn:aws:iam::" + ACCOUNT + ":user/" + user.name()
                    + " is not authorized to perform: ecr:BatchGetImage on resource: " + repositoryArn()
                    + " because no identity-based policy allows the ecr:BatchGetImage action",
                    response.jsonPath().getString("errors[0].message"));
        }
    }

    @Test
    void aPullerReadsALayerButIsDeniedAnUpload() throws Exception {
        try (SignedIamUsers.User user = SignedIamUsers.createUser(endpoint(), "ecr-puller-", "pull",
                pullPolicy())) {
            String token = token(user);

            Response pulled = given().header("Host", host()).header("Authorization", "Basic " + token)
                    .get("/v2/" + repository + "/blobs/" + digest);
            Response upload = given().header("Host", host()).header("Authorization", "Basic " + token)
                    .post("/v2/" + repository + "/blobs/uploads/");

            assertEquals(200, pulled.statusCode());
            assertArrayEquals(layer, pulled.asByteArray());
            assertEquals(403, upload.statusCode());
            assertEquals("User: arn:aws:iam::" + ACCOUNT + ":user/" + user.name()
                    + " is not authorized to perform: ecr:InitiateLayerUpload on resource: " + repositoryArn()
                    + " because no identity-based policy allows the ecr:InitiateLayerUpload action",
                    upload.jsonPath().getString("errors[0].message"));
        }
    }

    @Test
    void aTokenIsDecidedOnItsCallersPoliciesAtEachUse() throws Exception {
        try (SignedIamUsers.User user = SignedIamUsers.createUser(endpoint(), "ecr-revoked-", "pull",
                pullPolicy())) {
            String token = token(user);
            given().header("Host", host()).header("Authorization", "Basic " + token)
                    .get("/v2/" + repository + "/blobs/" + digest).then().statusCode(200);

            SignedIamUsers.iam(endpoint(), "PutUserPolicy", Map.of("UserName", user.name(), "PolicyName", "pull",
                    "PolicyDocument", policy("ecr:GetAuthorizationToken", "*"))).then().statusCode(200);

            Response response = given().header("Host", host()).header("Authorization", "Basic " + token)
                    .get("/v2/" + repository + "/blobs/" + digest);
            assertEquals(403, response.statusCode());
            assertEquals("DENIED", response.jsonPath().getString("errors[0].code"));
        }
    }

    private String pullPolicy() {
        return """
                {"Version":"2012-10-17","Statement":[
                 {"Effect":"Allow","Action":"ecr:GetAuthorizationToken","Resource":"*"},
                 {"Effect":"Allow","Action":["ecr:BatchGetImage","ecr:GetDownloadUrlForLayer",
                  "ecr:BatchCheckLayerAvailability"],"Resource":"%s"}]}""".formatted(repositoryArn());
    }

    private static String policy(String action, String resource) {
        return "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"" + action
                + "\",\"Resource\":\"" + resource + "\"}]}";
    }

    private String repositoryArn() {
        return "arn:aws:ecr:" + REGION + ":" + ACCOUNT + ":repository/" + repository;
    }

    private static String token(SignedIamUsers.User user) {
        try (EcrClient client = AwsTestClients.create(EcrClient.builder(), user.accessKeyId(),
                user.secretAccessKey(), Region.US_EAST_1)) {
            return token(client);
        }
    }

    private static String token(EcrClient client) {
        return client.getAuthorizationToken().authorizationData().getFirst().authorizationToken();
    }

    private static void withToken(String token, Runnable requests) {
        RestAssured.requestSpecification = new RequestSpecBuilder()
                .addHeader("Authorization", "Basic " + token).build();
        try {
            requests.run();
        } finally {
            RestAssured.requestSpecification = null;
        }
    }

    private static String host() {
        return ACCOUNT + ".dkr.ecr." + REGION + ".localhost:" + RestAssured.port;
    }

    private static URI endpoint() {
        return URI.create("http://localhost:" + RestAssured.port + "/");
    }
}
