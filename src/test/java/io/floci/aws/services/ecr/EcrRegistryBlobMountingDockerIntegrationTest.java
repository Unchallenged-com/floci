package io.floci.aws.services.ecr;

import io.floci.aws.core.common.Digests;
import io.floci.aws.services.iam.IamService;
import io.floci.aws.services.iam.model.AccessKey;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EcrTestImages;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.SidecarContainersProfile;
import io.floci.aws.testing.SidecarIamEnforcementProfile;
import io.floci.aws.testing.SignedIamUsers;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.RestAssured;
import io.restassured.builder.RequestSpecBuilder;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ecr.EcrClient;
import software.amazon.awssdk.services.ecr.model.EncryptionType;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Cross-repository blob mounts ({@code POST /v2/<name>/blobs/uploads/?mount=<digest>&from=<other>}) as the ECR user
 * guide's "Blob mounting in Amazon ECR" describes them: a layer is mounted only with the registry's
 * {@code BLOB_MOUNTING} setting {@code ENABLED}, from a repository "within the same registry (same account and
 * region)" whose encryption is the same, and the caller "need[s] {@code ecr:GetDownloadUrlForLayer} IAM permission on a
 * repository to mount layers from it". A mount the registry does not make starts an upload instead, the {@code 202}
 * the distribution specification names for a registry "unable to mount the requested blob".
 */
@QuarkusTest
@TestProfile(SidecarIamEnforcementProfile.class)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class EcrRegistryBlobMountingDockerIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String OTHER_ACCOUNT = "111111111111";
    private static final String REGION = "us-east-1";

    private final String prefix = "blob-mount/" + UUID.randomUUID().toString().substring(0, 8);
    private final String source = prefix + "/source";
    private final String kmsSource = prefix + "/kms-source";
    private final byte[] layer = "a layer shared across repositories".getBytes(StandardCharsets.UTF_8);
    private final String digest = "sha256:" + Digests.sha256Hex(layer);
    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Inject
    IamService iam;

    private EcrClient admin;
    private String token;
    private int targets;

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
        admin.createRepository(request -> request.repositoryName(source));
        admin.createRepository(request -> request.repositoryName(kmsSource)
                .encryptionConfiguration(encryption -> encryption.encryptionType(EncryptionType.KMS)));
        token = token(admin);
        withToken(token, () -> {
            EcrTestImages.uploadBlob(host(), source, digest, layer);
            EcrTestImages.uploadBlob(host(), kmsSource, digest, layer);
        });
    }

    @AfterAll
    void cleanUp() {
        if (admin != null) {
            admin.putAccountSetting(request -> request.name("BLOB_MOUNTING").value("DISABLED"));
            for (int i = 1; i <= targets; i++) {
                String name = prefix + "/target-" + i;
                admin.deleteRepository(request -> request.repositoryName(name).force(true));
            }
            admin.deleteRepository(request -> request.repositoryName(source).force(true));
            admin.deleteRepository(request -> request.repositoryName(kmsSource).force(true));
            admin.close();
        }
    }

    @Test
    @Order(1)
    void withBlobMountingDisabledAMountStartsAnUpload() {
        String target = target();

        Response hostStyle = given().header("Host", host()).header("Authorization", "Basic " + token)
                .redirects().follow(false).urlEncodingEnabled(false)
                .post("/v2/" + target + "/blobs/uploads/?mount=" + digest + "&from=" + source);
        Response pathStyle = given().header("Authorization", "Basic " + token)
                .redirects().follow(false).urlEncodingEnabled(false)
                .post(pathStyle(target) + "/blobs/uploads/?mount=" + digest + "&from=" + pathStyleName(source));

        assertEquals(202, hostStyle.statusCode());
        assertEquals(202, pathStyle.statusCode());
        assertEquals(404, layerHead(target));
    }

    @Test
    @Order(2)
    void withBlobMountingEnabledALayerIsMountedFromARepositoryOfTheSameRegistry() {
        admin.putAccountSetting(request -> request.name("BLOB_MOUNTING").value("ENABLED"));
        String hostTarget = target();
        String pathTarget = target();

        Response hostStyle = given().header("Host", host()).header("Authorization", "Basic " + token)
                .redirects().follow(false).urlEncodingEnabled(false)
                .post("/v2/" + hostTarget + "/blobs/uploads/?mount=" + digest + "&from=" + source);
        Response pathStyle = given().header("Authorization", "Basic " + token)
                .redirects().follow(false).urlEncodingEnabled(false)
                .post(pathStyle(pathTarget) + "/blobs/uploads/?mount=" + digest + "&from=" + pathStyleName(source));

        assertEquals(201, hostStyle.statusCode());
        assertEquals("/v2/" + hostTarget + "/blobs/" + digest, hostStyle.header("Location"));
        assertEquals(digest, hostStyle.header("Docker-Content-Digest"));
        assertEquals(201, pathStyle.statusCode());
        assertEquals(200, layerHead(hostTarget));
        assertEquals(200, layerHead(pathTarget));
    }

    @Test
    @Order(3)
    void aLayerIsNotMountedFromARepositoryEncryptedOtherwise() {
        String target = target();

        Response response = given().header("Host", host()).header("Authorization", "Basic " + token)
                .redirects().follow(false).urlEncodingEnabled(false)
                .post("/v2/" + target + "/blobs/uploads/?mount=" + digest + "&from=" + kmsSource);

        assertEquals(202, response.statusCode());
        assertEquals(404, layerHead(target));
    }

    @Test
    @Order(4)
    void aLayerIsNotMountedFromAnotherAccountsRegistry() {
        AccessKey otherKey = SignedIamUsers.createUser(iam, cleanup, OTHER_ACCOUNT,
                "ecr-other-" + UUID.randomUUID().toString().substring(0, 8), "ecr", """
                        {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"ecr:*","Resource":"*"}]}""");
        String target = target();
        String otherSource = OTHER_ACCOUNT + "/" + REGION + "/" + source;
        try (EcrClient other = AwsTestClients.create(EcrClient.builder(), otherKey.getAccessKeyId(),
                otherKey.getSecretAccessKey(), Region.US_EAST_1)) {
            other.putAccountSetting(request -> request.name("BLOB_MOUNTING").value("ENABLED"));
            other.createRepository(request -> request.repositoryName(source));
            try {
                withToken(token(other), () -> EcrTestImages.uploadBlob(
                        OTHER_ACCOUNT + ".dkr.ecr." + REGION + ".localhost:" + RestAssured.port, source, digest,
                        layer));

                Response response = given().header("Authorization", "Basic " + token)
                        .redirects().follow(false).urlEncodingEnabled(false)
                        .post(pathStyle(target) + "/blobs/uploads/?mount=" + digest + "&from=" + otherSource);

                assertEquals(202, response.statusCode());
                assertEquals(404, layerHead(target));
            } finally {
                other.deleteRepository(request -> request.repositoryName(source).force(true));
                other.putAccountSetting(request -> request.name("BLOB_MOUNTING").value("DISABLED"));
            }
        }
    }

    @Test
    @Order(5)
    void aCallerWithoutGetDownloadUrlForLayerOnTheSourceDoesNotMountFromIt() throws Exception {
        String target = target();
        String pushOnly = """
                {"Version":"2012-10-17","Statement":[
                 {"Effect":"Allow","Action":"ecr:GetAuthorizationToken","Resource":"*"},
                 {"Effect":"Allow","Action":["ecr:InitiateLayerUpload","ecr:UploadLayerPart",
                  "ecr:CompleteLayerUpload","ecr:BatchCheckLayerAvailability"],"Resource":"%s"}]}"""
                .formatted(repositoryArn(target));
        try (SignedIamUsers.User user = SignedIamUsers.createUser(endpoint(), "ecr-mounter-", "push", pushOnly)) {
            String userToken = token(user);

            Response refused = given().header("Host", host()).header("Authorization", "Basic " + userToken)
                    .redirects().follow(false).urlEncodingEnabled(false)
                    .post("/v2/" + target + "/blobs/uploads/?mount=" + digest + "&from=" + source);
            assertEquals(202, refused.statusCode());
            assertEquals(404, layerHead(target));

            SignedIamUsers.iam(endpoint(), "PutUserPolicy", Map.of("UserName", user.name(), "PolicyName", "push",
                    "PolicyDocument", pushOnly.substring(0, pushOnly.length() - 2)
                            + ",{\"Effect\":\"Allow\",\"Action\":\"ecr:GetDownloadUrlForLayer\",\"Resource\":\""
                            + repositoryArn(source) + "\"}]}")).then().statusCode(200);

            Response mounted = given().header("Host", host()).header("Authorization", "Basic " + userToken)
                    .redirects().follow(false).urlEncodingEnabled(false)
                    .post("/v2/" + target + "/blobs/uploads/?mount=" + digest + "&from=" + source);
            assertEquals(201, mounted.statusCode());
            assertEquals(200, layerHead(target));
        }
    }

    private String target() {
        targets++;
        String name = prefix + "/target-" + targets;
        admin.createRepository(request -> request.repositoryName(name));
        return name;
    }

    private int layerHead(String repository) {
        return given().header("Host", host()).header("Authorization", "Basic " + token)
                .head("/v2/" + repository + "/blobs/" + digest).statusCode();
    }

    private static String pathStyleName(String repository) {
        return ACCOUNT + "/" + REGION + "/" + repository;
    }

    private static String pathStyle(String repository) {
        return "/v2/" + pathStyleName(repository);
    }

    private static String repositoryArn(String repository) {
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
