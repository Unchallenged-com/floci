package io.floci.aws.services.eks;

import com.github.dockerjava.api.DockerClient;
import io.floci.aws.services.eks.model.Cluster;
import io.floci.aws.testing.DockerAvailability;
import io.floci.aws.testing.EcrRequests;
import io.floci.aws.testing.EcrTestImages;
import io.floci.aws.testing.EksTestNode;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.RestAssured;
import io.restassured.builder.RequestSpecBuilder;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import java.io.IOException;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static io.restassured.RestAssured.given;

/**
 * The registry mirror Floci gives a k3s node, with registry authentication on: the registry challenges every request
 * without a token, so a pod's image is pulled only if the node's containerd presents the credential the mirror was
 * given. The image is pushed with a token {@code GetAuthorizationToken} issued, and nothing but Floci holds it.
 *
 * <p>A nightly check: it starts a k3s cluster. Its own profile has Floci listen on the port it advertises, which is the
 * one the generated mirror sends the node to.
 */
@QuarkusTest
@TestProfile(EksEcrMirrorRegistryAuthNightlyIntegrationTest.Profile.class)
@EnabledIfSystemProperty(named = "nightly.checks.enabled", matches = "true")
// Bounded waits: the k3s image's pull and the API server, two minutes, then one pod.
@Timeout(value = 10, unit = TimeUnit.MINUTES)
class EksEcrMirrorRegistryAuthNightlyIntegrationTest {

    /** EKS runs its clusters for real, Floci listens on the port its registry mirror names, and tokens are required. */
    public static final class Profile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of(
                    "floci.services.eks.mock", "false",
                    "floci.services.ecr.registry-auth-enabled", "true",
                    "quarkus.http.test-port", String.valueOf(PORT),
                    "floci.port", String.valueOf(PORT),
                    "floci.base-url", "http://localhost:" + PORT);
        }
    }

    private static final int PORT = 4594;
    private static final String REGION = "us-east-1";
    private static final String ACCOUNT = "000000000000";
    private static final Duration API_SERVER_TIMEOUT = Duration.ofSeconds(120);
    private static final Duration POD_TIMEOUT = Duration.ofSeconds(90);

    @Inject
    DockerClient dockerClient;

    @Inject
    EksClusterManager eksClusterManager;

    private Cluster cluster;
    private String repository;

    @BeforeEach
    void requireDocker() {
        Assumptions.assumeTrue(DockerAvailability.answers(dockerClient),
                "Docker daemon must be available for the EKS registry mirror check");
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @AfterEach
    void tearDown() {
        RestAssured.requestSpecification = null;
        if (cluster != null) {
            eksClusterManager.stopCluster(cluster);
        }
        if (repository != null) {
            EcrRequests.ecr(ACCOUNT, REGION, "DeleteRepository",
                    "{\"repositoryName\":\"" + repository + "\",\"force\":true}");
        }
    }

    @Test
    void aPodPullsItsImageThroughTheMirrorWhileTheRegistryRequiresTokens() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        repository = "mirror-auth-" + suffix;
        EcrRequests.ecr(ACCOUNT, REGION, "CreateRepository", "{\"repositoryName\":\"" + repository + "\"}");
        RestAssured.requestSpecification = new RequestSpecBuilder()
                .addHeader("Authorization", "Basic " + token()).build();
        EcrTestImages.pushSleepImage(dockerClient, ACCOUNT + ".dkr.ecr." + REGION + ".localhost:" + PORT, repository,
                "v1");
        RestAssured.requestSpecification = null;

        cluster = EksTestNode.cluster(ACCOUNT, "ecr-mirror-auth-" + suffix);
        EksTestNode node = EksTestNode.start(dockerClient, eksClusterManager, cluster, API_SERVER_TIMEOUT);

        node.apply("""
                apiVersion: v1
                kind: Pod
                metadata:
                  name: mirrored
                spec:
                  containers:
                  - name: workload
                    image: %s
                    command: ["/bin/sleep", "3600"]
                """.formatted(ACCOUNT + ".dkr.ecr." + REGION + ".amazonaws.com/" + repository + ":v1"));
        node.awaitPodRunning("mirrored", POD_TIMEOUT);
    }

    /** {@code GetAuthorizationToken}'s token for the account, as {@code docker login} presents it. */
    private static String token() {
        return given().header("X-Amz-Target", "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken")
                .header("Authorization", EnforcementFixtures.auth(ACCOUNT, REGION, "ecr"))
                .contentType("application/x-amz-json-1.1")
                .body("{}")
                .when().post("/")
                .then().statusCode(200)
                .extract().path("authorizationData[0].authorizationToken");
    }
}
