package io.floci.aws.services.docdb;

import com.github.dockerjava.api.DockerClient;
import com.github.dockerjava.api.command.InspectContainerResponse;
import com.github.dockerjava.api.exception.NotFoundException;
import io.floci.aws.services.docdb.container.DocDbContainerHandle;
import io.floci.aws.services.docdb.container.DocDbContainerManager;
import io.floci.aws.services.docdb.model.DocDbCluster;
import io.floci.aws.testing.DockerAvailability;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A cluster's MongoDB container takes the anonymous volumes its image declares ({@code /data/configdb}) with it,
 * when the cluster is deleted and when shutdown stops it, while the cluster's data volume stays as the storage policy
 * says. Stopping the container, as shutdown does, stands in for the shutdown.
 *
 * <p>A Docker end-to-end check: it runs real MongoDB containers, with persistent storage so that each cluster has a
 * data volume of its own beside the anonymous ones.
 */
@QuarkusTest
@TestProfile(DocDbContainerVolumesDockerNightlyIntegrationTest.Profile.class)
@EnabledIfSystemProperty(named = "nightly.checks.enabled", matches = "true")
@Timeout(value = 10, unit = TimeUnit.MINUTES)
class DocDbContainerVolumesDockerNightlyIntegrationTest {

    /** Real MongoDB containers, the cluster records on disk, and data volumes kept when their clusters go. */
    public static final class Profile implements QuarkusTestProfile {
        private static final String DATA = "./target/test-data/docdb-volumes-" + UUID.randomUUID();

        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci.services.docdb.mock", "false",
                    "floci.storage.mode", "persistent",
                    "floci.storage.persistent-path", DATA,
                    "floci.storage.prune-volumes-on-delete", "false");
        }
    }

    private static final String FORM = "application/x-www-form-urlencoded";
    private static final String REGION = "us-east-1";
    private static final String DATA_PATH = "/data/db";
    private static final String AUTH = "AWS4-HMAC-SHA256 Credential=test/20260615/" + REGION
            + "/docdb/aws4_request, SignedHeaders=content-type;host, Signature=test";

    @Inject
    DockerClient dockerClient;

    @Inject
    DocDbService docDbService;

    @Inject
    DocDbContainerManager containerManager;

    @BeforeEach
    void requireDocker() {
        Assumptions.assumeTrue(DockerAvailability.answers(dockerClient),
                "Docker daemon must be available for the DocumentDB volume check");
    }

    @Test
    void deletingAClusterRemovesItsContainersAnonymousVolumesAndKeepsItsDataVolume() {
        String id = "volumes-" + UUID.randomUUID().toString().substring(0, 8);
        List<String> kept = new ArrayList<>();
        try {
            DocDbCluster cluster = create(id);
            List<String> anonymous = anonymousVolumes(cluster.getContainerId());
            kept.add(dataVolume(cluster.getContainerId()));

            delete(id);

            assertGone(anonymous);
            assertTrue(volumeExists(kept.getFirst()), kept.getFirst());
        } finally {
            delete(id);
            kept.forEach(this::removeVolume);
        }
    }

    @Test
    void stoppingAClustersContainerRemovesItsAnonymousVolumesAndKeepsItsDataVolume() {
        String id = "volumes-" + UUID.randomUUID().toString().substring(0, 8);
        List<String> kept = new ArrayList<>();
        try {
            DocDbCluster cluster = create(id);
            List<String> anonymous = anonymousVolumes(cluster.getContainerId());
            kept.add(dataVolume(cluster.getContainerId()));

            containerManager.stop(new DocDbContainerHandle(cluster.getContainerId(), id,
                    cluster.getContainerHost(), cluster.getContainerPort()));

            assertGone(anonymous);
            assertTrue(volumeExists(kept.getFirst()), kept.getFirst());
        } finally {
            delete(id);
            kept.forEach(this::removeVolume);
        }
    }

    private DocDbCluster create(String id) {
        given().header("Authorization", AUTH).contentType(FORM)
                .formParam("Action", "CreateDBCluster")
                .formParam("DBClusterIdentifier", id)
                .formParam("Engine", "docdb")
                .formParam("MasterUsername", "docdbadmin")
                .formParam("MasterUserPassword", "volumes99password")
                .when().post("/")
                .then().statusCode(200);
        DocDbCluster cluster = docDbService.getDbCluster(id, REGION);
        assertNotNull(cluster.getContainerId(), "cluster " + id + " has no container");
        return cluster;
    }

    private static void delete(String id) {
        given().header("Authorization", AUTH).contentType(FORM)
                .formParam("Action", "DeleteDBCluster")
                .formParam("DBClusterIdentifier", id)
                .formParam("SkipFinalSnapshot", "true")
                .when().post("/");
    }

    private List<InspectContainerResponse.Mount> volumeMounts(String containerId) {
        List<InspectContainerResponse.Mount> volumes = new ArrayList<>();
        for (InspectContainerResponse.Mount mount : dockerClient.inspectContainerCmd(containerId).exec().getMounts()) {
            if (mount.getName() != null) {
                volumes.add(mount);
            }
        }
        return volumes;
    }

    private String dataVolume(String containerId) {
        for (InspectContainerResponse.Mount mount : volumeMounts(containerId)) {
            if (DATA_PATH.equals(mount.getDestination().getPath())) {
                return mount.getName();
            }
        }
        throw new AssertionError("container " + containerId + " has no volume on " + DATA_PATH);
    }

    private List<String> anonymousVolumes(String containerId) {
        List<String> names = new ArrayList<>();
        for (InspectContainerResponse.Mount mount : volumeMounts(containerId)) {
            if (!DATA_PATH.equals(mount.getDestination().getPath())) {
                names.add(mount.getName());
            }
        }
        assertFalse(names.isEmpty(), "container " + containerId + " has no anonymous volume");
        return names;
    }

    private void assertGone(List<String> volumes) {
        for (String volume : volumes) {
            assertFalse(volumeExists(volume), "anonymous volume " + volume + " was left behind");
        }
    }

    private boolean volumeExists(String name) {
        try {
            dockerClient.inspectVolumeCmd(name).exec();
            return true;
        } catch (NotFoundException e) {
            return false;
        }
    }

    private void removeVolume(String name) {
        try {
            dockerClient.removeVolumeCmd(name).exec();
        } catch (NotFoundException ignored) {
            // Already gone, so nothing of this test's is left behind.
        }
    }
}
