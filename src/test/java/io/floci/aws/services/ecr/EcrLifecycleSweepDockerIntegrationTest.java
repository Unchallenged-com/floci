package io.floci.aws.services.ecr;

import io.floci.aws.core.common.Digests;
import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EcrTestImages;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.floci.aws.testing.SidecarContainersProfile;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.RestAssured;
import io.restassured.response.ValidatableResponse;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudtrail.CloudTrailClient;
import software.amazon.awssdk.services.cloudtrail.model.Event;
import software.amazon.awssdk.services.cloudtrail.model.LookupAttributeKey;
import tools.jackson.databind.JsonNode;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A repository's lifecycle policy applied by the sweep against the real backing registry: images pushed through the
 * registry API as {@code docker push} sends them, the sweep run, and the expired image gone from the registry and from
 * {@code DescribeImages}.
 */
@QuarkusTest
@TestProfile(SidecarContainersProfile.class)
class EcrLifecycleSweepDockerIntegrationTest {

    private static final String DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json";
    private static final String DOCKER_MANIFEST_LIST = "application/vnd.docker.distribution.manifest.list.v2+json";
    private static final String KEEP_ONE_DESCRIBED = "{\"rules\":[{\"rulePriority\":1,\"description\":\"keep one\","
            + "\"selection\":{\"tagStatus\":\"any\",\"countType\":\"imageCountMoreThan\",\"countNumber\":1},"
            + "\"action\":{\"type\":\"expire\"}}]}";
    private static final String KEEP_ONE = "{\"rules\":[{\"rulePriority\":1,\"selection\":{\"tagStatus\":\"any\","
            + "\"countType\":\"imageCountMoreThan\",\"countNumber\":1},\"action\":{\"type\":\"expire\"}}]}";

    @Inject
    EcrLifecycleScheduler scheduler;

    private final String repo = "lifecycle/" + UUID.randomUUID().toString().substring(0, 8);

    @BeforeAll
    static void requireDocker() {
        SidecarContainersProfile.requireDockerAndImage("floci.services.ecr.registry-image");
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @AfterEach
    void deleteRepository() {
        call("DeleteRepository", "{\"repositoryName\":\"" + repo + "\",\"force\":true}");
    }

    @Test
    void theSweepExpiresTheImagesTheRepositorysPolicySelects() {
        call("CreateRepository", "{\"repositoryName\":\"" + repo + "\"}").statusCode(200);
        String host = "000000000000.dkr.ecr.us-east-1.localhost:" + RestAssured.port;
        byte[] layer = ("layer " + repo).getBytes(StandardCharsets.UTF_8);
        String layerDigest = "sha256:" + Digests.sha256Hex(layer);
        EcrTestImages.uploadBlob(host, repo, layerDigest, layer);
        for (String tag : List.of("v1", "v2", "v3")) {
            push(host, tag, layer.length, layerDigest);
        }
        call("PutLifecyclePolicy", "{\"repositoryName\":\"" + repo + "\",\"lifecyclePolicyText\":"
                + quoted(KEEP_ONE) + "}").statusCode(200);
        call("GetLifecyclePolicy", "{\"repositoryName\":\"" + repo + "\"}").statusCode(200)
                .body("lastEvaluatedAt", equalTo(0));

        scheduler.tick(Instant.now());

        call("DescribeImages", "{\"repositoryName\":\"" + repo + "\"}").statusCode(200)
                .body("imageDetails", hasSize(1))
                .body("imageDetails[0].imageTags", equalTo(List.of("v3")));
        given().header("Host", host).accept(DOCKER_MANIFEST)
                .when().get("/v2/" + repo + "/manifests/v1")
                .then().statusCode(404);
        call("GetLifecyclePolicy", "{\"repositoryName\":\"" + repo + "\"}").statusCode(200)
                .body("lastEvaluatedAt", greaterThan(0));
        call("DeleteLifecyclePolicy", "{\"repositoryName\":\"" + repo + "\"}").statusCode(200)
                .body("lifecyclePolicyText", equalTo(KEEP_ONE))
                .body("lastEvaluatedAt", greaterThan(0));
    }

    /**
     * The sweep's expiry is recorded as the ECR user guide's lifecycle example and records of 2026 show it: a
     * {@code PolicyExecutionEvent} service event naming the policy, the images it expired and the one a manifest list
     * kept it from expiring (https://docs.aws.amazon.com/AmazonECR/latest/userguide/logging-using-cloudtrail.html).
     */
    @Test
    void theSweepsExpiryIsRecordedAsAPolicyExecutionEvent() throws Exception {
        call("CreateRepository", "{\"repositoryName\":\"" + repo + "\"}").statusCode(200);
        String host = "000000000000.dkr.ecr.us-east-1.localhost:" + RestAssured.port;
        byte[] layer = ("layer " + repo).getBytes(StandardCharsets.UTF_8);
        String layerDigest = "sha256:" + Digests.sha256Hex(layer);
        EcrTestImages.uploadBlob(host, repo, layerDigest, layer);
        String listed = push(host, "v1", layer.length, layerDigest);
        String second = push(host, "v2", layer.length, layerDigest);
        String third = push(host, "v3", layer.length, layerDigest);
        String list = """
                {"schemaVersion":2,"mediaType":"%s","manifests":[{"mediaType":"%s","size":1,"digest":"%s",\
                "platform":{"architecture":"amd64","os":"linux"}}]}""".formatted(DOCKER_MANIFEST_LIST,
                DOCKER_MANIFEST, listed);
        String listDigest = given().header("Host", host).contentType(DOCKER_MANIFEST_LIST).body(list)
                .when().put("/v2/" + repo + "/manifests/multi")
                .then().statusCode(201).extract().header("Docker-Content-Digest");
        call("PutLifecyclePolicy", "{\"repositoryName\":\"" + repo + "\",\"lifecyclePolicyText\":"
                + quoted(KEEP_ONE_DESCRIBED) + "}").statusCode(200);

        scheduler.tick(Instant.now());

        List<JsonNode> records = policyExecutions();
        assertThat(records.toString(), records, hasSize(1));
        JsonNode record = records.getFirst();
        assertEquals("AwsServiceEvent", record.path("eventType").asString());
        assertEquals("ecr.amazonaws.com", record.path("eventSource").asString());
        assertEquals("us-east-1", record.path("awsRegion").asString());
        assertTrue(record.path("readOnly").asBoolean());
        assertTrue(record.path("managementEvent").asBoolean());
        assertEquals("Management", record.path("eventCategory").asString());
        assertEquals("{\"accountId\":\"000000000000\",\"invokedBy\":\"AWS Internal\"}",
                record.path("userIdentity").toString());
        assertEquals("AWS Internal", record.path("sourceIPAddress").asString());
        assertEquals("AWS Internal", record.path("userAgent").asString());
        assertTrue(record.path("requestParameters").isNull());
        assertTrue(record.path("responseElements").isNull());
        assertFalse(record.has("requestID"));
        assertEquals("[{\"accountId\":\"000000000000\",\"type\":\"AWS::ECR::Repository\",\"ARN\":"
                + "\"arn:aws:ecr:us-east-1:000000000000:repository/" + repo + "\"}]", record.path("resources").toString());

        JsonNode details = record.path("serviceEventDetails");
        assertEquals(repo, details.path("repositoryName").asString());
        JsonNode policy = details.path("lifecycleEventPolicy");
        assertEquals("[{\"rulePriority\":1,\"description\":\"keep one\",\"lifecycleEventSelection\":"
                + "{\"tagStatus\":\"Any\",\"tagPrefixList\":[],\"tagPatternList\":[],"
                + "\"countType\":\"Image count more than\",\"countNumber\":1},\"action\":\"expire\"}]",
                policy.path("lifecycleEventRules").toString());
        // The policy had not been evaluated before this sweep, as the guide's example reads 0.
        assertEquals(0L, policy.path("lastEvaluatedAt").asLong(-1));
        assertEquals(1, policy.path("policyVersion").asInt());
        assertThat(policy.path("policyId").asString(), matchesPattern("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"));

        List<String> expired = new ArrayList<>();
        for (JsonNode action : details.path("lifecycleEventImageActions")) {
            assertEquals(1, action.path("rulePriority").asInt());
            JsonNode image = action.path("lifecycleEventImage");
            assertEquals("Tagged", image.path("tagStatus").asString());
            assertTrue(image.path("pushedAt").isNumber(), image.toString());
            assertEquals("Standard", image.path("storageClass").asString());
            expired.add(image.path("digest").asString() + " " + image.path("tagList").toString());
        }
        assertThat(expired, containsInAnyOrder(second + " [\"v2\"]", third + " [\"v3\"]"));
        JsonNode failures = details.path("lifecycleEventFailureDetails");
        assertEquals(1, failures.size(), failures.toString());
        assertEquals(listed, failures.get(0).path("lifecycleEventImage").path("digest").asString());
        assertEquals("[\"v1\"]", failures.get(0).path("lifecycleEventImage").path("tagList").toString());
        assertEquals(1, failures.get(0).path("rulePriority").asInt());
        assertEquals("ImageReferencedByManifestList", failures.get(0).path("failureCode").asString());
        assertEquals("Requested image referenced by manifest list: [" + listDigest + "]",
                failures.get(0).path("failureReason").asString());

        // A sweep that expires nothing more records nothing more.
        scheduler.tick(Instant.now());
        assertThat(policyExecutions(), hasSize(1));
    }

    /** The PolicyExecutionEvent records of this test's repository in the account's event history. */
    private List<JsonNode> policyExecutions() throws Exception {
        List<JsonNode> records = new ArrayList<>();
        try (CloudTrailClient cloudTrail = AwsTestClients.create(CloudTrailClient.builder(), "test",
                Region.US_EAST_1)) {
            for (Event event : cloudTrail.lookupEvents(request -> request.maxResults(50)
                    .lookupAttributes(attribute -> attribute.attributeKey(LookupAttributeKey.EVENT_NAME)
                            .attributeValue("PolicyExecutionEvent"))).events()) {
                JsonNode record = JacksonConfig.jsonMapper().readTree(event.cloudTrailEvent());
                if (repo.equals(record.path("serviceEventDetails").path("repositoryName").asString())) {
                    records.add(record);
                }
            }
        }
        return records;
    }

    /**
     * One image per tag: each has its own config blob over the shared layer, so each has its own digest, which is
     * answered.
     */
    private String push(String host, String tag, int layerSize, String layerDigest) {
        byte[] config = ("{\"architecture\":\"amd64\",\"os\":\"linux\",\"config\":{\"Labels\":{\"tag\":\"" + tag
                + "\"}},\"rootfs\":{\"type\":\"layers\",\"diff_ids\":[]}}").getBytes(StandardCharsets.UTF_8);
        String configDigest = "sha256:" + Digests.sha256Hex(config);
        EcrTestImages.uploadBlob(host, repo, configDigest, config);
        String manifest = """
                {"schemaVersion":2,"mediaType":"%s",
                "config":{"mediaType":"application/vnd.docker.container.image.v1+json","size":%d,"digest":"%s"},
                "layers":[{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip","size":%d,"digest":"%s"}]}
                """.formatted(DOCKER_MANIFEST, config.length, configDigest, layerSize, layerDigest);
        return given().header("Host", host).contentType(DOCKER_MANIFEST).body(manifest)
                .when().put("/v2/" + repo + "/manifests/" + tag)
                .then().statusCode(201).extract().header("Docker-Content-Digest");
    }

    private static String quoted(String json) {
        return "\"" + json.replace("\"", "\\\"") + "\"";
    }

    private static ValidatableResponse call(String action, String body) {
        return given().header("X-Amz-Target", "AmazonEC2ContainerRegistry_V20150921." + action)
                .contentType("application/x-amz-json-1.1")
                .body(body)
                .when().post("/")
                .then();
    }
}
