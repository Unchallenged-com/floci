package io.floci.aws.services.ecr;

import io.floci.aws.core.common.Digests;
import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.SidecarContainersProfile;
import io.floci.aws.testing.SidecarIamEnforcementProfile;
import io.floci.aws.testing.SignedIamUsers;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.RestAssured;
import io.restassured.config.EncoderConfig;
import io.restassured.config.RestAssuredConfig;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudtrail.CloudTrailClient;
import software.amazon.awssdk.services.cloudtrail.model.Event;
import software.amazon.awssdk.services.cloudtrail.model.LookupAttributeKey;
import software.amazon.awssdk.services.ecr.EcrClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A push and a pull through the registry, as a Docker client makes them with a token {@code GetAuthorizationToken}
 * issued, leave the records the ECR user guide says they leave: "When you push an image to a repository,
 * InitiateLayerUpload, UploadLayerPart, CompleteLayerUpload, PutImage ... sections are generated. When you pull an
 * image, GetDownloadUrlForLayer and BatchGetImage sections are generated"
 * (https://docs.aws.amazon.com/AmazonECR/latest/userguide/logging-using-cloudtrail.html), each under the token's
 * caller and made by ECR on its behalf, as the guide's push and pull examples and a 2024 record of a push show.
 */
@QuarkusTest
@TestProfile(SidecarIamEnforcementProfile.class)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class EcrRegistryCloudTrailDockerIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String REGION = "us-east-1";
    private static final String ECR = "ecr.amazonaws.com";
    private static final String DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json";
    private static final String OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json";
    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();

    private final String repository = "registry-ct/" + UUID.randomUUID().toString().substring(0, 8);
    private final byte[] layer = ("a layer pushed " + repository).getBytes(StandardCharsets.UTF_8);
    private final String layerDigest = "sha256:" + Digests.sha256Hex(layer);
    private final byte[] config = ("{\"architecture\":\"amd64\",\"os\":\"linux\",\"rootfs\":{\"type\":\"layers\","
            + "\"diff_ids\":[]}}").getBytes(StandardCharsets.UTF_8);
    private final String configDigest = "sha256:" + Digests.sha256Hex(config);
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
    }

    @AfterAll
    void cleanUp() {
        if (admin != null) {
            admin.deleteRepository(request -> request.repositoryName(repository).force(true));
            admin.close();
        }
    }

    @Test
    void aPushAndAPullAreRecordedUnderTheTokensCaller() throws Exception {
        try (SignedIamUsers.User user = SignedIamUsers.createUser(endpoint(), "ecr-ct-", "push-pull",
                pushPullPolicy())) {
            String token = token(user);
            String layerUpload = pushBlob(token, layerDigest, layer);
            String configUpload = pushBlob(token, configDigest, config);
            String manifest = manifest();
            Response put = registry(token).contentType(DOCKER_MANIFEST).body(manifest)
                    .put("/v2/" + repository + "/manifests/v1");
            assertEquals(201, put.statusCode());
            String imageDigest = put.header("Docker-Content-Digest");
            registry(token).header("Accept", DOCKER_MANIFEST + ", " + OCI_MANIFEST)
                    .get("/v2/" + repository + "/manifests/v1").then().statusCode(200);
            registry(token).get("/v2/" + repository + "/blobs/" + layerDigest).then().statusCode(200);

            List<JsonNode> records = registryRecords(user);

            assertThat(records.stream().map(record -> record.path("eventName").asString()).toList(),
                    containsInAnyOrder("BatchCheckLayerAvailability", "InitiateLayerUpload", "UploadLayerPart",
                            "CompleteLayerUpload", "BatchCheckLayerAvailability", "InitiateLayerUpload",
                            "UploadLayerPart", "CompleteLayerUpload", "PutImage", "BatchGetImage",
                            "GetDownloadUrlForLayer"));
            for (JsonNode record : records) {
                // The caller is the token's; ECR makes the call on its behalf, as a 2024 record of a push names it.
                JsonNode identity = record.path("userIdentity");
                assertEquals("IAMUser", identity.path("type").asString(), record.toString());
                assertEquals("arn:aws:iam::" + ACCOUNT + ":user/" + user.name(), identity.path("arn").asString());
                assertEquals(user.accessKeyId(), identity.path("accessKeyId").asString());
                assertEquals(ECR, identity.path("invokedBy").asString());
                // As the guide's pull example and the 2024 push record write them.
                assertEquals(ECR, record.path("sourceIPAddress").asString());
                assertEquals(ECR, record.path("userAgent").asString());
                assertEquals(ECR, record.path("eventSource").asString());
                assertEquals("AwsApiCall", record.path("eventType").asString());
                assertEquals(REGION, record.path("awsRegion").asString());
                assertEquals(ACCOUNT, record.path("recipientAccountId").asString());
                assertTrue(record.path("managementEvent").asBoolean());
                assertEquals(ACCOUNT, record.path("requestParameters").path("registryId").asString(),
                        record.toString());
                assertEquals(repository, record.path("requestParameters").path("repositoryName").asString());
            }

            JsonNode pushed = only(records, "PutImage", null);
            assertFalse(pushed.path("readOnly").asBoolean());
            assertEquals("v1", pushed.path("requestParameters").path("imageTag").asString());
            assertEquals(manifest, pushed.path("requestParameters").path("imageManifest").asString());
            assertEquals(DOCKER_MANIFEST, pushed.path("requestParameters").path("imageManifestMediaType").asString());
            JsonNode image = pushed.path("responseElements").path("image");
            assertEquals(ACCOUNT, image.path("registryId").asString());
            assertEquals(repository, image.path("repositoryName").asString());
            assertEquals(imageDigest, image.path("imageId").path("imageDigest").asString());
            assertEquals("v1", image.path("imageId").path("imageTag").asString());
            assertEquals(manifest, image.path("imageManifest").asString());
            assertEquals(DOCKER_MANIFEST, image.path("imageManifestMediaType").asString());
            assertRepository(pushed);

            // As the guide's pull example writes it: the tag asked for and the media types the client accepts.
            JsonNode pulled = only(records, "BatchGetImage", null);
            assertTrue(pulled.path("readOnly").asBoolean());
            assertEquals("v1", pulled.path("requestParameters").path("imageIds").get(0).path("imageTag").asString());
            assertEquals(1, pulled.path("requestParameters").path("imageIds").size());
            assertEquals(List.of(DOCKER_MANIFEST, OCI_MANIFEST),
                    strings(pulled.path("requestParameters").path("acceptedMediaTypes")));
            assertTrue(pulled.path("responseElements").isNull());
            assertRepository(pulled);

            // As a 2026 record of GetDownloadUrlForLayer writes it: the layer, and no resources.
            JsonNode downloaded = only(records, "GetDownloadUrlForLayer", null);
            assertTrue(downloaded.path("readOnly").asBoolean());
            assertEquals(layerDigest, downloaded.path("requestParameters").path("layerDigest").asString());
            assertTrue(downloaded.path("responseElements").isNull());
            assertFalse(downloaded.has("resources"));

            JsonNode checked = only(records, "BatchCheckLayerAvailability", layerDigest);
            assertTrue(checked.path("readOnly").asBoolean());
            assertEquals(List.of(layerDigest), strings(checked.path("requestParameters").path("layerDigests")));
            assertRepository(checked);

            JsonNode initiated = uploadRecord(records, "InitiateLayerUpload", layerUpload);
            assertFalse(initiated.path("readOnly").asBoolean());
            assertEquals(10485760L, initiated.path("responseElements").path("partSize").asLong());
            assertRepository(initiated);

            JsonNode part = uploadRecord(records, "UploadLayerPart", layerUpload);
            assertEquals(0L, part.path("requestParameters").path("partFirstByte").asLong());
            assertEquals(layer.length - 1L, part.path("requestParameters").path("partLastByte").asLong());
            assertEquals(layer.length - 1L, part.path("responseElements").path("lastByteReceived").asLong());
            assertEquals(repository, part.path("responseElements").path("repositoryName").asString());
            assertEquals(ACCOUNT, part.path("responseElements").path("registryId").asString());
            assertRepository(part);

            JsonNode completed = uploadRecord(records, "CompleteLayerUpload", layerUpload);
            assertEquals(List.of(layerDigest), strings(completed.path("requestParameters").path("layerDigests")));
            assertEquals(layerDigest, completed.path("responseElements").path("layerDigest").asString());
            assertEquals(layerUpload, completed.path("responseElements").path("uploadId").asString());
            assertRepository(completed);

            assertEquals(configDigest, uploadRecord(records, "CompleteLayerUpload", configUpload)
                    .path("responseElements").path("layerDigest").asString());
        }
    }

    @Test
    void aLayerFetchedByTheUrlGetDownloadUrlForLayerAnsweredIsNotRecordedAgain() throws Exception {
        try (SignedIamUsers.User user = SignedIamUsers.createUser(endpoint(), "ecr-ct-url-", "push-pull",
                pushPullPolicy())) {
            pushBlob(token(user), layerDigest, layer);
            String url;
            try (EcrClient client = AwsTestClients.create(EcrClient.builder(), user.accessKeyId(),
                    user.secretAccessKey(), Region.US_EAST_1)) {
                url = client.getDownloadUrlForLayer(request -> request.repositoryName(repository)
                        .layerDigest(layerDigest)).downloadUrl();
            }
            URI layerUrl = URI.create(url);

            given().header("Host", layerUrl.getRawAuthority()).urlEncodingEnabled(false)
                    .get(layerUrl.getRawPath() + "?" + layerUrl.getRawQuery()).then().statusCode(200);

            // The API call is recorded with its own caller and address; the fetch is not a registry call.
            assertThat(registryRecords(user).stream()
                    .filter(record -> "GetDownloadUrlForLayer".equals(record.path("eventName").asString()))
                    .toList(), hasSize(0));
        }
    }

    /** Uploads {@code content} as a Docker client does, answering the upload's ID. */
    private String pushBlob(String token, String digest, byte[] content) {
        registry(token).head("/v2/" + repository + "/blobs/" + digest);
        Response initiated = registry(token).post("/v2/" + repository + "/blobs/uploads/");
        assertEquals(202, initiated.statusCode());
        String uploadId = initiated.header("Docker-Upload-UUID");
        assertNotNull(uploadId);
        String location = initiated.header("Location");
        Response patched = registry(token).urlEncodingEnabled(false).contentType("application/octet-stream")
                .body(content).patch(location);
        assertEquals(202, patched.statusCode());
        String next = patched.header("Location");
        String separator = next.contains("?") ? "&" : "?";
        registry(token).urlEncodingEnabled(false).put(next + separator + "digest=" + digest)
                .then().statusCode(201);
        return uploadId;
    }

    private String manifest() {
        return """
                {"schemaVersion":2,"mediaType":"%s",\
                "config":{"mediaType":"application/vnd.docker.container.image.v1+json","size":%d,"digest":"%s"},\
                "layers":[{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip","size":%d,"digest":"%s"}]}"""
                .formatted(DOCKER_MANIFEST, config.length, configDigest, layer.length, layerDigest);
    }

    /** The ECR records of calls {@code user} made through the registry, which name this class's repository. */
    private List<JsonNode> registryRecords(SignedIamUsers.User user) throws Exception {
        List<JsonNode> records = new ArrayList<>();
        try (CloudTrailClient cloudTrail = AwsTestClients.create(CloudTrailClient.builder(), "test",
                Region.US_EAST_1)) {
            for (Event event : cloudTrail.lookupEvents(request -> request.maxResults(50)
                    .lookupAttributes(attribute -> attribute.attributeKey(LookupAttributeKey.ACCESS_KEY_ID)
                            .attributeValue(user.accessKeyId()))).events()) {
                JsonNode record = MAPPER.readTree(event.cloudTrailEvent());
                if (ECR.equals(record.path("sourceIPAddress").asString())
                        && repository.equals(record.path("requestParameters").path("repositoryName").asString())) {
                    records.add(record);
                }
            }
        }
        return records;
    }

    /** The one record of {@code eventName} (and, when not null, naming {@code layer} in its layerDigests). */
    private static JsonNode only(List<JsonNode> records, String eventName, String layer) {
        List<JsonNode> found = records.stream()
                .filter(record -> eventName.equals(record.path("eventName").asString()))
                .filter(record -> layer == null
                        || strings(record.path("requestParameters").path("layerDigests")).contains(layer))
                .toList();
        assertThat(eventName + " in " + records, found, hasSize(1));
        return found.getFirst();
    }

    private static JsonNode uploadRecord(List<JsonNode> records, String eventName, String uploadId) {
        List<JsonNode> found = records.stream()
                .filter(record -> eventName.equals(record.path("eventName").asString()))
                .filter(record -> uploadId.equals(record.path("requestParameters").path("uploadId").asString(null))
                        || uploadId.equals(record.path("responseElements").path("uploadId").asString(null)))
                .toList();
        assertThat(eventName + " " + uploadId + " in " + records, found, hasSize(1));
        return found.getFirst();
    }

    private void assertRepository(JsonNode record) {
        assertEquals(1, record.path("resources").size(), record.toString());
        assertEquals("arn:aws:ecr:" + REGION + ":" + ACCOUNT + ":repository/" + repository,
                record.path("resources").get(0).path("ARN").asString());
        assertEquals(ACCOUNT, record.path("resources").get(0).path("accountId").asString());
    }

    private static List<String> strings(JsonNode array) {
        List<String> values = new ArrayList<>();
        array.forEach(value -> values.add(value.asString()));
        return values;
    }

    private String pushPullPolicy() {
        return """
                {"Version":"2012-10-17","Statement":[
                 {"Effect":"Allow","Action":"ecr:GetAuthorizationToken","Resource":"*"},
                 {"Effect":"Allow","Action":["ecr:BatchGetImage","ecr:GetDownloadUrlForLayer",
                  "ecr:BatchCheckLayerAvailability","ecr:InitiateLayerUpload","ecr:UploadLayerPart",
                  "ecr:CompleteLayerUpload","ecr:PutImage"],"Resource":"arn:aws:ecr:%s:%s:repository/%s"}]}"""
                .formatted(REGION, ACCOUNT, repository);
    }

    private static String token(SignedIamUsers.User user) {
        try (EcrClient client = AwsTestClients.create(EcrClient.builder(), user.accessKeyId(),
                user.secretAccessKey(), Region.US_EAST_1)) {
            return client.getAuthorizationToken().authorizationData().getFirst().authorizationToken();
        }
    }

    /** A registry request as a Docker client sends it: its content types carry no charset, which the registry refuses. */
    private static RequestSpecification registry(String token) {
        return given().config(RestAssuredConfig.config().encoderConfig(EncoderConfig.encoderConfig()
                        .appendDefaultContentCharsetToContentTypeIfUndefined(false)))
                .header("Host", host()).header("Authorization", "Basic " + token);
    }

    private static String host() {
        return ACCOUNT + ".dkr.ecr." + REGION + ".localhost:" + RestAssured.port;
    }

    private static URI endpoint() {
        return URI.create("http://localhost:" + RestAssured.port + "/");
    }
}
