package io.floci.aws.services.ecr;

import com.github.dockerjava.api.DockerClient;
import com.github.dockerjava.api.async.ResultCallback;
import com.github.dockerjava.api.command.PullImageResultCallback;
import com.github.dockerjava.api.command.PushImageCmd;
import com.github.dockerjava.api.exception.DockerException;
import com.github.dockerjava.api.exception.NotFoundException;
import com.github.dockerjava.api.model.AuthConfig;
import com.github.dockerjava.api.model.AuthResponse;
import com.github.dockerjava.api.model.PushResponseItem;
import io.floci.aws.core.common.Digests;
import io.floci.aws.core.common.docker.ImageProvider;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EcrTestImages;
import io.floci.aws.testing.SidecarContainersProfile;
import io.floci.aws.testing.SidecarServiceSettingsProfile;
import io.floci.aws.testing.SignedIamUsers;
import io.floci.aws.testing.TestImages;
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
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ecr.EcrClient;
import software.amazon.awssdk.services.ecr.model.AuthorizationData;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.lessThan;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A Docker client against the registry with {@code floci.services.ecr.registry-auth-enabled} on, as the ECR user
 * guide describes it: {@code aws ecr get-login-password}, then {@code docker login --username AWS}, push and pull.
 * Each caller gets a token of its own, valid 12 hours; a request without credentials gets ECR's {@code Basic}
 * challenge, and one whose credentials are no token is refused.
 */
@QuarkusTest
@TestProfile(SidecarServiceSettingsProfile.class)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class EcrRegistryAuthDockerIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String REGION = "us-east-1";

    @Inject
    DockerClient dockerClient;

    @Inject
    ImageProvider imageProvider;

    private final String repository = "registry-auth/" + UUID.randomUUID().toString().substring(0, 8);
    private final List<String> localImages = new ArrayList<>();
    private SignedIamUsers.User pusher;
    private SignedIamUsers.User other;
    private EcrClient ecr;

    @BeforeAll
    static void requireDocker() {
        SidecarContainersProfile.requireDockerAndImage("floci.services.ecr.registry-image");
    }

    /** Once, but per test: RestAssured has its port only once a test starts. */
    @BeforeEach
    void setUp() throws Exception {
        if (pusher != null) {
            return;
        }
        pusher = SignedIamUsers.createUser(endpoint(), "ecr-pusher-");
        other = SignedIamUsers.createUser(endpoint(), "ecr-other-");
        ecr = AwsTestClients.create(EcrClient.builder(), pusher.accessKeyId(), pusher.secretAccessKey(),
                Region.US_EAST_1);
        ecr.createRepository(request -> request.repositoryName(repository));
    }

    @AfterAll
    void cleanUp() throws Exception {
        for (String image : localImages) {
            try {
                dockerClient.removeImageCmd(image).withForce(true).exec();
            } catch (NotFoundException expected) {
                // Removing one tag of an image can take the others with it.
            }
        }
        if (ecr != null) {
            ecr.deleteRepository(request -> request.repositoryName(repository).force(true));
            ecr.close();
        }
        if (pusher != null) {
            pusher.close();
            other.close();
        }
    }

    @Test
    @Order(1)
    void aRegistryRequestWithoutCredentialsGetsEcrsBasicChallenge() {
        String host = ACCOUNT + ".dkr.ecr." + REGION + ".localhost:" + RestAssured.port;

        Response response = given().header("Host", host).get("/v2/");

        assertEquals(401, response.statusCode());
        assertEquals("Basic realm=\"http://" + host + "/\",service=\"ecr.amazonaws.com\"",
                response.header("WWW-Authenticate"));
        assertEquals("registry/2.0", response.header("Docker-Distribution-API-Version"));
        assertEquals("text/plain; charset=utf-8", response.header("Content-Type"));
        assertEquals("Not Authorized\n", response.asString());
    }

    @Test
    @Order(2)
    void getLoginPasswordIssuesEachCallerItsOwnTokenForTwelveHours() {
        Instant before = Instant.now();
        AuthorizationData pusherToken = token(pusher);
        AuthorizationData otherToken = token(other);

        assertThat(password(pusherToken), not(equalTo(password(otherToken))));
        assertThat(password(pusherToken), not(equalTo("floci")));
        assertThat(pusherToken.expiresAt(), greaterThan(before.plus(Duration.ofHours(12)).minusSeconds(60)));
        assertThat(pusherToken.expiresAt(), lessThan(Instant.now().plus(Duration.ofHours(12)).plusSeconds(60)));
        assertEquals("http://" + ACCOUNT + ".dkr.ecr." + REGION + ".localhost:" + RestAssured.port,
                pusherToken.proxyEndpoint());
    }

    @Test
    @Order(3)
    void dockerLogsInPushesAndPullsWithTheToken() throws Exception {
        AuthConfig login = login(password(token(pusher)));
        AuthResponse loggedIn = dockerClient.authCmd().withAuthConfig(login).exec();
        assertThat(loggedIn.getStatus(), containsString("Login Succeeded"));

        String image = tagBusybox("pushed");
        assertNull(push(image, login), "the push with the token must succeed");
        dockerClient.removeImageCmd(image).withForce(true).exec();

        assertTrue(dockerClient.pullImageCmd(image).withAuthConfig(login)
                .exec(new PullImageResultCallback()).awaitCompletion(2, TimeUnit.MINUTES));
        assertNotNull(dockerClient.inspectImageCmd(image).exec().getId());
        assertEquals("pushed", ecr.describeImages(request -> request.repositoryName(repository))
                .imageDetails().getFirst().imageTags().getFirst());
    }

    @Test
    @Order(4)
    void dockerWithoutATokenIsRefused() throws Exception {
        String image = tagBusybox("anonymous");

        String pushError = push(image, null);

        assertNotNull(pushError, "a push without credentials must be refused");
        assertThat(pushError, containsString("no basic auth credentials"));
    }

    @Test
    @Order(5)
    void credentialsThatAreNoTokenAreABadRequest() {
        String garbage = Base64.getEncoder().encodeToString("AWS:not-a-token".getBytes(StandardCharsets.UTF_8));

        given().header("Authorization", "Basic " + garbage)
                .get("/v2/" + ACCOUNT + "/" + REGION + "/" + repository + "/tags/list")
                .then().statusCode(400);
        DockerException refused = assertThrows(DockerException.class,
                () -> dockerClient.authCmd().withAuthConfig(login("not-a-token")).exec());
        assertThat(refused.getMessage(), containsString("400 Bad Request"));
    }

    @Test
    @Order(6)
    void aTokenOfAnotherRegionIsRefused() {
        EcrClient west = AwsTestClients.create(EcrClient.builder(), pusher.accessKeyId(), pusher.secretAccessKey(),
                Region.US_WEST_2);
        String westToken = west.getAuthorizationToken().authorizationData().getFirst().authorizationToken();
        west.close();

        given().header("Authorization", "Basic " + westToken)
                .get("/v2/" + ACCOUNT + "/" + REGION + "/" + repository + "/tags/list")
                .then().statusCode(403);
    }

    @Test
    @Order(7)
    void flociPullsTheImagesItRunsFromItsOwnRegistry() throws Exception {
        String image = registry() + "/" + ACCOUNT + "/" + REGION + "/" + repository + ":pushed";
        localImages.add(image);
        try {
            dockerClient.removeImageCmd(image).withForce(true).exec();
        } catch (NotFoundException expected) {
            // Pulled by an earlier test, or not: either way it is not here now.
        }

        assertNotNull(imageProvider.ensureImageExists(image));
    }

    @Test
    @Order(8)
    void aLayerUrlIsFetchedWithoutATokenAndOnlyForItsLayer() {
        byte[] layer = "a layer fetched by its URL".getBytes(StandardCharsets.UTF_8);
        String digest = "sha256:" + Digests.sha256Hex(layer);
        String host = ACCOUNT + ".dkr.ecr." + REGION + ".localhost:" + RestAssured.port;
        RestAssured.requestSpecification = new RequestSpecBuilder()
                .addHeader("Authorization", "Basic " + token(pusher).authorizationToken()).build();
        try {
            EcrTestImages.uploadBlob(host, repository, digest, layer);
        } finally {
            RestAssured.requestSpecification = null;
        }

        URI url = URI.create(ecr.getDownloadUrlForLayer(request -> request.repositoryName(repository)
                .layerDigest(digest)).downloadUrl());

        assertEquals(host, url.getRawAuthority());
        assertEquals("/v2/" + repository + "/blobs/" + digest, url.getRawPath());
        assertThat(url.getRawQuery(), containsString("X-Amz-Expires=3600"));
        Response fetched = given().header("Host", host).urlEncodingEnabled(false)
                .get(url.getRawPath() + "?" + url.getRawQuery());
        assertEquals(200, fetched.statusCode());
        assertArrayEquals(layer, fetched.asByteArray());
        Response otherLayer = given().header("Host", host).urlEncodingEnabled(false)
                .get("/v2/" + repository + "/blobs/sha256:" + "0".repeat(64) + "?" + url.getRawQuery());
        assertEquals(403, otherLayer.statusCode());
        assertThat(otherLayer.asString(), containsString("<Code>SignatureDoesNotMatch</Code>"));
    }

    @Test
    @Order(9)
    void aLayerGetWithATokenIsRedirectedToTheLayersPresignedUrl() {
        byte[] layer = "a layer the registry redirects to".getBytes(StandardCharsets.UTF_8);
        String digest = "sha256:" + Digests.sha256Hex(layer);
        String host = ACCOUNT + ".dkr.ecr." + REGION + ".localhost:" + RestAssured.port;
        String token = token(pusher).authorizationToken();
        RestAssured.requestSpecification = new RequestSpecBuilder()
                .addHeader("Authorization", "Basic " + token).build();
        try {
            EcrTestImages.uploadBlob(host, repository, digest, layer);
        } finally {
            RestAssured.requestSpecification = null;
        }

        Response redirected = given().header("Host", host).header("Authorization", "Basic " + token)
                .redirects().follow(false).get("/v2/" + repository + "/blobs/" + digest);

        assertEquals(307, redirected.statusCode());
        assertEquals("registry/2.0", redirected.header("Docker-Distribution-API-Version"));
        URI location = URI.create(redirected.header("Location"));
        assertEquals("http", location.getScheme());
        assertEquals(host, location.getRawAuthority());
        assertEquals("/v2/" + repository + "/blobs/" + digest, location.getPath());
        assertThat(location.getRawQuery(), containsString("X-Amz-Expires=3600"));
        assertThat(location.getRawQuery(), containsString("X-Amz-Signature="));
        Response fetched = given().header("Host", host).urlEncodingEnabled(false)
                .get(location.getRawPath() + "?" + location.getRawQuery());
        assertEquals(200, fetched.statusCode());
        assertArrayEquals(layer, fetched.asByteArray());
        // A client that keeps its header on a redirect to the same host still gets the layer once.
        Response fetchedWithToken = given().header("Host", host).header("Authorization", "Basic " + token)
                .urlEncodingEnabled(false).redirects().follow(false)
                .get(location.getRawPath() + "?" + location.getRawQuery());
        assertEquals(200, fetchedWithToken.statusCode());
        assertArrayEquals(layer, fetchedWithToken.asByteArray());
        Response missing = given().header("Host", host).header("Authorization", "Basic " + token)
                .redirects().follow(false).get("/v2/" + repository + "/blobs/sha256:" + "0".repeat(64));
        assertEquals(404, missing.statusCode());
    }

    private AuthorizationData token(SignedIamUsers.User user) {
        try (EcrClient client = AwsTestClients.create(EcrClient.builder(), user.accessKeyId(),
                user.secretAccessKey(), Region.US_EAST_1)) {
            return client.getAuthorizationToken().authorizationData().getFirst();
        }
    }

    /** What {@code aws ecr get-login-password} prints: the token decoded, without its {@code AWS:} user. */
    private static String password(AuthorizationData data) {
        String decoded = new String(Base64.getDecoder().decode(data.authorizationToken()), StandardCharsets.UTF_8);
        assertThat(decoded, startsWith("AWS:"));
        return decoded.substring("AWS:".length());
    }

    /** {@code docker login --username AWS --password-stdin}, to the path-style registry a local daemon reaches. */
    private static AuthConfig login(String password) {
        return new AuthConfig().withUsername("AWS").withPassword(password).withRegistryAddress(registry());
    }

    private static String registry() {
        return "localhost:" + RestAssured.port;
    }

    private String tagBusybox(String tag) throws InterruptedException {
        dockerClient.pullImageCmd(TestImages.BUSYBOX).exec(new PullImageResultCallback())
                .awaitCompletion(5, TimeUnit.MINUTES);
        String name = registry() + "/" + ACCOUNT + "/" + REGION + "/" + repository;
        dockerClient.tagImageCmd(TestImages.BUSYBOX, name, tag).exec();
        localImages.add(name + ":" + tag);
        return name + ":" + tag;
    }

    /** Pushes {@code image}, with {@code auth} or none; the error the daemon reports, or null. */
    private String push(String image, AuthConfig auth) throws InterruptedException {
        AtomicReference<String> pushError = new AtomicReference<>();
        int colon = image.lastIndexOf(':');
        PushImageCmd push = dockerClient.pushImageCmd(image.substring(0, colon)).withTag(image.substring(colon + 1));
        if (auth != null) {
            push.withAuthConfig(auth);
        }
        ResultCallback.Adapter<PushResponseItem> callback = new ResultCallback.Adapter<>() {
            @Override
            public void onNext(PushResponseItem item) {
                if (item.isErrorIndicated()) {
                    pushError.set(String.valueOf(item.getErrorDetail()));
                }
            }

            @Override
            public void onError(Throwable throwable) {
                pushError.set(throwable.getMessage());
                super.onError(throwable);
            }
        };
        try {
            assertTrue(push.exec(callback).awaitCompletion(2, TimeUnit.MINUTES), "the push of " + image + " must end");
        } catch (RuntimeException e) {
            pushError.compareAndSet(null, e.getMessage());
        }
        return pushError.get();
    }

    private static URI endpoint() {
        return URI.create("http://localhost:" + RestAssured.port + "/");
    }
}
