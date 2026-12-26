package io.floci.aws.services.lambdaweb;

import com.github.dockerjava.api.DockerClient;
import io.floci.aws.services.iam.IamService;
import io.floci.aws.services.s3.S3Service;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.LambdaCodeFixtures;
import io.floci.aws.testing.PartitionCleanup;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.ValidatableResponse;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.iam.IamClient;
import software.amazon.awssdk.services.iam.model.AccessKeyLastUsed;

import java.net.URI;
import java.util.Map;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/** Under IAM enforcement an IamAuth endpoint evaluates lambda:InvokeWebFunctionEndpoint for the signer. */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class LambdaWebIamAuthIntegrationTest {

    private static final String BASE = "/2025-03-07";
    private static final String BUCKET = "web-code-iam-auth";
    private static final String ROOT = auth("000000000000", "lambda");
    private static final String IAM_ROOT = auth("000000000000", "iam");
    private static final String APP = """
            const http = require('node:http');
            const [host, port] = process.env.AWS_LAMBDA_HTTP_ENDPOINT.split(':');
            http.createServer((req, res) => res.end('ok')).listen(Number(port), host);
            """;

    @TestHTTPResource("/")
    static URI baseUri;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Inject
    S3Service s3Service;

    @Inject
    IamService iamService;

    @Inject
    LambdaWebEnvironmentManager environments;

    @Inject
    DockerClient dockerClient;

    private String functionName;
    private String functionArn;
    private String domain;

    @BeforeEach
    void createFunction() {
        functionName = "iam-auth-" + Long.toString(System.nanoTime(), 36);
        LambdaWebRoles.trustLambda(iamService, "arn:aws:iam::000000000000:role/web");
        LambdaWebCodeBuckets.create(s3Service, BUCKET);
        s3Service.putObject(BUCKET, functionName + ".zip", LambdaCodeFixtures.nodeJsZip(APP),
                "application/zip", Map.of());
        int port = baseUri.getPort();
        String name = functionName;
        cleanup.register(() -> {
            environments.stopManagedContainers();
            given().port(port).header("Authorization", ROOT).delete(BASE + "/web-functions/" + name);
        });
        ValidatableResponse created = given().header("Authorization", ROOT).contentType("application/json")
                .body("""
                        {"functionName": "%s",
                         "revisionConfig": {
                           "buildConfig": {"codeConfig": {"s3Object": {"bucket": "%s", "key": "%s.zip"}},
                                           "runtimeConfig": {"runtime": "nodejs24.x"}},
                           "serviceConfig": {"executionRoleArn": "arn:aws:iam::000000000000:role/web"}},
                         "endpointConfig": {"endpointName": "prod", "endpointType": "HomeRegion",
                                            "authType": "IamAuth", "autoDeploymentMode": "LatestRevision"}}
                        """.formatted(functionName, BUCKET, functionName))
                .when().put(BASE + "/web-functions")
                .then().statusCode(202);
        functionArn = created.extract().path("functionArn");
        domain = created.extract().path("endpoint.domainName");
    }

    @Test
    void aSignerWithoutInvokeOnTheEndpointIsRefused() {
        invoke(user(userName(), null)).statusCode(403);
        invoke(user(userName(), functionArn)).statusCode(403);
    }

    @Test
    void aSignatureThatVerifiesIsAUseOfItsKeyThoughThePoliciesRefuseTheCall() {
        UserCredentials refused = user(userName(), null);
        invoke(new UserCredentials(refused.accessKeyId(), "not-the-secret-of-this-key")).statusCode(403);
        assertNull(lastUsed(refused.accessKeyId()).lastUsedDate());

        invoke(refused).statusCode(403);

        AccessKeyLastUsed used = lastUsed(refused.accessKeyId());
        assertNotNull(used.lastUsedDate());
        assertEquals("lambda", used.serviceName());
        assertEquals("us-east-1", used.region());
    }

    @Test
    void aSigV4aSignatureIsAUseInTheRegionThatServesTheEndpoint() {
        UserCredentials user = user(userName(), null);
        LambdaWebRequestSigner.Signed signed = new LambdaWebRequestSigner()
                .credentials(user.accessKeyId(), user.secretAccessKey(), null)
                .sigV4a("us-*")
                .sign("GET", domain, "/");

        given().header("Host", domain).headers(signed.headers()).when().get("/").then().statusCode(403);

        AccessKeyLastUsed used = lastUsed(user.accessKeyId());
        assertNotNull(used.lastUsedDate());
        assertEquals("lambda", used.serviceName());
        assertEquals("us-east-1", used.region());
    }

    @Test
    @Timeout(180)
    void anIdentityPolicyOrTheFunctionPolicyAllowsTheSigner() {
        Assumptions.assumeTrue(isDockerAvailable(), "Docker must be available for the Lambda Web data plane");
        invoke(user(userName(), functionArn + "/endpoint/prod")).statusCode(200);

        String userName = userName();
        UserCredentials granted = user(userName, null);
        String policy = """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                 "Principal":{"AWS":"arn:aws:iam::000000000000:user/%s"},
                 "Action":"lambda:InvokeWebFunctionEndpoint","Resource":"%s/endpoint/prod"}]}"""
                .formatted(userName, functionArn);
        given().header("Authorization", ROOT).contentType("application/json").body(Map.of("Policy", policy))
                .when().put(BASE + "/resource-policy/" + functionArn)
                .then().statusCode(200);
        invoke(granted).statusCode(200);
    }

    private static String userName() {
        return "iam-auth-" + Long.toString(System.nanoTime(), 36);
    }

    private UserCredentials user(String userName, String invokeResource) {
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(), IAM_ROOT, userName);
        if (invokeResource != null) {
            given().header("Authorization", IAM_ROOT).contentType("application/x-www-form-urlencoded")
                    .formParam("Action", "PutUserPolicy").formParam("Version", "2010-05-08")
                    .formParam("UserName", userName).formParam("PolicyName", "invoke")
                    .formParam("PolicyDocument", """
                            {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                             "Action":"lambda:InvokeWebFunctionEndpoint","Resource":"%s"}]}"""
                            .formatted(invokeResource))
                    .when().post("/")
                    .then().statusCode(200);
        }
        return credentials;
    }

    private ValidatableResponse invoke(UserCredentials credentials) {
        LambdaWebRequestSigner.Signed signed = new LambdaWebRequestSigner()
                .credentials(credentials.accessKeyId(), credentials.secretAccessKey(), null)
                .sign("GET", domain, "/");
        return given().header("Host", domain).headers(signed.headers()).when().get("/").then();
    }

    private static AccessKeyLastUsed lastUsed(String accessKeyId) {
        try (IamClient iam = AwsTestClients.create(IamClient.builder(), "000000000000", Region.US_EAST_1)) {
            return iam.getAccessKeyLastUsed(request -> request.accessKeyId(accessKeyId)).accessKeyLastUsed();
        }
    }

    private boolean isDockerAvailable() {
        try {
            dockerClient.pingCmd().exec();
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }
}
