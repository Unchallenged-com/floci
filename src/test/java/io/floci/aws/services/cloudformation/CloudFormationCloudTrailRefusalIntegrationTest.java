package io.floci.aws.services.cloudformation;

import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.AwsTestClients;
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
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudformation.CloudFormationClient;
import software.amazon.awssdk.services.cloudformation.model.CloudFormationException;
import software.amazon.awssdk.services.cloudformation.model.Parameter;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * A CloudFormation call IAM enforcement refuses before CloudFormation runs it reaches the trail as
 * {@code AccessDenied}, as the refused user's call, with the refusal's message and no request members.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class CloudFormationCloudTrailRefusalIntegrationTest {

    private static final Region REGION = Region.US_EAST_1;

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
    void aRefusedCreateStackIsRecordedWithoutItsMembers() throws IOException {
        String account = "6657" + String.format("%08d", (int) (Math.random() * 100_000_000));
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-cfn-denied-" + suffix;
        startTrail(account, "ct-cfn-denied-" + suffix, logs);
        String user = "ct-cfn-user-" + suffix;
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);
        String stack = "ct-cfn-denied-stack-" + suffix;

        try (CloudFormationClient cfn = AwsTestClients.create(CloudFormationClient.builder(),
                credentials.accessKeyId(), credentials.secretAccessKey(), REGION, baseUri)) {
            CloudFormationException error = assertThrows(CloudFormationException.class,
                    () -> cfn.createStack(request -> request.stackName(stack)
                            .templateBody("{\"Resources\":{\"Q\":{\"Type\":\"AWS::SQS::Queue\"}}}")
                            .parameters(Parameter.builder().parameterKey("Key").parameterValue("value").build())));
            assertThat(error.statusCode() >= 400, equalTo(true));
        }

        writer.flushNow();
        List<JsonNode> refused = CloudTrailLogFiles.records(logs, auth(account, "s3")).stream()
                .filter(record -> "cloudformation.amazonaws.com".equals(record.path("eventSource").asString()))
                .toList();
        assertThat(refused, hasSize(1));
        JsonNode record = refused.getFirst();
        assertThat(record.path("eventName").asString(), equalTo("CreateStack"));
        assertThat(record.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(record.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(record.path("errorMessage").asString(), containsString("cloudformation:CreateStack"));
        assertThat(record.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(record.path("requestParameters").isNull(), equalTo(true));
        assertThat(record.path("responseElements").isNull(), equalTo(true));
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
}
