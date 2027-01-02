package io.floci.aws.services.elbv2;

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
import software.amazon.awssdk.services.elasticloadbalancing.ElasticLoadBalancingClient;
import software.amazon.awssdk.services.elasticloadbalancing.model.ElasticLoadBalancingException;
import software.amazon.awssdk.services.elasticloadbalancingv2.ElasticLoadBalancingV2Client;
import software.amazon.awssdk.services.elasticloadbalancingv2.model.ElasticLoadBalancingV2Exception;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * An Elastic Load Balancing call (version 2015-12-01) IAM enforcement refuses before it runs reaches the trail as
 * {@code AccessDenied}, as the refused user's call, with the refusal's message and no request members. A refused
 * call of the 2012-06-01 API, which shares the credential scope, is not recorded as one.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class ElbV2CloudTrailRefusalIntegrationTest {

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
    void aRefusedCallIsRecordedWithoutItsMembers() throws IOException {
        String account = "6697" + String.format("%08d", (int) (Math.random() * 100_000_000));
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-elb-denied-" + suffix;
        startTrail(account, "ct-elb-denied-" + suffix, logs);
        String user = "ct-elb-user-" + suffix;
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);

        String arn = "arn:aws:elasticloadbalancing:" + REGION.id() + ":" + account + ":loadbalancer/app/ct-elb-"
                + suffix + "/0123456789abcdef";
        try (ElasticLoadBalancingV2Client elb = AwsTestClients.create(ElasticLoadBalancingV2Client.builder(),
                credentials.accessKeyId(), credentials.secretAccessKey(), REGION, baseUri);
             ElasticLoadBalancingClient classic = AwsTestClients.create(ElasticLoadBalancingClient.builder(),
                credentials.accessKeyId(), credentials.secretAccessKey(), REGION, baseUri)) {
            ElasticLoadBalancingV2Exception error = assertThrows(ElasticLoadBalancingV2Exception.class,
                    () -> elb.deleteLoadBalancer(request -> request.loadBalancerArn(arn)));
            assertThat(error.statusCode() >= 400, equalTo(true));
            ElasticLoadBalancingException classicError = assertThrows(ElasticLoadBalancingException.class,
                    () -> classic.deleteLoadBalancer(request -> request.loadBalancerName("ct-classic-" + suffix)));
            assertThat(classicError.statusCode() >= 400, equalTo(true));
        }

        writer.flushNow();
        List<JsonNode> refused = CloudTrailLogFiles.records(logs, auth(account, "s3")).stream()
                .filter(record -> "elasticloadbalancing.amazonaws.com".equals(record.path("eventSource").asString()))
                .toList();
        assertThat(refused.toString(), refused, hasSize(1));
        JsonNode record = refused.getFirst();
        assertThat(record.path("eventName").asString(), equalTo("DeleteLoadBalancer"));
        assertThat(record.path("apiVersion").asString(), equalTo("2015-12-01"));
        assertThat(record.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(record.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(record.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(record.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(record.path("errorMessage").asString(), containsString("elasticloadbalancing:DeleteLoadBalancer"));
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
