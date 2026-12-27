package io.floci.aws.services.ecs;

import io.floci.aws.core.common.RequestScopes;
import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.services.ec2.Ec2Service;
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
import software.amazon.awssdk.services.ecs.EcsClient;
import software.amazon.awssdk.services.ecs.model.AssignPublicIp;
import software.amazon.awssdk.services.ecs.model.ClusterNotFoundException;
import software.amazon.awssdk.services.ecs.model.Compatibility;
import software.amazon.awssdk.services.ecs.model.ContainerDefinition;
import software.amazon.awssdk.services.ecs.model.EcsException;
import software.amazon.awssdk.services.ecs.model.ExecuteCommandResponse;
import software.amazon.awssdk.services.ecs.model.KeyValuePair;
import software.amazon.awssdk.services.ecs.model.LaunchType;
import software.amazon.awssdk.services.ecs.model.NetworkMode;
import software.amazon.awssdk.services.ecs.model.Task;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EcsTaskWaits.awaitLastStatus;
import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The ECS calls Floci serves reach a trail's log files as management events, as "Amazon Elastic
 * Container Service logs all Amazon ECS control plane operations as management events"
 * (https://docs.aws.amazon.com/AmazonECS/latest/developerguide/logging-using-cloudtrail.html), each
 * call made through the ECS SDK.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class EcsCloudTrailIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String EVENT_SOURCE = "ecs.amazonaws.com";

    @TestHTTPResource("/")
    static URI baseUri;

    @Inject
    CloudTrailLogWriter writer;

    @Inject
    EcsService ecs;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void callsAreRecordedAsManagementEventsWithTheirMembers() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-ecs-logs-" + suffix;
        String cluster = "ct-ecs-" + suffix;
        String family = "ct-ecs-task-" + suffix;
        startTrail(account, "ct-ecs-" + suffix, bucket);

        try (EcsClient client = client(account, "test")) {
            String clusterArn = client.createCluster(r -> r.clusterName(cluster)).cluster().clusterArn();
            client.describeClusters(r -> r.clusters(cluster));
            client.registerTaskDefinition(r -> r.family(family).networkMode(NetworkMode.AWSVPC)
                    .requiresCompatibilities(Compatibility.FARGATE).cpu("256").memory("512")
                    .containerDefinitions(ContainerDefinition.builder().name("app").image("nginx:latest")
                            .environment(KeyValuePair.builder().name("STAGE").value("prod").build()).build()));
            String taskArn = client.runTask(r -> r.cluster(cluster).taskDefinition(family)
                    .launchType(LaunchType.FARGATE).enableExecuteCommand(true)
                    .overrides(o -> o.containerOverrides(c -> c.name("app").command("sleep", "60")
                            .environment(KeyValuePair.builder().name("TOKEN").value("s3cr3t").build())))
                    .networkConfiguration(n -> n.awsvpcConfiguration(a -> a.assignPublicIp(AssignPublicIp.DISABLED)
                            .subnets(Ec2Service.defaultSubnetId(REGION, "a", account)))))
                    .tasks().getFirst().taskArn();
            awaitRunning(client, cluster, taskArn);
            // Tests run ECS in mock mode: a synthetic runtime opens a session without a container behind it.
            RequestScopes.runAs(account, REGION, () -> ecs.describeTasks(cluster, List.of(taskArn), REGION)
                    .getFirst().getContainers().getFirst().setRuntimeId("runtime-for-cloudtrail-test"));
            ExecuteCommandResponse session = client.executeCommand(r -> r.cluster(cluster).task(taskArn)
                    .container("app").command("/bin/sh").interactive(true));
            assertThrows(ClusterNotFoundException.class,
                    () -> client.deleteCluster(r -> r.cluster(cluster + "-missing")));

            List<JsonNode> records = ecsRecords(account, bucket);

            JsonNode created = only(records, "CreateCluster", false);
            assertThat(created.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
            assertThat(created.path("userAgent").asString(), not(emptyOrNullString()));
            assertThat(created.path("eventCategory").asString(), equalTo("Management"));
            assertThat(created.path("managementEvent").asBoolean(), equalTo(true));
            assertThat(created.path("readOnly").asBoolean(), equalTo(false));
            assertThat(created.path("awsRegion").asString(), equalTo(REGION));
            assertThat(created.path("requestParameters").path("clusterName").asString(), equalTo(cluster));
            // As the guide's CreateCluster example: the cluster created, and no apiVersion.
            assertThat(created.path("responseElements").path("cluster").path("clusterArn").asString(),
                    equalTo(clusterArn));
            assertThat(created.path("responseElements").path("cluster").path("status").asString(),
                    equalTo("ACTIVE"));
            assertThat(created.has("apiVersion"), equalTo(false));

            // "For readOnly APIs, this field is null" (CloudTrail record contents).
            JsonNode described = only(records, "DescribeClusters", false);
            assertThat(described.path("readOnly").asBoolean(), equalTo(true));
            assertThat(described.path("requestParameters").path("clusters").get(0).asString(), equalTo(cluster));
            assertThat(described.path("responseElements").isNull(), equalTo(true));

            JsonNode registered = only(records, "RegisterTaskDefinition", false);
            assertThat(registered.path("requestParameters").path("family").asString(), equalTo(family));
            assertThat(registered.path("requestParameters").path("containerDefinitions").get(0)
                    .path("environment").asString(), equalTo("HIDDEN_DUE_TO_SECURITY_REASONS"));
            assertThat(registered.path("responseElements").path("taskDefinition").path("family").asString(),
                    equalTo(family));

            JsonNode ran = only(records, "RunTask", false);
            assertThat(ran.path("requestParameters").path("enableExecuteCommand").asBoolean(), equalTo(true));
            assertThat(ran.path("responseElements").path("tasks").get(0).path("taskArn").asString(),
                    equalTo(taskArn));
            // As 2025 RunTask records write a container override: its command kept, its environment hidden.
            JsonNode override = ran.path("requestParameters").path("overrides").path("containerOverrides").get(0);
            assertThat(override.path("command").get(1).asString(), equalTo("60"));
            assertThat(override.path("environment").asString(), equalTo("HIDDEN_DUE_TO_SECURITY_REASONS"));
            assertThat(ran.path("responseElements").path("tasks").get(0).path("createdAt").asString(),
                    matchesPattern("[A-Z][a-z]{2} \\d{1,2}, \\d{4}, \\d{1,2}:\\d{2}:\\d{2} [AP]M"));
            assertThat(ran.toString(), not(containsString("s3cr3t")));

            JsonNode executed = only(records, "ExecuteCommand", false);
            assertThat(executed.path("readOnly").asBoolean(), equalTo(false));
            assertThat(executed.path("requestParameters").path("task").asString(), equalTo(taskArn));
            assertThat(executed.path("requestParameters").path("command").asString(), equalTo("/bin/sh"));
            assertThat(executed.path("requestParameters").path("interactive").asBoolean(), equalTo(true));
            assertThat(executed.path("responseElements").path("session").path("sessionId").asString(),
                    equalTo(session.session().sessionId()));
            assertThat(executed.path("responseElements").path("session").path("tokenValue").asString(),
                    equalTo("HIDDEN_DUE_TO_SECURITY_REASONS"));

            JsonNode missing = only(records, "DeleteCluster", true);
            assertThat(missing.path("errorCode").asString(), equalTo("ClusterNotFoundException"));
            assertThat(missing.path("requestParameters").path("cluster").asString(), equalTo(cluster + "-missing"));
            assertThat(missing.path("responseElements").isNull(), equalTo(true));
        }
    }

    @Test
    void aCallIamEnforcementRefusesIsRecordedAsAccessDenied() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-ecs-logs-" + suffix;
        startTrail(account, "ct-ecs-" + suffix, bucket);
        String user = "ct-user-" + suffix;
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);

        EcsException refusal;
        try (EcsClient client = client(credentials.accessKeyId(), credentials.secretAccessKey())) {
            refusal = assertThrows(EcsException.class, () -> client.deleteCluster(r -> r.cluster("ct-" + suffix)));
        }

        JsonNode refused = only(ecsRecords(account, bucket), "DeleteCluster", true);
        assertThat(refused.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refused.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(refused.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(refused.path("errorMessage").asString(), containsString("ecs:DeleteCluster"));
        assertThat(refusal.awsErrorDetails().errorMessage(), containsString("ecs:DeleteCluster"));
        assertThat(refused.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(refused.path("readOnly").asBoolean(), equalTo(false));
        // As a 2024 record of a refused ECS call: neither its members nor an answer.
        assertThat(refused.path("requestParameters").isNull(), equalTo(true));
        assertThat(refused.path("responseElements").isNull(), equalTo(true));
    }

    /** An account of its own, so that this test reads only its own records. */
    private static String account() {
        return "6613" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private static EcsClient client(String accessKeyId, String secretAccessKey) {
        return AwsTestClients.create(EcsClient.builder(), accessKeyId, secretAccessKey, Region.US_EAST_1, baseUri);
    }

    private static void awaitRunning(EcsClient client, String cluster, String taskArn) {
        // RunTask answers before the launch; the task reaches RUNNING in the background.
        awaitLastStatus(() -> client.describeTasks(r -> r.cluster(cluster).tasks(taskArn)).tasks().getFirst(),
                Task::lastStatus, Duration.ofSeconds(10), "RUNNING");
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

    /** The ECS records of {@code account}, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> ecsRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> EVENT_SOURCE.equals(record.path("eventSource").asString()))
                .toList();
    }

    private static JsonNode only(List<JsonNode> records, String eventName, boolean failed) {
        List<JsonNode> found = records.stream()
                .filter(record -> eventName.equals(record.path("eventName").asString()))
                .filter(record -> record.has("errorCode") == failed)
                .toList();
        assertThat(eventName + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}
