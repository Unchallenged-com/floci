package io.floci.aws.services.stepfunctions;

import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ecs.EcsClient;
import software.amazon.awssdk.services.ecs.model.ContainerDefinition;
import software.amazon.awssdk.services.sfn.SfnClient;
import software.amazon.awssdk.services.sfn.model.DescribeExecutionResponse;
import software.amazon.awssdk.services.sfn.model.ExecutionStatus;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.floci.aws.testing.StepFunctionsTestClient.STATES_TRUST;
import static io.floci.aws.testing.StepFunctionsTestClient.policy;
import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * Under IAM enforcement the ECS call a state machine's task makes as its role is checked with {@code ecs:cluster}, as
 * the same call made directly is: the ARN of the cluster the request names by name or ARN, or of the default cluster
 * when it names none. A role whose grant is conditioned on one cluster runs tasks there and nowhere else. ECS runs in
 * mock mode, with no container behind a task.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class StepFunctionsEcsClusterConditionKeyIntegrationTest {

    private static final String ACCOUNT = "000000000474";
    private static final Region REGION = Region.US_EAST_1;
    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();

    @TestHTTPResource
    URI endpoint;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @ParameterizedTest
    @ValueSource(strings = {"name", "arn"})
    void runTaskIsAllowedOnlyOnTheClusterTheRolesConditionNames(String namedBy) throws Exception {
        try (EcsClient ecs = ecs(); SfnClient sfn = sfn()) {
            String mine = cluster(ecs);
            String other = cluster(ecs);
            String family = family(ecs);
            String role = role(onCluster("ecs:RunTask", arn(mine)));

            DescribeExecutionResponse allowed = finished(sfn, start(sfn, machine(sfn, "ecs:runTask",
                    runTask("name".equals(namedBy) ? mine : arn(mine), family), role)));
            assertEquals(ExecutionStatus.SUCCEEDED, allowed.status(), allowed.toString());
            assertEquals(1, tasks(ecs, mine).size());

            DescribeExecutionResponse refused = finished(sfn, start(sfn, machine(sfn, "ecs:runTask",
                    runTask("name".equals(namedBy) ? other : arn(other), family), role)));
            assertRefused(refused, "ECS.AccessDeniedException");
            assertEquals(List.of(), tasks(ecs, other));
        }
    }

    @Test
    void runTaskSyncIsAllowedOnlyOnTheClusterTheRolesConditionNames() throws Exception {
        try (EcsClient ecs = ecs(); SfnClient sfn = sfn()) {
            String mine = cluster(ecs);
            String other = cluster(ecs);
            String family = family(ecs);
            String role = role(onCluster("ecs:RunTask", arn(mine)));

            String waiting = start(sfn, machine(sfn, "ecs:runTask.sync", runTask(mine, family), role));
            String launched = await().atMost(Duration.ofSeconds(20)).until(() -> tasks(ecs, mine),
                    found -> !found.isEmpty()).getFirst();
            ecs.stopTask(r -> r.cluster(mine).task(launched));
            DescribeExecutionResponse allowed = finished(sfn, waiting);
            assertNotEquals("ECS.AccessDeniedException", allowed.error(), allowed.toString());

            DescribeExecutionResponse refused = finished(sfn, start(sfn, machine(sfn, "ecs:runTask.sync",
                    runTask(other, family), role)));
            assertRefused(refused, "ECS.AccessDeniedException");
            assertEquals(List.of(), tasks(ecs, other));
        }
    }

    /** A task naming no cluster runs on the default one, and is checked with its ARN. */
    @Test
    void aRunTaskNamingNoClusterIsCheckedWithTheDefaultClustersArn() throws Exception {
        try (EcsClient ecs = ecs(); SfnClient sfn = sfn()) {
            String other = cluster(ecs);
            String family = family(ecs);
            Map<String, Object> noCluster = Map.of("TaskDefinition", family);
            cleanup.register(() -> {
                try (EcsClient client = ecs()) {
                    tasks(client, "default").forEach(task -> client.stopTask(r -> r.cluster("default").task(task)));
                }
            });

            DescribeExecutionResponse allowed = finished(sfn, start(sfn, machine(sfn, "ecs:runTask", noCluster,
                    role(onCluster("ecs:RunTask", arn("default"))))));
            assertEquals(ExecutionStatus.SUCCEEDED, allowed.status(), allowed.toString());
            assertEquals(1, tasks(ecs, "default").size());

            DescribeExecutionResponse refused = finished(sfn, start(sfn, machine(sfn, "ecs:runTask", noCluster,
                    role(onCluster("ecs:RunTask", arn(other))))));
            assertRefused(refused, "ECS.AccessDeniedException");
            assertEquals(1, tasks(ecs, "default").size());
        }
    }

    /** An SDK integration's ECS API is checked with the key too, here one acting on no resource type. */
    @Test
    void listServicesIsAllowedOnlyOnTheClusterTheRolesConditionNames() throws Exception {
        try (EcsClient ecs = ecs(); SfnClient sfn = sfn()) {
            String mine = cluster(ecs);
            String other = cluster(ecs);
            String role = role(onCluster("ecs:ListServices", arn(mine)));

            DescribeExecutionResponse allowed = finished(sfn, start(sfn, machine(sfn, "aws-sdk:ecs:listServices",
                    Map.of("Cluster", mine), role)));
            assertEquals(ExecutionStatus.SUCCEEDED, allowed.status(), allowed.toString());

            DescribeExecutionResponse refused = finished(sfn, start(sfn, machine(sfn, "aws-sdk:ecs:listServices",
                    Map.of("Cluster", other), role)));
            assertRefused(refused, "Ecs.AccessDeniedException");
        }
    }

    private EcsClient ecs() {
        return AwsTestClients.create(EcsClient.builder(), ACCOUNT, REGION, endpoint);
    }

    private SfnClient sfn() {
        return AwsTestClients.create(SfnClient.builder(), ACCOUNT, REGION, endpoint);
    }

    private String cluster(EcsClient ecs) {
        String name = "sfn-cc-" + UUID.randomUUID().toString().substring(0, 8);
        ecs.createCluster(r -> r.clusterName(name));
        cleanup.register(() -> {
            try (EcsClient client = ecs()) {
                tasks(client, name).forEach(task -> client.stopTask(r -> r.cluster(name).task(task)));
                client.deleteCluster(r -> r.cluster(name));
            }
        });
        return name;
    }

    private static String family(EcsClient ecs) {
        String family = "sfn-cc-" + UUID.randomUUID().toString().substring(0, 8);
        ecs.registerTaskDefinition(r -> r.family(family).containerDefinitions(ContainerDefinition.builder()
                .name("runner").image("floci-test/runner:latest").memory(128).build()));
        return family;
    }

    private static List<String> tasks(EcsClient ecs, String cluster) {
        return ecs.listTasks(r -> r.cluster(cluster)).taskArns();
    }

    private String role(String policy) {
        return EnforcementFixtures.createRole(cleanup, endpoint.getPort(), ACCOUNT, "/",
                "sfn-cc-" + UUID.randomUUID().toString().substring(0, 8), STATES_TRUST, policy);
    }

    /** A state machine of one task calling {@code integration} with {@code parameters}, run as {@code role}. */
    private String machine(SfnClient sfn, String integration, Map<String, Object> parameters, String role)
            throws Exception {
        Map<String, Object> task = new LinkedHashMap<>();
        task.put("Type", "Task");
        task.put("Resource", "arn:aws:states:::" + integration);
        task.put("Parameters", parameters);
        task.put("End", true);
        String definition = MAPPER.writeValueAsString(Map.of("StartAt", "Run", "States", Map.of("Run", task)));
        String machine = sfn.createStateMachine(r -> r.name("sfn-cc-" + UUID.randomUUID()).roleArn(role)
                .definition(definition)).stateMachineArn();
        cleanup.register(() -> {
            try (SfnClient client = sfn()) {
                client.deleteStateMachine(r -> r.stateMachineArn(machine));
            }
        });
        return machine;
    }

    private static Map<String, Object> runTask(String cluster, String family) {
        return Map.of("Cluster", cluster, "TaskDefinition", family);
    }

    private static String start(SfnClient sfn, String machine) {
        return sfn.startExecution(r -> r.stateMachineArn(machine).input("{}")).executionArn();
    }

    private static DescribeExecutionResponse finished(SfnClient sfn, String execution) {
        return await().atMost(Duration.ofSeconds(20)).pollInterval(Duration.ofMillis(50))
                .until(() -> sfn.describeExecution(r -> r.executionArn(execution)),
                        described -> described.status() != ExecutionStatus.RUNNING);
    }

    private static void assertRefused(DescribeExecutionResponse execution, String error) {
        assertEquals(ExecutionStatus.FAILED, execution.status(), execution.toString());
        assertEquals(error, execution.error(), execution.toString());
    }

    /** An Allow of {@code action} on every resource, conditioned on {@code ecs:cluster} naming {@code clusterArn}. */
    private static String onCluster(String action, String clusterArn) {
        return policy(List.of(Map.of("Effect", "Allow", "Action", List.of(action), "Resource", "*",
                "Condition", Map.of("ArnEquals", Map.of("ecs:cluster", clusterArn)))));
    }

    private static String arn(String cluster) {
        return "arn:aws:ecs:" + REGION.id() + ":" + ACCOUNT + ":cluster/" + cluster;
    }
}
