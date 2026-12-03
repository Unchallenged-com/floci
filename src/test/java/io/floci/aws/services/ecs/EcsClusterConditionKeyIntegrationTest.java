package io.floci.aws.services.ecs;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ecs.EcsClient;
import software.amazon.awssdk.services.ecs.model.AccessDeniedException;
import software.amazon.awssdk.services.ecs.model.ContainerDefinition;

import java.net.URI;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Under IAM enforcement an ECS request is checked with {@code ecs:cluster}, the ARN of the cluster it names by name
 * or ARN, or of the default cluster when it names none ("If you do not specify a cluster, the default cluster is
 * assumed"), for each action the Service Authorization Reference lists with the key. A grant conditioned on one
 * cluster reaches that cluster and no other. ECS runs in mock mode, with no container behind a task.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class EcsClusterConditionKeyIntegrationTest {

    private static final String ACCOUNT = "000000000473";
    private static final Region REGION = Region.US_EAST_1;

    @TestHTTPResource
    URI endpoint;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void runTaskIsAllowedOnlyOnTheClusterItsConditionNamesByNameOrArn() {
        try (EcsClient root = root()) {
            String mine = cluster(root);
            String other = cluster(root);
            String family = family(root);
            try (EcsClient user = user(onCluster("ArnLike", "ecs:RunTask", arn(mine)))) {
                stopAfter(root, mine, user.runTask(r -> r.cluster(mine).taskDefinition(family)).tasks().getFirst()
                        .taskArn());
                stopAfter(root, mine, user.runTask(r -> r.cluster(arn(mine)).taskDefinition(family)).tasks()
                        .getFirst().taskArn());
                denied("ecs:RunTask", () -> user.runTask(r -> r.cluster(other).taskDefinition(family)));
                denied("ecs:RunTask", () -> user.runTask(r -> r.cluster(arn(other)).taskDefinition(family)));
            }
        }
    }

    @Test
    void taskActionsAreAllowedOnlyOnTheClusterTheirConditionNames() {
        try (EcsClient root = root()) {
            String mine = cluster(root);
            String other = cluster(root);
            String family = family(root);
            String inMine = run(root, mine, family);
            String inOther = run(root, other, family);
            try (EcsClient user = user(onCluster("ArnEquals",
                    "ecs:ListTasks\",\"ecs:DescribeTasks\",\"ecs:StopTask", arn(mine)))) {
                assertThat(user.listTasks(r -> r.cluster(mine)).taskArns(), hasItem(inMine));
                user.describeTasks(r -> r.cluster(mine).tasks(inMine));
                user.stopTask(r -> r.cluster(mine).task(inMine));
                denied("ecs:ListTasks", () -> user.listTasks(r -> r.cluster(other)));
                denied("ecs:DescribeTasks", () -> user.describeTasks(r -> r.cluster(other).tasks(inOther)));
                denied("ecs:StopTask", () -> user.stopTask(r -> r.cluster(other).task(inOther)));
            }
        }
    }

    @Test
    void serviceActionsAreAllowedOnlyOnTheClusterTheirConditionNames() {
        try (EcsClient root = root()) {
            String mine = cluster(root);
            String other = cluster(root);
            String family = family(root);
            String name = "svc-" + UUID.randomUUID().toString().substring(0, 8);
            try (EcsClient user = user(onCluster("ArnEquals",
                    "ecs:CreateService\",\"ecs:ListServices\",\"ecs:DeleteService", arn(mine)))) {
                user.createService(r -> r.cluster(mine).serviceName(name).taskDefinition(family).desiredCount(0));
                assertThat(user.listServices(r -> r.cluster(mine)).serviceArns(),
                        hasItem("arn:aws:ecs:" + REGION.id() + ":" + ACCOUNT + ":service/" + mine + "/" + name));
                user.deleteService(r -> r.cluster(mine).service(name).force(true));
                denied("ecs:CreateService", () -> user.createService(r -> r.cluster(other).serviceName(name)
                        .taskDefinition(family).desiredCount(0)));
                denied("ecs:ListServices", () -> user.listServices(r -> r.cluster(other)));
            }
        }
    }

    /** A request naming no cluster is on the default one, and checked with its ARN. */
    @Test
    void aRequestNamingNoClusterIsCheckedWithTheDefaultClustersArn() {
        try (EcsClient root = root()) {
            String other = cluster(root);
            String family = family(root);
            try (EcsClient onDefault = user(onCluster("ArnEquals", "ecs:ListTasks\",\"ecs:RunTask", arn("default")));
                 EcsClient onOther = user(onCluster("ArnEquals", "ecs:ListTasks\",\"ecs:RunTask", arn(other)))) {
                onDefault.listTasks(r -> { });
                onDefault.listTasks(r -> r.cluster("default"));
                stopAfter(root, "default", onDefault.runTask(r -> r.taskDefinition(family)).tasks().getFirst()
                        .taskArn());
                denied("ecs:ListTasks", () -> onDefault.listTasks(r -> r.cluster(other)));
                denied("ecs:ListTasks", () -> onOther.listTasks(r -> { }));
                denied("ecs:RunTask", () -> onOther.runTask(r -> r.taskDefinition(family)));
            }
        }
    }

    private EcsClient root() {
        return AwsTestClients.create(EcsClient.builder(), ACCOUNT, REGION, endpoint);
    }

    private String cluster(EcsClient root) {
        String name = "cc-" + UUID.randomUUID().toString().substring(0, 8);
        root.createCluster(r -> r.clusterName(name));
        cleanup.register(() -> {
            try (EcsClient client = root()) {
                client.deleteCluster(r -> r.cluster(name));
            }
        });
        return name;
    }

    private String family(EcsClient root) {
        String family = "cc-" + UUID.randomUUID().toString().substring(0, 8);
        root.registerTaskDefinition(r -> r.family(family).containerDefinitions(ContainerDefinition.builder()
                .name("runner").image("floci-test/runner:latest").memory(128).build()));
        return family;
    }

    private String run(EcsClient root, String cluster, String family) {
        String task = root.runTask(r -> r.cluster(cluster).taskDefinition(family)).tasks().getFirst().taskArn();
        stopAfter(root, cluster, task);
        return task;
    }

    private void stopAfter(EcsClient root, String cluster, String task) {
        cleanup.register(() -> {
            try (EcsClient client = root()) {
                client.stopTask(r -> r.cluster(cluster).task(task));
            }
        });
    }

    private EcsClient user(String policy) {
        String name = "cc-" + UUID.randomUUID().toString().substring(0, 8);
        String authorization = auth(ACCOUNT, "iam");
        EnforcementFixtures.UserCredentials credentials = EnforcementFixtures.createUser(cleanup, endpoint.getPort(),
                authorization, name);
        EnforcementFixtures.putUserPolicy(endpoint.getPort(), authorization, name, "p", policy);
        return AwsTestClients.create(EcsClient.builder(), credentials.accessKeyId(), credentials.secretAccessKey(),
                REGION, endpoint);
    }

    /** An Allow of the actions on every resource, conditioned on {@code ecs:cluster} by {@code operator}. */
    private static String onCluster(String operator, String actions, String clusterArn) {
        return "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"" + actions
                + "\"],\"Resource\":\"*\",\"Condition\":{\"" + operator + "\":{\"ecs:cluster\":\"" + clusterArn
                + "\"}}}]}";
    }

    private static String arn(String cluster) {
        return "arn:aws:ecs:" + REGION.id() + ":" + ACCOUNT + ":cluster/" + cluster;
    }

    private static void denied(String action, Runnable call) {
        AccessDeniedException denied = assertThrows(AccessDeniedException.class, call::run);
        assertThat(denied.getMessage(), containsString(action));
    }
}
