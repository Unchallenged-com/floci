package io.floci.aws.services.eventbridge;

import io.floci.aws.services.ec2.Ec2Service;
import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ecs.EcsClient;
import software.amazon.awssdk.services.ecs.model.Compatibility;
import software.amazon.awssdk.services.ecs.model.ContainerDefinition;
import software.amazon.awssdk.services.ecs.model.NetworkMode;
import software.amazon.awssdk.services.ecs.model.Task;
import software.amazon.awssdk.services.eventbridge.EventBridgeClient;
import software.amazon.awssdk.services.eventbridge.model.AssignPublicIp;
import software.amazon.awssdk.services.eventbridge.model.AwsVpcConfiguration;
import software.amazon.awssdk.services.eventbridge.model.EcsParameters;
import software.amazon.awssdk.services.eventbridge.model.LaunchType;
import software.amazon.awssdk.services.eventbridge.model.NetworkConfiguration;
import software.amazon.awssdk.services.eventbridge.model.PutEventsRequestEntry;
import software.amazon.awssdk.services.eventbridge.model.Target;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The task an ECS target's RunTask starts, as DescribeTasks shows it: the target's {@code Group} is the task's
 * {@code group}, and the task is {@code startedBy} the rule that matched.
 */
@QuarkusTest
class EventBridgeEcsTargetTaskIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String SOURCE = "local.ecstask";
    private EventBridgeClient events;
    private EcsClient ecs;
    private String suffix;
    private String cluster;
    private String family;
    private String taskDefinitionArn;

    @BeforeEach
    void createClusterAndTaskDefinition() {
        events = AwsTestClients.create(EventBridgeClient.builder(), ACCOUNT, Region.US_EAST_1);
        ecs = AwsTestClients.create(EcsClient.builder(), ACCOUNT, Region.US_EAST_1);
        suffix = UUID.randomUUID().toString().substring(0, 8);
        cluster = "eb-task-" + suffix;
        family = "eb-task-" + suffix;
        ecs.createCluster(request -> request.clusterName(cluster));
        taskDefinitionArn = ecs.registerTaskDefinition(request -> request.family(family)
                .requiresCompatibilities(Compatibility.FARGATE).networkMode(NetworkMode.AWSVPC)
                .cpu("256").memory("512")
                .containerDefinitions(ContainerDefinition.builder().name("app").image("nginx:latest")
                        .essential(true).build()))
                .taskDefinition().taskDefinitionArn();
    }

    @AfterEach
    void closeClients() {
        events.close();
        ecs.close();
    }

    @Test
    void groupIsTheTaskGroupAndTheRuleStartsTheTask() {
        String rule = "eb-task-rule-" + suffix;

        Task task = taskStartedBy(rule, null, "workers-" + suffix);

        assertEquals("workers-" + suffix, task.group());
        assertEquals("events-rule/" + rule, task.startedBy());
    }

    @Test
    void omittedGroupLeavesTheTaskInItsFamilyGroup() {
        Task task = taskStartedBy("eb-task-rule-" + suffix, null, null);

        assertEquals("family:" + family, task.group());
    }

    @Test
    void startedByKeepsTheFirst36Characters() {
        String rule = "eb-task-rule-with-a-name-longer-than-startedby-keeps-" + suffix;

        Task task = taskStartedBy(rule, null, null);

        assertEquals(("events-rule/" + rule).substring(0, 36), task.startedBy());
    }

    @Test
    void ruleOnACustomBusStartsTheTaskByItsName() {
        String bus = "eb-task-bus-" + suffix;
        String rule = "eb-task-rule-" + suffix;
        events.createEventBus(request -> request.name(bus));
        try {
            Task task = taskStartedBy(rule, bus, null);

            assertEquals("events-rule/" + rule, task.startedBy());
        } finally {
            events.deleteEventBus(request -> request.name(bus));
        }
    }

    private Task taskStartedBy(String rule, String bus, String group) {
        String detailType = "Run " + suffix;
        events.putRule(request -> request.name(rule).eventBusName(bus)
                .eventPattern("{\"source\":[\"" + SOURCE + "\"],\"detail-type\":[\"" + detailType + "\"]}"));
        try {
            EcsParameters parameters = EcsParameters.builder().taskDefinitionArn(taskDefinitionArn)
                    .launchType(LaunchType.FARGATE).group(group)
                    .networkConfiguration(NetworkConfiguration.builder().awsvpcConfiguration(
                            AwsVpcConfiguration.builder()
                                    .subnets(Ec2Service.defaultSubnetId("us-east-1", "a", ACCOUNT))
                                    .securityGroups(Ec2Service.defaultSecurityGroupId("us-east-1", ACCOUNT))
                                    .assignPublicIp(AssignPublicIp.ENABLED).build()).build())
                    .build();
            String clusterArn = ecs.describeClusters(request -> request.clusters(cluster)).clusters().get(0)
                    .clusterArn();
            events.putTargets(request -> request.rule(rule).eventBusName(bus).targets(Target.builder().id("ecs")
                    .arn(clusterArn).ecsParameters(parameters).build()));

            events.putEvents(request -> request.entries(PutEventsRequestEntry.builder().eventBusName(bus)
                    .source(SOURCE).detailType(detailType).detail("{}").build()));

            List<String> taskArns = ecs.listTasks(request -> request.cluster(cluster)).taskArns();
            assertEquals(1, taskArns.size());
            return ecs.describeTasks(request -> request.cluster(cluster).tasks(taskArns)).tasks().get(0);
        } finally {
            events.removeTargets(request -> request.rule(rule).eventBusName(bus).ids("ecs"));
            events.deleteRule(request -> request.name(rule).eventBusName(bus));
        }
    }
}
