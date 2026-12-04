package io.floci.aws.services.scheduler;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.services.ec2.Ec2Service;
import io.floci.aws.services.sqs.SqsService;
import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ecs.EcsClient;
import software.amazon.awssdk.services.ecs.model.Compatibility;
import software.amazon.awssdk.services.ecs.model.ContainerDefinition;
import software.amazon.awssdk.services.ecs.model.NetworkMode;
import software.amazon.awssdk.services.ecs.model.Task;
import software.amazon.awssdk.services.scheduler.SchedulerClient;
import software.amazon.awssdk.services.scheduler.model.AssignPublicIp;
import software.amazon.awssdk.services.scheduler.model.AwsVpcConfiguration;
import software.amazon.awssdk.services.scheduler.model.EcsParameters;
import software.amazon.awssdk.services.scheduler.model.FlexibleTimeWindowMode;
import software.amazon.awssdk.services.scheduler.model.LaunchType;
import software.amazon.awssdk.services.scheduler.model.NetworkConfiguration;
import software.amazon.awssdk.services.scheduler.model.Target;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.services.scheduler.SchedulerTestHarness.REGION;
import static io.floci.aws.services.scheduler.SchedulerTestHarness.ROLE_ARN;
import static io.floci.aws.services.scheduler.SchedulerTestHarness.atExpression;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The task a schedule's ECS target starts, as DescribeTasks shows it: the target's {@code Group} is the task's
 * {@code group}, and the task is {@code startedBy} the schedule that fired.
 */
@QuarkusTest
class SchedulerEcsTargetTaskIntegrationTest {

    private static final String ACCOUNT = "000000000000";

    @Inject
    ScheduleInvoker scheduleInvoker;

    @Inject
    SchedulerService schedulerService;

    @Inject
    SqsService sqsService;

    @Inject
    EmulatorConfig config;

    private SchedulerTestHarness harness;
    private SchedulerClient scheduler;
    private EcsClient ecs;
    private String suffix;
    private String cluster;
    private String family;
    private String taskDefinitionArn;

    @BeforeEach
    void createClusterAndTaskDefinition() {
        harness = new SchedulerTestHarness(schedulerService, scheduleInvoker, sqsService, config);
        scheduler = AwsTestClients.create(SchedulerClient.builder(), ACCOUNT, Region.US_EAST_1);
        ecs = AwsTestClients.create(EcsClient.builder(), ACCOUNT, Region.US_EAST_1);
        suffix = UUID.randomUUID().toString().substring(0, 8);
        cluster = "sch-task-" + suffix;
        family = "sch-task-" + suffix;
        ecs.createCluster(request -> request.clusterName(cluster));
        taskDefinitionArn = ecs.registerTaskDefinition(request -> request.family(family)
                .requiresCompatibilities(Compatibility.FARGATE).networkMode(NetworkMode.AWSVPC)
                .cpu("256").memory("512")
                .containerDefinitions(ContainerDefinition.builder().name("app").image("nginx:latest")
                        .essential(true).build()))
                .taskDefinition().taskDefinitionArn();
    }

    @AfterEach
    void cleanUp() {
        harness.cleanUp();
        scheduler.close();
        ecs.close();
    }

    @Test
    void groupIsTheTaskGroupAndTheScheduleStartsTheTask() {
        String schedule = "sch-" + suffix;

        Task task = taskStartedBy(schedule, null, "workers-" + suffix);

        assertEquals("workers-" + suffix, task.group());
        assertEquals("chronos-schedule/" + schedule, task.startedBy());
    }

    @Test
    void omittedGroupLeavesTheTaskInItsFamilyGroup() {
        Task task = taskStartedBy("sch-" + suffix, null, null);

        assertEquals("family:" + family, task.group());
    }

    @Test
    void startedByKeepsTheFirst36Characters() {
        String schedule = "sch-task-with-a-name-longer-than-startedby-keeps-" + suffix;

        Task task = taskStartedBy(schedule, null, null);

        assertEquals(("chronos-schedule/" + schedule).substring(0, 36), task.startedBy());
    }

    @Test
    void scheduleInAnotherGroupStartsTheTaskByItsName() {
        String scheduleGroup = "sch-task-group-" + suffix;
        String schedule = "sch-" + suffix;
        scheduler.createScheduleGroup(request -> request.name(scheduleGroup));
        try {
            Task task = taskStartedBy(schedule, scheduleGroup, null);

            assertEquals("chronos-schedule/" + schedule, task.startedBy());
        } finally {
            scheduler.deleteScheduleGroup(request -> request.name(scheduleGroup));
        }
    }

    private Task taskStartedBy(String schedule, String scheduleGroup, String group) {
        EcsParameters parameters = EcsParameters.builder().taskDefinitionArn(taskDefinitionArn)
                .launchType(LaunchType.FARGATE).group(group)
                .networkConfiguration(NetworkConfiguration.builder().awsvpcConfiguration(
                        AwsVpcConfiguration.builder()
                                .subnets(Ec2Service.defaultSubnetId(REGION, "a", ACCOUNT))
                                .securityGroups(Ec2Service.defaultSecurityGroupId(REGION, ACCOUNT))
                                .assignPublicIp(AssignPublicIp.ENABLED).build()).build())
                .build();
        String clusterArn = ecs.describeClusters(request -> request.clusters(cluster)).clusters().get(0)
                .clusterArn();
        // A day ahead, so only the test's dispatcher fires it, not the application's.
        Instant fireAt = Instant.now().plus(1, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);
        scheduler.createSchedule(request -> request.name(schedule).groupName(scheduleGroup)
                .scheduleExpression(atExpression(fireAt))
                .flexibleTimeWindow(window -> window.mode(FlexibleTimeWindowMode.OFF))
                .target(Target.builder().arn(clusterArn).roleArn(ROLE_ARN).ecsParameters(parameters).build()));
        if (scheduleGroup == null) {
            harness.trackSchedule(schedule);
        }

        harness.dispatcherFor(schedule, scheduleGroup).tick(fireAt.plusSeconds(1));

        List<String> taskArns = ecs.listTasks(request -> request.cluster(cluster)).taskArns();
        assertEquals(1, taskArns.size());
        return ecs.describeTasks(request -> request.cluster(cluster).tasks(taskArns)).tasks().get(0);
    }
}
