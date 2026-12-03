package io.floci.aws.services.eventbridge;

import io.floci.aws.services.ec2.Ec2Service;
import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ecs.EcsClient;
import software.amazon.awssdk.services.ecs.model.Compatibility;
import software.amazon.awssdk.services.ecs.model.NetworkMode;
import software.amazon.awssdk.services.ecs.model.Task;
import software.amazon.awssdk.services.eventbridge.EventBridgeClient;
import software.amazon.awssdk.services.eventbridge.model.EcsParameters;
import software.amazon.awssdk.services.eventbridge.model.LaunchType;
import software.amazon.awssdk.services.eventbridge.model.PutEventsResponse;
import software.amazon.awssdk.services.eventbridge.model.PutTargetsResponse;
import software.amazon.awssdk.services.eventbridge.model.Target;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.Message;
import software.amazon.awssdk.services.sqs.model.MessageSystemAttributeName;
import software.amazon.awssdk.services.sqs.model.QueueAttributeName;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * An SQS or ECS target's string parameters that are JSON paths are replaced with values of the event, before input
 * transformation: "You can use dynamic syntax on all string, non-enum fields of these parameters: EcsParameters,
 * HttpParameters (except HeaderParameters keys), RedshiftDataParameters, SageMakerPipelineParameters, SqsParameters"
 * (EventBridge User Guide, "Dynamic path parameters").
 */
@QuarkusTest
class EventBridgeTargetParametersJsonPathsIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String REGION = "us-east-1";
    private static final String SUBNET = Ec2Service.defaultSubnetId(REGION, "a", ACCOUNT);
    private static final String SECURITY_GROUP = Ec2Service.defaultSecurityGroupId(REGION, ACCOUNT);

    private EventBridgeClient events;
    private SqsClient sqs;
    private EcsClient ecs;

    @BeforeEach
    void createClients() {
        events = AwsTestClients.create(EventBridgeClient.builder(), ACCOUNT, Region.US_EAST_1);
        sqs = AwsTestClients.create(SqsClient.builder(), ACCOUNT, Region.US_EAST_1);
        ecs = AwsTestClients.create(EcsClient.builder(), ACCOUNT, Region.US_EAST_1);
    }

    @AfterEach
    void closeClients() {
        events.close();
        sqs.close();
        ecs.close();
    }

    @Test
    void sqsMessageGroupIdIsReadFromTheEventBeforeInputTransformation() {
        String name = "sqs-paths-" + UUID.randomUUID();
        String queueUrl = fifoQueue(name);
        route(name, Target.builder().id("t1").arn(queueArn(queueUrl))
                .sqsParameters(p -> p.messageGroupId("$.detail.tenant"))
                .inputTransformer(transformer -> transformer
                        .inputPathsMap(Map.of("count", "$.detail.count"))
                        .inputTemplate("{\"only\": <count>}"))
                .build());

        putEvent(name, "{\"tenant\": \"acme\", \"count\": 3}");

        List<Message> messages = sqs.receiveMessage(r -> r.queueUrl(queueUrl).waitTimeSeconds(5)
                .messageSystemAttributeNames(MessageSystemAttributeName.MESSAGE_GROUP_ID)).messages();
        assertEquals(1, messages.size(), "the event should be delivered");
        assertEquals("acme", messages.get(0).attributes().get(MessageSystemAttributeName.MESSAGE_GROUP_ID));
        assertEquals("{\"only\": 3}", messages.get(0).body());
    }

    @ParameterizedTest
    @ValueSource(strings = {"$.detail.missing", "$.detail.nothing", "$.detail.order", "$.resources"})
    void anSqsMessageGroupIdPathWithoutAScalarValueDeadLettersTheEvent(String path) {
        String name = "sqs-paths-" + UUID.randomUUID();
        String queueUrl = fifoQueue(name);
        String deadLetterUrl = sqs.createQueue(q -> q.queueName(name + "-dlq")).queueUrl();
        route(name, Target.builder().id("t1").arn(queueArn(queueUrl))
                .sqsParameters(p -> p.messageGroupId(path))
                .deadLetterConfig(dlq -> dlq.arn(queueArn(deadLetterUrl)))
                .build());

        putEvent(name, "{\"nothing\": null, \"order\": {\"id\": \"o-42\"}}");

        assertDeadLettered(deadLetterUrl);
        assertTrue(sqs.receiveMessage(r -> r.queueUrl(queueUrl).waitTimeSeconds(1)).messages().isEmpty(),
                "the queue must not receive the event");
    }

    @Test
    void ecsStringParametersAreReadFromTheEvent() {
        String name = "ecs-paths-" + UUID.randomUUID();
        String clusterArn = ecs.createCluster(c -> c.clusterName(name)).cluster().clusterArn();
        String taskDefinitionArn = taskDefinition(name);
        route(name, Target.builder().id("t1").arn(clusterArn)
                .ecsParameters(EcsParameters.builder()
                        .taskDefinitionArn("$.detail.taskDefinition")
                        .group("$.detail.group")
                        .launchType(LaunchType.FARGATE)
                        .networkConfiguration(n -> n.awsvpcConfiguration(v -> v
                                .subnets("$.detail.subnet")
                                .securityGroups("$.detail.securityGroup")))
                        .build())
                .build());

        putEvent(name, """
                {"taskDefinition": "%s", "group": "orders", "subnet": "%s", "securityGroup": "%s"}
                """.formatted(taskDefinitionArn, SUBNET, SECURITY_GROUP));

        List<String> taskArns = ecs.listTasks(l -> l.cluster(name)).taskArns();
        assertEquals(1, taskArns.size(), "the rule should run one task");
        Task task = ecs.describeTasks(d -> d.cluster(name).tasks(taskArns)).tasks().get(0);
        assertEquals(taskDefinitionArn, task.taskDefinitionArn());
        // Floci records an EventBridge target's Group as the task's startedBy.
        assertEquals("orders", task.startedBy());
    }

    @ParameterizedTest
    @ValueSource(strings = {"TaskDefinitionArn", "Group", "Subnets", "SecurityGroups"})
    void anEcsParameterPathWithoutAScalarValueDeadLettersTheEventWithoutRunningATask(String field) {
        String name = "ecs-paths-" + UUID.randomUUID();
        String clusterArn = ecs.createCluster(c -> c.clusterName(name)).cluster().clusterArn();
        String taskDefinitionArn = taskDefinition(name);
        String deadLetterUrl = sqs.createQueue(q -> q.queueName(name + "-dlq")).queueUrl();
        String missing = "$.detail.missing";
        route(name, Target.builder().id("t1").arn(clusterArn)
                .ecsParameters(EcsParameters.builder()
                        .taskDefinitionArn(field.equals("TaskDefinitionArn") ? missing : taskDefinitionArn)
                        .group(field.equals("Group") ? missing : "orders")
                        .launchType(LaunchType.FARGATE)
                        .networkConfiguration(n -> n.awsvpcConfiguration(v -> v
                                .subnets(field.equals("Subnets") ? missing : SUBNET)
                                .securityGroups(field.equals("SecurityGroups") ? missing : SECURITY_GROUP)))
                        .build())
                .deadLetterConfig(dlq -> dlq.arn(queueArn(deadLetterUrl)))
                .build());

        putEvent(name, "{}");

        assertDeadLettered(deadLetterUrl);
        assertTrue(ecs.listTasks(l -> l.cluster(name)).taskArns().isEmpty(), "no task should run");
    }

    private String fifoQueue(String name) {
        return sqs.createQueue(q -> q.queueName(name + ".fifo").attributes(Map.of(
                QueueAttributeName.FIFO_QUEUE, "true",
                QueueAttributeName.CONTENT_BASED_DEDUPLICATION, "true"))).queueUrl();
    }

    private String queueArn(String queueUrl) {
        return sqs.getQueueAttributes(q -> q.queueUrl(queueUrl).attributeNames(QueueAttributeName.QUEUE_ARN))
                .attributes().get(QueueAttributeName.QUEUE_ARN);
    }

    private String taskDefinition(String family) {
        return ecs.registerTaskDefinition(r -> r.family(family)
                .networkMode(NetworkMode.AWSVPC)
                .requiresCompatibilities(Compatibility.FARGATE)
                .cpu("256").memory("512")
                .containerDefinitions(c -> c.name("app").image("nginx:latest").essential(true)))
                .taskDefinition().taskDefinitionArn();
    }

    private void route(String name, Target target) {
        events.putRule(r -> r.name(name).eventPattern("{\"source\": [\"" + name + "\"]}"));
        PutTargetsResponse response = events.putTargets(t -> t.rule(name).targets(target));
        assertEquals(0, response.failedEntryCount());
    }

    private void putEvent(String source, String detail) {
        PutEventsResponse response = events.putEvents(p -> p.entries(e -> e.source(source).detailType("Test")
                .resources("arn:aws:s3:::bucket-1").detail(detail)));
        assertEquals(0, response.failedEntryCount());
    }

    private void assertDeadLettered(String deadLetterUrl) {
        List<Message> dead = sqs.receiveMessage(r -> r.queueUrl(deadLetterUrl).waitTimeSeconds(5)
                .messageAttributeNames("All")).messages();
        assertEquals(1, dead.size(), "the event should be dead-lettered");
        assertEquals("INVALID_PARAMETER", dead.get(0).messageAttributes().get("ERROR_CODE").stringValue());
    }
}
