package io.floci.aws.services.eventbridge;

import io.floci.aws.services.sqs.SqsService;
import io.floci.aws.services.sqs.model.Message;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.SqsTestQueue;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.awscore.client.builder.AwsClientBuilder;
import software.amazon.awssdk.awscore.client.builder.AwsSyncClientBuilder;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.batch.BatchClient;
import software.amazon.awssdk.services.batch.model.CEType;
import software.amazon.awssdk.services.batch.model.JobDefinitionType;
import software.amazon.awssdk.services.ecs.EcsClient;
import software.amazon.awssdk.services.eventbridge.EventBridgeClient;
import software.amazon.awssdk.services.eventbridge.model.BatchParameters;
import software.amazon.awssdk.services.eventbridge.model.DeadLetterConfig;
import software.amazon.awssdk.services.eventbridge.model.EcsParameters;
import software.amazon.awssdk.services.eventbridge.model.PutEventsResponse;
import software.amazon.awssdk.services.eventbridge.model.Target;
import software.amazon.awssdk.services.kinesis.KinesisClient;
import software.amazon.awssdk.services.kinesis.model.Record;
import software.amazon.awssdk.services.kinesis.model.ShardIteratorType;
import software.amazon.awssdk.services.sfn.SfnClient;
import software.amazon.awssdk.utils.SdkAutoCloseable;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A target with a {@code RoleArn} is delivered as that role, so the role has to trust EventBridge and be allowed the
 * call EventBridge makes on the target: "If you specify a RoleArn for Lambda, Amazon SNS, or Amazon SQS targets,
 * ensure the role has the required permissions (for example, lambda:InvokeFunction, sns:Publish, or
 * sqs:SendMessage)" (EventBridge User Guide, "Using resource-based policies for Amazon EventBridge"), and the role for
 * a Kinesis stream, a Step Functions state machine, an ECS task or an event bus needs {@code kinesis:PutRecord},
 * {@code states:StartExecution}, {@code ecs:RunTask} and {@code iam:PassRole}, or {@code events:PutEvents} ("IAM
 * roles for sending events to targets in Amazon EventBridge"); a Batch job queue's needs {@code batch:SubmitJob}
 * (AWS Batch User Guide, "EventBridge IAM role"). "Without the appropriate IAM role or resource-based policy,
 * EventBridge cannot invoke the target, and event delivery fails", and a permissions error goes to the target's
 * dead-letter queue without a retry (EventBridge User Guide, "Using dead-letter queues").
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class EventBridgeTargetRolePermissionsIntegrationTest {

    private static final String ACCOUNT = "000000001713";
    private static final String REGION = "us-east-1";
    private static final String TRUSTS_EVENTBRIDGE = """
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
              "Principal":{"Service":"events.amazonaws.com"},"Action":"sts:AssumeRole"}]}""";
    private static final String TRUSTS_THE_ACCOUNT = """
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
              "Principal":{"AWS":"arn:aws:iam::000000001713:root"},"Action":"sts:AssumeRole"}]}""";

    @TestHTTPResource("/")
    URI endpoint;

    @Inject
    SqsService sqsService;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    private EventBridgeClient events;
    private String suffix;
    private String ruleName;
    private String ruleArn;

    @BeforeEach
    void setUp() {
        suffix = UUID.randomUUID().toString().substring(0, 8);
        events = client(EventBridgeClient.builder());
        ruleName = "target-role-" + suffix;
        ruleArn = events.putRule(request -> request.name(ruleName)
                .eventPattern("{\"source\":[\"role." + suffix + "\"]}")).ruleArn();
        cleanup.register(() -> events.deleteRule(request -> request.name(ruleName)));
    }

    @Test
    void aQueueTargetIsDeliveredWhenItsRoleMaySendToIt() throws Exception {
        SqsTestQueue queue = queue("allowed-");
        target(queue.arn(), role("allowed", TRUSTS_EVENTBRIDGE, allow("sqs:SendMessage", queue.arn())), null);

        send();

        assertEquals("role." + suffix, queue.awaitJson(Duration.ofSeconds(5)).path("source").asString());
    }

    @Test
    void aQueueTargetIsNotDeliveredWhenItsRoleMayNotSendToIt() {
        SqsTestQueue queue = queue("denied-");
        SqsTestQueue deadLetters = deadLetterQueue();
        target(queue.arn(), role("denied", TRUSTS_EVENTBRIDGE, allow("sqs:GetQueueUrl", queue.arn())),
                deadLetters.arn());

        send();

        assertEquals(List.of(), queue.receive());
        assertRefused(deadLetters);
    }

    @Test
    void aQueueTargetIsNotDeliveredWhenItsRoleDoesNotTrustEventBridge() {
        SqsTestQueue queue = queue("untrusted-");
        SqsTestQueue deadLetters = deadLetterQueue();
        target(queue.arn(), role("untrusted", TRUSTS_THE_ACCOUNT, allow("sqs:SendMessage", queue.arn())),
                deadLetters.arn());

        send();

        assertEquals(List.of(), queue.receive());
        assertRefused(deadLetters);
    }

    @Test
    void aQueueTargetIsDeliveredWhenTheQueuePolicyGrantsItsRole() throws Exception {
        // Within one account, the resource's policy allowing the role is enough (IAM User Guide, policy evaluation).
        SqsTestQueue queue = queue("queue-grants-");
        String roleArn = role("queue-grants", TRUSTS_EVENTBRIDGE, allow("sqs:GetQueueUrl", queue.arn()));
        queue.setPolicy("""
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"%s"},
                 "Action":"sqs:SendMessage","Resource":"%s"}]}""".formatted(roleArn, queue.arn()));
        target(queue.arn(), roleArn, null);

        send();

        assertEquals("role." + suffix, queue.awaitJson(Duration.ofSeconds(5)).path("source").asString());
    }

    @Test
    void aTopicTargetIsNotDeliveredWhenItsRoleMayNotPublishToIt() {
        String topicArn = EnforcementFixtures.createTopic(cleanup, endpoint.getPort(), auth(ACCOUNT, "sns"),
                "denied-" + suffix);
        SqsTestQueue deadLetters = deadLetterQueue();
        target(topicArn, role("topic", TRUSTS_EVENTBRIDGE, allow("sns:GetTopicAttributes", topicArn)),
                deadLetters.arn());

        send();

        assertRefused(deadLetters);
    }

    @Test
    void aStreamTargetIsDeliveredOnlyWhenItsRoleMayPutRecords() {
        KinesisClient kinesis = client(KinesisClient.builder());
        String allowedStream = stream(kinesis, "allowed-");
        String deniedStream = stream(kinesis, "denied-");
        SqsTestQueue deadLetters = deadLetterQueue();
        target("allowed", allowedStream,
                role("stream-allowed", TRUSTS_EVENTBRIDGE, allow("kinesis:PutRecord", allowedStream)), null, null);
        target("denied", deniedStream,
                role("stream-denied", TRUSTS_EVENTBRIDGE, allow("kinesis:DescribeStream", deniedStream)),
                deadLetters.arn(), null);

        send();

        assertEquals(1, records(kinesis, allowedStream).size());
        assertEquals(List.of(), records(kinesis, deniedStream));
        assertRefused(deadLetters);
    }

    @Test
    void aStateMachineTargetIsNotStartedWhenItsRoleMayNotStartExecutions() {
        SfnClient sfn = client(SfnClient.builder());
        String machineRole = role("machine", """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                  "Principal":{"Service":"states.amazonaws.com"},"Action":"sts:AssumeRole"}]}""",
                allow("logs:CreateLogGroup", "*"));
        String machineArn = sfn.createStateMachine(request -> request.name("denied-" + suffix).roleArn(machineRole)
                .definition("{\"StartAt\":\"Done\",\"States\":{\"Done\":{\"Type\":\"Pass\",\"End\":true}}}"))
                .stateMachineArn();
        cleanup.register(() -> sfn.deleteStateMachine(request -> request.stateMachineArn(machineArn)));
        SqsTestQueue deadLetters = deadLetterQueue();
        target(machineArn, role("start", TRUSTS_EVENTBRIDGE, allow("states:DescribeStateMachine", machineArn)),
                deadLetters.arn());

        send();

        assertEquals(0, sfn.listExecutions(request -> request.stateMachineArn(machineArn)).executions().size());
        assertRefused(deadLetters);
    }

    @Test
    void anEventBusTargetIsNotSentTheEventWhenItsRoleMayNotPutEventsOnIt() {
        String busName = "receiver-" + suffix;
        String busArn = events.createEventBus(request -> request.name(busName)).eventBusArn();
        cleanup.register(() -> events.deleteEventBus(request -> request.name(busName)));
        SqsTestQueue forwarded = queue("forwarded-");
        forwarded.setPolicy(grantEventBridge("sqs:SendMessage", forwarded.arn()));
        String forwardRule = "forwarded-" + suffix;
        events.putRule(request -> request.name(forwardRule).eventBusName(busName)
                .eventPattern("{\"source\":[\"role." + suffix + "\"]}"));
        cleanup.register(() -> events.deleteRule(request -> request.name(forwardRule).eventBusName(busName)));
        events.putTargets(request -> request.rule(forwardRule).eventBusName(busName)
                .targets(Target.builder().id("queue").arn(forwarded.arn()).build()));
        cleanup.register(() -> events.removeTargets(request -> request.rule(forwardRule).eventBusName(busName)
                .ids("queue")));
        SqsTestQueue deadLetters = deadLetterQueue();
        target(busArn, role("bus", TRUSTS_EVENTBRIDGE, allow("events:DescribeEventBus", busArn)), deadLetters.arn());

        send();

        assertEquals(List.of(), forwarded.receive());
        assertRefused(deadLetters);
    }

    @Test
    void anEcsTargetRunsNoTaskWhenItsRoleMayNotRunTheTaskDefinition() {
        EcsClient ecs = client(EcsClient.builder());
        String clusterArn = cluster(ecs);
        String taskDefinitionArn = taskDefinition(ecs, null);
        SqsTestQueue deadLetters = deadLetterQueue();
        target("ecs", clusterArn, role("run-denied", TRUSTS_EVENTBRIDGE,
                allow("ecs:DescribeTaskDefinition", "*")), deadLetters.arn(),
                target -> target.ecsParameters(EcsParameters.builder().taskDefinitionArn(taskDefinitionArn)
                        .taskCount(1).build()));

        send();

        assertEquals(0, ecs.listTasks(request -> request.cluster(clusterArn)).taskArns().size());
        assertRefused(deadLetters);
    }

    @Test
    void anEcsTargetRunsNoTaskWhenItsRoleMayNotPassTheTaskRole() {
        EcsClient ecs = client(EcsClient.builder());
        String clusterArn = cluster(ecs);
        String taskRole = role("task", """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                  "Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}]}""",
                allow("logs:CreateLogGroup", "*"));
        String taskDefinitionArn = taskDefinition(ecs, taskRole);
        SqsTestQueue deadLetters = deadLetterQueue();
        target("ecs", clusterArn, role("pass-denied", TRUSTS_EVENTBRIDGE, allow("ecs:RunTask", "*")),
                deadLetters.arn(), target -> target.ecsParameters(EcsParameters.builder()
                        .taskDefinitionArn(taskDefinitionArn).taskCount(1).build()));

        send();

        assertEquals(0, ecs.listTasks(request -> request.cluster(clusterArn)).taskArns().size());
        assertRefused(deadLetters);
    }

    /**
     * The role's {@code ecs:RunTask} is decided with {@code ecs:cluster}, the ARN of the cluster the target names, as a
     * direct RunTask naming it is, the key the guide's example role scopes {@code ecs:RunTask} by ("IAM roles for
     * sending events to targets in Amazon EventBridge").
     */
    @Test
    void anEcsTargetRunsATaskWhenItsRoleMayRunTasksOnItsCluster() throws Exception {
        EcsClient ecs = client(EcsClient.builder());
        String clusterArn = cluster(ecs);
        String taskDefinitionArn = taskDefinition(ecs, null);
        SqsTestQueue deadLetters = deadLetterQueue();
        target("ecs", clusterArn, role("on-cluster", TRUSTS_EVENTBRIDGE, allowRunTaskOn(clusterArn)),
                deadLetters.arn(), target -> target.ecsParameters(EcsParameters.builder()
                        .taskDefinitionArn(taskDefinitionArn).taskCount(1).build()));

        send();

        long deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
        while (ecs.listTasks(request -> request.cluster(clusterArn)).taskArns().isEmpty()
                && System.nanoTime() < deadline) {
            Thread.sleep(100);
        }
        List<String> tasks = ecs.listTasks(request -> request.cluster(clusterArn)).taskArns();
        cleanup.register(() -> tasks.forEach(task -> ecs.stopTask(request -> request.cluster(clusterArn).task(task))));
        assertEquals(1, tasks.size());
        assertEquals(List.of(), deadLetters.receive());
    }

    @Test
    void anEcsTargetRunsNoTaskWhenItsRoleMayRunTasksOnAnotherClusterOnly() {
        EcsClient ecs = client(EcsClient.builder());
        String clusterArn = cluster(ecs);
        String taskDefinitionArn = taskDefinition(ecs, null);
        SqsTestQueue deadLetters = deadLetterQueue();
        target("ecs", clusterArn, role("other-cluster", TRUSTS_EVENTBRIDGE, allowRunTaskOn(clusterArn + "-other")),
                deadLetters.arn(), target -> target.ecsParameters(EcsParameters.builder()
                        .taskDefinitionArn(taskDefinitionArn).taskCount(1).build()));

        send();

        assertRefused(deadLetters);
        assertEquals(0, ecs.listTasks(request -> request.cluster(clusterArn)).taskArns().size());
    }

    @Test
    void aBatchTargetSubmitsNoJobWhenItsRoleMayNotSubmitJobs() {
        BatchClient batch = client(BatchClient.builder());
        String environmentArn = batch.createComputeEnvironment(request -> request
                .computeEnvironmentName("env-" + suffix).type(CEType.MANAGED)).computeEnvironmentArn();
        String queueArn = batch.createJobQueue(request -> request.jobQueueName("queue-" + suffix).priority(1)
                .computeEnvironmentOrder(order -> order.order(1).computeEnvironment(environmentArn))).jobQueueArn();
        String definitionArn = batch.registerJobDefinition(request -> request.jobDefinitionName("job-" + suffix)
                .type(JobDefinitionType.CONTAINER)
                .containerProperties(container -> container.image("public.ecr.aws/example/job:latest")))
                .jobDefinitionArn();
        SqsTestQueue deadLetters = deadLetterQueue();
        target("batch", queueArn, role("submit-denied", TRUSTS_EVENTBRIDGE, allow("batch:DescribeJobs", "*")),
                deadLetters.arn(), target -> target.batchParameters(BatchParameters.builder()
                        .jobDefinition(definitionArn).jobName("job-" + suffix).build()));

        send();

        assertEquals(0, batch.listJobs(request -> request.jobQueue(queueArn)).jobSummaryList().size());
        assertRefused(deadLetters);
    }

    private void assertRefused(SqsTestQueue deadLetters) {
        List<Message> dead = deadLetters.receive();
        assertEquals(1, dead.size());
        assertEquals("NO_PERMISSIONS", dead.getFirst().getMessageAttributes().get("ERROR_CODE").getStringValue());
        assertTrue(dead.getFirst().getBody().contains("role." + suffix), dead.getFirst().getBody());
    }

    private void send() {
        PutEventsResponse put = events.putEvents(request -> request.entries(entry -> entry
                .source("role." + suffix).detailType("delivered").detail("{}")));
        assertEquals(0, put.failedEntryCount());
    }

    private void target(String arn, String roleArn, String deadLetterArn) {
        target("target", arn, roleArn, deadLetterArn, null);
    }

    private void target(String id, String arn, String roleArn, String deadLetterArn,
                        Consumer<Target.Builder> parameters) {
        Target.Builder target = Target.builder().id(id).arn(arn).roleArn(roleArn);
        if (deadLetterArn != null) {
            target.deadLetterConfig(DeadLetterConfig.builder().arn(deadLetterArn).build());
        }
        if (parameters != null) {
            parameters.accept(target);
        }
        events.putTargets(request -> request.rule(ruleName).targets(target.build()));
        cleanup.register(() -> events.removeTargets(request -> request.rule(ruleName).ids(id)));
    }

    private String role(String name, String trustPolicy, String policy) {
        return EnforcementFixtures.createRole(cleanup, endpoint.getPort(), ACCOUNT, "/", name + "-" + suffix,
                trustPolicy, policy);
    }

    private static String allow(String action, String resource) {
        return """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"%s","Resource":"%s"}]}"""
                .formatted(action, resource);
    }

    /** {@code ecs:RunTask} on any task definition, for a request whose {@code ecs:cluster} is {@code clusterArn}. */
    private static String allowRunTaskOn(String clusterArn) {
        return """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"ecs:RunTask","Resource":"*",
                 "Condition":{"ArnEquals":{"ecs:cluster":"%s"}}}]}""".formatted(clusterArn);
    }

    private String grantEventBridge(String action, String resource) {
        return """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},
                 "Action":"%s","Resource":"%s"}]}""".formatted(action, resource);
    }

    private SqsTestQueue deadLetterQueue() {
        SqsTestQueue queue = queue("dead-letters-");
        queue.setPolicy(grantEventBridge("sqs:SendMessage", queue.arn()));
        return queue;
    }

    private SqsTestQueue queue(String prefix) {
        SqsTestQueue queue = SqsTestQueue.create(sqsService, ACCOUNT, REGION, prefix);
        cleanup.register(queue::delete);
        return queue;
    }

    private String stream(KinesisClient kinesis, String prefix) {
        String name = prefix + suffix;
        kinesis.createStream(request -> request.streamName(name).shardCount(1));
        cleanup.register(() -> kinesis.deleteStream(request -> request.streamName(name)));
        return kinesis.describeStream(request -> request.streamName(name)).streamDescription().streamARN();
    }

    private static List<Record> records(KinesisClient kinesis, String streamArn) {
        String shardId = kinesis.listShards(request -> request.streamARN(streamArn)).shards().getFirst().shardId();
        String iterator = kinesis.getShardIterator(request -> request.streamARN(streamArn).shardId(shardId)
                .shardIteratorType(ShardIteratorType.TRIM_HORIZON)).shardIterator();
        return kinesis.getRecords(request -> request.streamARN(streamArn).shardIterator(iterator)).records();
    }

    private String cluster(EcsClient ecs) {
        String name = "cluster-" + suffix;
        String arn = ecs.createCluster(request -> request.clusterName(name)).cluster().clusterArn();
        cleanup.register(() -> ecs.deleteCluster(request -> request.cluster(name)));
        return arn;
    }

    private String taskDefinition(EcsClient ecs, String taskRoleArn) {
        String arn = ecs.registerTaskDefinition(request -> request.family("family-" + suffix).taskRoleArn(taskRoleArn)
                .containerDefinitions(container -> container.name("app").image("nginx:latest").cpu(256)
                        .memory(512).essential(true))).taskDefinition().taskDefinitionArn();
        cleanup.register(() -> ecs.deregisterTaskDefinition(request -> request.taskDefinition(arn)));
        return arn;
    }

    private <B extends AwsClientBuilder<B, C> & AwsSyncClientBuilder<B, C>, C extends SdkAutoCloseable> C client(
            B builder) {
        C client = AwsTestClients.create(builder, ACCOUNT, Region.US_EAST_1, endpoint);
        cleanup.register(client::close);
        return client;
    }
}
