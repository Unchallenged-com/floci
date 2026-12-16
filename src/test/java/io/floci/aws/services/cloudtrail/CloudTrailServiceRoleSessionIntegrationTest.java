package io.floci.aws.services.cloudtrail;

import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.awaitility.Awaitility.await;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;

/**
 * A call an EventBridge rule or a Step Functions execution makes is recorded as the call of the role session the
 * service makes it with, invoked by the service: {@code invokedBy} is "the name of the AWS service that made the
 * request [...] This includes requests made by [...] service roles used by an AWS service", which is also its
 * {@code sourceIPAddress} ("For services in AWS, only the DNS name is displayed") and its {@code userAgent}, and the
 * record has no {@code tlsDetails} (CloudTrail userIdentity and record contents references). As 2026 records of a
 * rule's {@code RunTask} and of an execution's calls write them: the role's session with its key and its
 * {@code sessionContext}, a rule target's session named by 32 hexadecimal digits, the same name for each of the
 * target's deliveries and opened anew for each, a Standard execution's by 32 letters and an Express execution's
 * {@code step-functions-express-} and 8 hexadecimal digits, each the same for every call of the execution.
 */
@QuarkusTest
class CloudTrailServiceRoleSessionIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String EVENTS = "events.amazonaws.com";
    private static final String STATES = "states.amazonaws.com";
    private static final String SCHEDULER = "scheduler.amazonaws.com";
    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();

    @TestHTTPResource("/")
    static URI baseUri;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void aRuleRunTaskIsRecordedAsTheTargetRoleSessionInvokedByEventBridge() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String role = "eb-ecs-" + suffix;
        String roleArn = role(account, role, EVENTS);
        String clusterArn = cluster(account, "eb-ecs-" + suffix);
        String otherClusterArn = cluster(account, "eb-ecs-other-" + suffix);
        String taskDefinitionArn = taskDefinition(account, "eb-ecs-" + suffix);
        String rule = "eb-ecs-" + suffix;
        events(account, "PutRule", """
                {"Name":"%s","EventPattern":"{\\"source\\":[\\"local.invoked\\"]}"}""".formatted(rule));
        events(account, "PutTargets", """
                {"Rule":"%s","Targets":[{"Id":"ecs","Arn":"%s","RoleArn":"%s",
                  "EcsParameters":{"TaskDefinitionArn":"%s","TaskCount":1}},
                  {"Id":"other","Arn":"%s","RoleArn":"%s",
                  "EcsParameters":{"TaskDefinitionArn":"%s","TaskCount":1}}]}"""
                .formatted(rule, clusterArn, roleArn, taskDefinitionArn,
                        otherClusterArn, roleArn, taskDefinitionArn));

        events(account, "PutEvents", "{\"Entries\":[{\"Source\":\"local.invoked\",\"DetailType\":\"t\",\"Detail\":\"{}\"}]}");
        events(account, "PutEvents", "{\"Entries\":[{\"Source\":\"local.invoked\",\"DetailType\":\"t\",\"Detail\":\"{}\"}]}");

        List<JsonNode> runs = runTasks(account, 4);
        Map<String, List<String>> sessions = new HashMap<>();
        Map<String, List<String>> keys = new HashMap<>();
        for (JsonNode run : runs) {
            String cluster = run.path("requestParameters").path("cluster").asString();
            sessions.computeIfAbsent(cluster, c -> new ArrayList<>())
                    .add(assertInvoked(run, account, role, roleArn, EVENTS, "[0-9a-f]{32}"));
            keys.computeIfAbsent(cluster, c -> new ArrayList<>())
                    .add(run.path("userIdentity").path("accessKeyId").asString());
            assertThat(run.path("requestParameters").path("taskDefinition").asString(), equalTo(taskDefinitionArn));
            assertThat(run.path("requestParameters").path("count").asInt(), equalTo(1));
            assertThat(run.path("responseElements").path("tasks").get(0).path("clusterArn").asString(),
                    equalTo(cluster));
        }
        assertThat(sessions.keySet(), containsInAnyOrder(clusterArn, otherClusterArn));
        // One session name for each target, the same for each of its deliveries, with new credentials each time.
        for (String cluster : List.of(clusterArn, otherClusterArn)) {
            assertThat(sessions.get(cluster), hasSize(2));
            assertThat(sessions.get(cluster).get(1), equalTo(sessions.get(cluster).get(0)));
            assertThat(keys.get(cluster).get(1), not(equalTo(keys.get(cluster).get(0))));
        }
        assertThat(sessions.get(otherClusterArn).get(0), not(equalTo(sessions.get(clusterArn).get(0))));
    }

    /**
     * Each delivery's session is opened by an {@code AssumeRole} EventBridge makes in its own name, recorded as 2026
     * records of a rule's deliveries write it: {@code userIdentity} the service alone, which is also the
     * {@code sourceIPAddress} and {@code userAgent}, the role, the target's session name and {@code durationSeconds}
     * 3600 as {@code requestParameters}, the session's credentials, expiring an hour later, as
     * {@code responseElements}, the role as {@code resources}, an {@code ExtendedRequestId} alone as
     * {@code additionalEventData}, and a {@code sharedEventID}.
     */
    @Test
    void aRuleDeliveryRecordsTheAssumeRoleThatOpensItsSession() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String role = "eb-assume-" + suffix;
        String roleArn = role(account, role, EVENTS);
        String clusterArn = cluster(account, "eb-assume-" + suffix);
        String taskDefinitionArn = taskDefinition(account, "eb-assume-" + suffix);
        String rule = "eb-assume-" + suffix;
        events(account, "PutRule", """
                {"Name":"%s","EventPattern":"{\\"source\\":[\\"local.assume\\"]}"}""".formatted(rule));
        events(account, "PutTargets", """
                {"Rule":"%s","Targets":[{"Id":"ecs","Arn":"%s","RoleArn":"%s",
                  "EcsParameters":{"TaskDefinitionArn":"%s","TaskCount":1}}]}"""
                .formatted(rule, clusterArn, roleArn, taskDefinitionArn));

        events(account, "PutEvents", "{\"Entries\":[{\"Source\":\"local.assume\",\"DetailType\":\"t\",\"Detail\":\"{}\"}]}");
        events(account, "PutEvents", "{\"Entries\":[{\"Source\":\"local.assume\",\"DetailType\":\"t\",\"Detail\":\"{}\"}]}");

        List<JsonNode> runs = runTasks(account, 2);
        List<JsonNode> assumptions = records(account, "AssumeRole", 2);
        for (int i = 0; i < 2; i++) {
            JsonNode record = assumptions.get(i);
            JsonNode run = runs.get(i);
            JsonNode caller = run.path("userIdentity");
            String session = caller.path("arn").asString().substring(caller.path("arn").asString().lastIndexOf('/') + 1);
            assertThat(record.toString(), record.path("eventVersion").asString(), equalTo("1.11"));
            assertThat(record.path("userIdentity"), equalTo(MAPPER.readTree(
                    "{\"type\":\"AWSService\",\"invokedBy\":\"" + EVENTS + "\"}")));
            assertThat(record.path("eventSource").asString(), equalTo("sts.amazonaws.com"));
            assertThat(record.path("awsRegion").asString(), equalTo(REGION));
            assertThat(record.path("sourceIPAddress").asString(), equalTo(EVENTS));
            assertThat(record.path("userAgent").asString(), equalTo(EVENTS));
            assertThat(record.path("requestParameters"), equalTo(MAPPER.readTree(
                    "{\"roleArn\":\"" + roleArn + "\",\"roleSessionName\":\"" + session
                            + "\",\"durationSeconds\":3600}")));
            JsonNode response = record.path("responseElements");
            JsonNode credentials = response.path("credentials");
            assertThat(credentials.path("accessKeyId").asString(), equalTo(caller.path("accessKeyId").asString()));
            assertThat(credentials.path("sessionToken").asString(), matchesPattern("\\S+"));
            assertThat(credentials.has("secretAccessKey"), equalTo(false));
            long lifetime = Duration.between(Instant.parse(record.path("eventTime").asString()),
                    Instant.parse(credentials.path("expiration").asString())).toSeconds();
            assertThat(lifetime >= 3599 && lifetime <= 3601, equalTo(true));
            assertThat(response.path("assumedRoleUser").path("assumedRoleId").asString(),
                    equalTo(caller.path("principalId").asString()));
            assertThat(response.path("assumedRoleUser").path("arn").asString(), equalTo(caller.path("arn").asString()));
            assertThat(response.path("sessionTokenSize").isInt(), equalTo(true));
            assertThat(response.path("sessionTokenUtilization").asInt(),
                    equalTo(response.path("sessionTokenSize").asInt() * 100 / 4096));
            assertThat(response.path("packedPolicySize").asInt(),
                    equalTo(response.path("sessionTokenUtilization").asInt()));
            JsonNode additional = record.path("additionalEventData");
            assertThat(additional.size(), equalTo(1));
            assertThat(new String(Base64.getDecoder().decode(additional.path("ExtendedRequestId").asString()),
                    StandardCharsets.UTF_8), matchesPattern("1:" + REGION + ":S:\\d+:R:[A-Za-z0-9]{8}"));
            assertThat(record.path("readOnly").asBoolean(false), equalTo(true));
            assertThat(record.path("resources"), equalTo(MAPPER.readTree("[{\"accountId\":\"" + account
                    + "\",\"type\":\"AWS::IAM::Role\",\"ARN\":\"" + roleArn + "\"}]")));
            assertThat(record.path("eventType").asString(), equalTo("AwsApiCall"));
            assertThat(record.path("managementEvent").asBoolean(), equalTo(true));
            assertThat(record.path("eventCategory").asString(), equalTo("Management"));
            assertThat(record.path("recipientAccountId").asString(), equalTo(account));
            assertThat(record.path("sharedEventID").asString(), matchesPattern("[0-9a-f-]{36}"));
            assertThat(record.path("requestID").asString(), not(equalTo("")));
            assertThat(record.has("tlsDetails"), equalTo(false));
            assertThat(record.has("errorCode"), equalTo(false));
        }
        // One session name for the target, a new AssumeRole and new credentials for each delivery.
        assertThat(assumptions.get(1).path("requestParameters").path("roleSessionName"),
                equalTo(assumptions.get(0).path("requestParameters").path("roleSessionName")));
        assertThat(assumptions.get(1).path("responseElements").path("credentials").path("accessKeyId"),
                not(equalTo(assumptions.get(0).path("responseElements").path("credentials").path("accessKeyId"))));
        assertThat(assumptions.get(1).path("sharedEventID"), not(equalTo(assumptions.get(0).path("sharedEventID"))));
    }

    /**
     * A schedule's target call is the call of a session of the schedule's role, as 2026 records of a schedule's
     * {@code SendMessage} write it: the role's session with its key, named by 32 hexadecimal digits, one name for each
     * role whatever the schedule, with no {@code invokedBy}, and the source address, user agent and
     * {@code tlsDetails} of a client of the target's Regional endpoint. Each session is opened by an
     * {@code AssumeRole} Scheduler makes in its own name, recorded as those records write it, without
     * {@code durationSeconds}; creating a schedule records none.
     */
    @Test
    void aScheduleRunTaskIsRecordedAsTheScheduleRoleSessionOpenedByAnAssumeRole() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String role = "sch-ecs-" + suffix;
        String roleArn = role(account, role, SCHEDULER);
        String clusterArn = cluster(account, "sch-ecs-" + suffix);
        String otherClusterArn = cluster(account, "sch-ecs-other-" + suffix);
        String taskDefinitionArn = taskDefinition(account, "sch-ecs-" + suffix);
        String now = atExpression(Instant.now());
        schedule(account, "sch-ecs-" + suffix, now, clusterArn, roleArn, taskDefinitionArn);
        schedule(account, "sch-ecs-other-" + suffix, now, otherClusterArn, roleArn, taskDefinitionArn);
        String tomorrow = atExpression(Instant.now().plus(Duration.ofDays(1)));
        schedule(account, "sch-ecs-later-" + suffix, tomorrow, clusterArn, roleArn, taskDefinitionArn);

        await().atMost(Duration.ofSeconds(40)).until(() -> count(account, "RunTask") == 2);
        List<JsonNode> runs = runTasks(account, 2);
        List<JsonNode> assumptions = records(account, "AssumeRole", 2);
        List<String> clusters = new ArrayList<>();
        for (JsonNode run : runs) {
            clusters.add(run.path("requestParameters").path("cluster").asString());
            assertThat(run.path("readOnly").asBoolean(true), equalTo(false));
            assertSessionCall(run, account, role, roleArn, "ecs." + REGION + ".amazonaws.com");
            assertThat(run.path("requestParameters").path("taskDefinition").asString(), equalTo(taskDefinitionArn));
            assertThat(run.path("responseElements").path("tasks").get(0).path("clusterArn").asString(),
                    equalTo(run.path("requestParameters").path("cluster").asString()));
        }
        assertThat(clusters, containsInAnyOrder(clusterArn, otherClusterArn));
        // One session name for the role, whatever the schedule, with new credentials for each delivery.
        assertThat(sessionName(runs.get(1)), equalTo(sessionName(runs.get(0))));
        assertThat(sessionName(runs.get(0)), matchesPattern("[0-9a-f]{32}"));
        assertThat(runs.get(1).path("userIdentity").path("accessKeyId"),
                not(equalTo(runs.get(0).path("userIdentity").path("accessKeyId"))));

        for (int i = 0; i < 2; i++) {
            JsonNode record = assumptions.get(i);
            JsonNode caller = runs.stream().filter(run -> run.path("userIdentity").path("accessKeyId").equals(
                    record.path("responseElements").path("credentials").path("accessKeyId")))
                    .findFirst().orElseThrow().path("userIdentity");
            assertThat(record.path("userIdentity"), equalTo(MAPPER.readTree(
                    "{\"type\":\"AWSService\",\"invokedBy\":\"" + SCHEDULER + "\"}")));
            assertThat(record.path("eventSource").asString(), equalTo("sts.amazonaws.com"));
            assertThat(record.path("sourceIPAddress").asString(), equalTo(SCHEDULER));
            assertThat(record.path("userAgent").asString(), equalTo(SCHEDULER));
            assertThat(record.path("requestParameters"), equalTo(MAPPER.readTree(
                    "{\"roleArn\":\"" + roleArn + "\",\"roleSessionName\":\"" + sessionName(runs.get(0)) + "\"}")));
            JsonNode credentials = record.path("responseElements").path("credentials");
            long lifetime = Duration.between(Instant.parse(record.path("eventTime").asString()),
                    Instant.parse(credentials.path("expiration").asString())).toSeconds();
            assertThat(lifetime >= 3599 && lifetime <= 3601, equalTo(true));
            assertThat(record.path("responseElements").path("assumedRoleUser").path("arn").asString(),
                    equalTo(caller.path("arn").asString()));
            assertThat(record.path("resources"), equalTo(MAPPER.readTree("[{\"accountId\":\"" + account
                    + "\",\"type\":\"AWS::IAM::Role\",\"ARN\":\"" + roleArn + "\"}]")));
            assertThat(record.path("readOnly").asBoolean(false), equalTo(true));
            assertThat(record.path("sharedEventID").asString(), matchesPattern("[0-9a-f-]{36}"));
            assertThat(record.has("tlsDetails"), equalTo(false));
        }
    }

    /**
     * Scheduler assumes a schedule's role for every delivery, whatever its target: "An execution role is an IAM role
     * that EventBridge Scheduler assumes in order to interact with other AWS services on your behalf" (Scheduler
     * User Guide). A target whose call no recorder writes, such as a Step Functions or an event bus target, still
     * records the {@code AssumeRole} of its session, as for an SQS or ECS target.
     */
    @Test
    void aScheduleToAnotherTargetRecordsTheAssumeRoleOfTheScheduleRoleSession() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String role = "sch-other-" + suffix;
        String roleArn = role(account, role, SCHEDULER);
        String machine = stateMachine(account, "sch-other-" + suffix, "STANDARD",
                role(account, "sch-other-sfn-" + suffix, STATES), """
                        {"StartAt":"Done","States":{"Done":{"Type":"Pass","End":true}}}""");
        String bus = "arn:aws:events:" + REGION + ":" + account + ":event-bus/default";
        String now = atExpression(Instant.now());
        scheduleTarget(account, "sch-sfn-" + suffix, now, MAPPER.createObjectNode().put("Arn", machine)
                .put("RoleArn", roleArn).put("Input", "{}"));
        ObjectNode busTarget = MAPPER.createObjectNode().put("Arn", bus).put("RoleArn", roleArn).put("Input", "{}");
        busTarget.putObject("EventBridgeParameters").put("Source", "local.schedule").put("DetailType", "Tick");
        scheduleTarget(account, "sch-bus-" + suffix, now, busTarget);

        await().atMost(Duration.ofSeconds(40)).until(() -> count(account, "AssumeRole") == 2
                && sfn(account, "ListExecutions", "{\"stateMachineArn\":\"" + machine + "\"}")
                        .jsonPath().getList("executions").size() == 1);
        List<JsonNode> assumptions = records(account, "AssumeRole", 2);
        for (JsonNode record : assumptions) {
            assertThat(record.path("userIdentity"), equalTo(MAPPER.readTree(
                    "{\"type\":\"AWSService\",\"invokedBy\":\"" + SCHEDULER + "\"}")));
            assertThat(record.path("requestParameters").path("roleArn").asString(), equalTo(roleArn));
            assertThat(record.path("requestParameters").path("roleSessionName").asString(),
                    matchesPattern("[0-9a-f]{32}"));
            assertThat(record.path("requestParameters").has("durationSeconds"), equalTo(false));
        }
        // One session name for the role, whatever the target, with new credentials for each delivery.
        assertThat(assumptions.get(1).path("requestParameters").path("roleSessionName"),
                equalTo(assumptions.get(0).path("requestParameters").path("roleSessionName")));
        assertThat(assumptions.get(1).path("responseElements").path("credentials").path("accessKeyId"),
                not(equalTo(assumptions.get(0).path("responseElements").path("credentials").path("accessKeyId"))));
    }

    /**
     * The universal target {@code arn:aws:scheduler:::aws-sdk:ecs:runTask} calls RunTask with "the request
     * parameters that EventBridge Scheduler sends to the target API" its {@code Input} gives, named as the
     * universal target's examples name them ({@code "StateMachineArn"} for Step Functions' {@code stateMachineArn}).
     * The call is the schedule role session's, as a templated ECS target's is, opened by its {@code AssumeRole}, and
     * the task is the one RunTask starts with that request: its {@code startedBy} the one the request names.
     */
    @Test
    void aScheduleUniversalRunTaskIsRecordedAsTheScheduleRoleSession() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String role = "sch-sdk-ecs-" + suffix;
        String roleArn = role(account, role, SCHEDULER);
        String clusterArn = cluster(account, "sch-sdk-ecs-" + suffix);
        String taskDefinitionArn = taskDefinition(account, "sch-sdk-ecs-" + suffix);
        ObjectNode input = MAPPER.createObjectNode().put("Cluster", clusterArn).put("TaskDefinition", taskDefinitionArn)
                .put("Count", 1).put("StartedBy", "nightly-" + suffix);
        scheduleTarget(account, "sch-sdk-ecs-" + suffix, atExpression(Instant.now()), MAPPER.createObjectNode()
                .put("Arn", "arn:aws:scheduler:::aws-sdk:ecs:runTask").put("RoleArn", roleArn)
                .put("Input", input.toString()));

        await().atMost(Duration.ofSeconds(40)).until(() -> count(account, "RunTask") == 1);
        JsonNode run = runTasks(account, 1).getFirst();
        assertThat(run.path("readOnly").asBoolean(true), equalTo(false));
        assertSessionCall(run, account, role, roleArn, "ecs." + REGION + ".amazonaws.com");
        JsonNode request = run.path("requestParameters");
        assertThat(request.path("cluster").asString(), equalTo(clusterArn));
        assertThat(request.path("taskDefinition").asString(), equalTo(taskDefinitionArn));
        assertThat(request.path("count").asInt(), equalTo(1));
        assertThat(request.path("startedBy").asString(), equalTo("nightly-" + suffix));
        JsonNode assumption = records(account, "AssumeRole", 1).getFirst();
        assertThat(assumption.path("userIdentity"), equalTo(MAPPER.readTree(
                "{\"type\":\"AWSService\",\"invokedBy\":\"" + SCHEDULER + "\"}")));
        assertThat(assumption.path("requestParameters"), equalTo(MAPPER.readTree(
                "{\"roleArn\":\"" + roleArn + "\",\"roleSessionName\":\"" + sessionName(run) + "\"}")));

        String taskArn = run.path("responseElements").path("tasks").get(0).path("taskArn").asString();
        JsonNode task = MAPPER.readTree(ecs(account, "DescribeTasks",
                "{\"cluster\":\"" + clusterArn + "\",\"tasks\":[\"" + taskArn + "\"]}").asString())
                .path("tasks").get(0);
        assertThat(task.path("startedBy").asString(), equalTo("nightly-" + suffix));
        assertThat(task.path("taskDefinitionArn").asString(), equalTo(taskDefinitionArn));
    }

    /**
     * A RunTask ECS refuses fails the delivery: the session's call is recorded with ECS's error, and the schedule's
     * dead-letter queue gets the request, as for any target call that fails.
     */
    @Test
    void aScheduleUniversalRunTaskEcsRefusesIsRecordedAndDeadLettered() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String role = "sch-sdk-ecs-fail-" + suffix;
        String roleArn = role(account, role, SCHEDULER);
        String taskDefinitionArn = taskDefinition(account, "sch-sdk-ecs-fail-" + suffix);
        String missingCluster = "arn:aws:ecs:" + REGION + ":" + account + ":cluster/missing-" + suffix;
        String queueUrl = call(account, "sqs", "application/x-amz-json-1.0", "AmazonSQS.CreateQueue",
                "{\"QueueName\":\"sch-sdk-ecs-dlq-" + suffix + "\"}").jsonPath().getString("QueueUrl");
        String queueArn = "arn:aws:sqs:" + REGION + ":" + account + ":sch-sdk-ecs-dlq-" + suffix;
        String input = MAPPER.createObjectNode().put("Cluster", missingCluster)
                .put("TaskDefinition", taskDefinitionArn).toString();
        ObjectNode target = MAPPER.createObjectNode().put("Arn", "arn:aws:scheduler:::aws-sdk:ecs:runTask")
                .put("RoleArn", roleArn).put("Input", input);
        target.putObject("RetryPolicy").put("MaximumRetryAttempts", 0);
        target.putObject("DeadLetterConfig").put("Arn", queueArn);
        scheduleTarget(account, "sch-sdk-ecs-fail-" + suffix, atExpression(Instant.now()), target);

        await().atMost(Duration.ofSeconds(40)).until(() -> count(account, "RunTask") == 1);
        JsonNode run = runTasks(account, 1).getFirst();
        assertThat(run.path("userIdentity").path("sessionContext").path("sessionIssuer").path("arn").asString(),
                equalTo(roleArn));
        assertThat(run.path("errorCode").asString(), equalTo("ClusterNotFoundException"));
        assertThat(run.path("requestParameters").path("cluster").asString(), equalTo(missingCluster));

        List<String> bodies = new ArrayList<>();
        await().atMost(Duration.ofSeconds(20)).until(() -> {
            List<String> received = call(account, "sqs", "application/x-amz-json-1.0", "AmazonSQS.ReceiveMessage",
                    "{\"QueueUrl\":\"" + queueUrl + "\",\"MaxNumberOfMessages\":10}")
                    .jsonPath().getList("Messages.Body", String.class);
            if (received != null) {
                bodies.addAll(received);
            }
            return !bodies.isEmpty();
        });
        assertThat(bodies, hasSize(1));
        assertThat(MAPPER.readTree(bodies.getFirst()), equalTo(MAPPER.readTree(input)));
    }

    @Test
    void aStandardExecutionRunTaskIsRecordedAsTheExecutionRoleSessionInvokedByStepFunctions() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String role = "sfn-ecs-" + suffix;
        String roleArn = role(account, role, STATES);
        String clusterArn = cluster(account, "sfn-ecs-" + suffix);
        String taskDefinitionArn = taskDefinition(account, "sfn-ecs-" + suffix);
        String machine = stateMachine(account, "sfn-ecs-" + suffix, "STANDARD", roleArn,
                twoRunTasks(clusterArn, taskDefinitionArn));

        String execution = sfn(account, "StartExecution", "{\"stateMachineArn\":\"" + machine + "\",\"input\":\"{}\"}")
                .jsonPath().getString("executionArn");
        await().atMost(Duration.ofSeconds(20)).until(() -> "SUCCEEDED".equals(
                sfn(account, "DescribeExecution", "{\"executionArn\":\"" + execution + "\"}")
                        .jsonPath().getString("status")));

        List<JsonNode> runs = runTasks(account, 2);
        String first = assertInvoked(runs.get(0), account, role, roleArn, STATES, "[A-Za-z]{32}");
        String second = assertInvoked(runs.get(1), account, role, roleArn, STATES, "[A-Za-z]{32}");
        assertThat(second, equalTo(first));
        assertThat(runs.get(0).path("requestParameters").path("cluster").asString(), equalTo(clusterArn));
        assertThat(runs.get(0).path("requestParameters").path("taskDefinition").asString(),
                equalTo(taskDefinitionArn));
    }

    @Test
    void anExpressExecutionRunTaskIsRecordedAsTheExecutionRoleSessionInvokedByStepFunctions() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String role = "sfn-express-" + suffix;
        String roleArn = role(account, role, STATES);
        String clusterArn = cluster(account, "sfn-express-" + suffix);
        String taskDefinitionArn = taskDefinition(account, "sfn-express-" + suffix);
        String machine = stateMachine(account, "sfn-express-" + suffix, "EXPRESS", roleArn,
                twoRunTasks(clusterArn, taskDefinitionArn));

        assertThat(sfn(account, "StartSyncExecution", "{\"stateMachineArn\":\"" + machine + "\",\"input\":\"{}\"}")
                .jsonPath().getString("status"), equalTo("SUCCEEDED"));

        List<JsonNode> runs = runTasks(account, 2);
        String first = assertInvoked(runs.get(0), account, role, roleArn, STATES,
                "step-functions-express-[0-9a-f]{8}");
        assertThat(assertInvoked(runs.get(1), account, role, roleArn, STATES,
                "step-functions-express-[0-9a-f]{8}"), equalTo(first));
    }

    @Test
    void anExecutionSdkCallIsRecordedAsTheExecutionRoleSessionInvokedByStepFunctions() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String role = "sfn-sdk-" + suffix;
        String roleArn = role(account, role, STATES);
        String secret = "sfn-sdk-" + suffix;
        call(account, "secretsmanager", "application/x-amz-json-1.1", "secretsmanager.CreateSecret",
                "{\"Name\":\"" + secret + "\",\"SecretString\":\"s\"}");
        String machine = stateMachine(account, "sfn-sdk-" + suffix, "STANDARD", roleArn, """
                {"StartAt":"Describe","States":{"Describe":{"Type":"Task",
                  "Resource":"arn:aws:states:::aws-sdk:secretsmanager:describeSecret",
                  "Parameters":{"SecretId":"%s"},"End":true}}}""".formatted(secret));

        String execution = sfn(account, "StartExecution", "{\"stateMachineArn\":\"" + machine + "\",\"input\":\"{}\"}")
                .jsonPath().getString("executionArn");
        await().atMost(Duration.ofSeconds(20)).until(() -> "SUCCEEDED".equals(
                sfn(account, "DescribeExecution", "{\"executionArn\":\"" + execution + "\"}")
                        .jsonPath().getString("status")));

        List<JsonNode> described = records(account, "DescribeSecret", 1);
        JsonNode record = described.getFirst();
        assertThat(record.path("readOnly").asBoolean(), equalTo(true));
        assertThat(record.path("requestParameters").path("secretId").asString(), equalTo(secret));
        assertInvokedIdentity(record, account, role, roleArn, STATES, "[A-Za-z]{32}");
    }

    @Test
    void anExecutionEcsSdkCallIsRecordedAsTheExecutionRoleSessionInvokedByStepFunctions() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String role = "sfn-sdk-ecs-" + suffix;
        String roleArn = role(account, role, STATES);
        String clusterArn = cluster(account, "sfn-sdk-ecs-" + suffix);
        String machine = stateMachine(account, "sfn-sdk-ecs-" + suffix, "STANDARD", roleArn, """
                {"StartAt":"List","States":{"List":{"Type":"Task",
                  "Resource":"arn:aws:states:::aws-sdk:ecs:listServices",
                  "Parameters":{"Cluster":"%s"},"End":true}}}""".formatted(clusterArn));

        String execution = sfn(account, "StartExecution", "{\"stateMachineArn\":\"" + machine + "\",\"input\":\"{}\"}")
                .jsonPath().getString("executionArn");
        await().atMost(Duration.ofSeconds(20)).until(() -> "SUCCEEDED".equals(
                sfn(account, "DescribeExecution", "{\"executionArn\":\"" + execution + "\"}")
                        .jsonPath().getString("status")));

        JsonNode record = records(account, "ListServices", 1).getFirst();
        assertThat(record.path("readOnly").asBoolean(), equalTo(true));
        assertThat(record.path("eventSource").asString(), equalTo("ecs.amazonaws.com"));
        assertThat(record.path("requestParameters").path("cluster").asString(), equalTo(clusterArn));
        assertInvokedIdentity(record, account, role, roleArn, STATES, "[A-Za-z]{32}");
    }

    /** An {@code aws-sdk:ecs:runTask} task's RunTask is the execution role session's, as the optimized one's is. */
    @Test
    void anExecutionEcsSdkRunTaskIsRecordedAsTheExecutionRoleSessionInvokedByStepFunctions() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String role = "sfn-sdk-run-" + suffix;
        String roleArn = role(account, role, STATES);
        String clusterArn = cluster(account, "sfn-sdk-run-" + suffix);
        String taskDefinitionArn = taskDefinition(account, "sfn-sdk-run-" + suffix);
        String machine = stateMachine(account, "sfn-sdk-run-" + suffix, "STANDARD", roleArn, """
                {"StartAt":"Run","States":{"Run":{"Type":"Task","Resource":"arn:aws:states:::aws-sdk:ecs:runTask",
                  "Parameters":{"Cluster":"%s","TaskDefinition":"%s","StartedBy":"nightly"},"End":true}}}"""
                .formatted(clusterArn, taskDefinitionArn));

        String execution = sfn(account, "StartExecution", "{\"stateMachineArn\":\"" + machine + "\",\"input\":\"{}\"}")
                .jsonPath().getString("executionArn");
        await().atMost(Duration.ofSeconds(20)).until(() -> "SUCCEEDED".equals(
                sfn(account, "DescribeExecution", "{\"executionArn\":\"" + execution + "\"}")
                        .jsonPath().getString("status")));

        JsonNode run = records(account, "RunTask", 1).getFirst();
        assertInvoked(run, account, role, roleArn, STATES, "[A-Za-z]{32}");
        assertThat(run.path("eventSource").asString(), equalTo("ecs.amazonaws.com"));
        assertThat(run.path("requestParameters").path("cluster").asString(), equalTo(clusterArn));
        assertThat(run.path("requestParameters").path("taskDefinition").asString(), equalTo(taskDefinitionArn));
        assertThat(run.path("requestParameters").path("startedBy").asString(), equalTo("nightly"));
        assertThat(run.path("responseElements").path("tasks").get(0).path("clusterArn").asString(),
                equalTo(clusterArn));
    }

    @Test
    void aSyncRunTaskTheExecutionAbortsIsStoppedAsTheExecutionRoleSessionInvokedByStepFunctions() throws Exception {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String role = "sfn-sync-" + suffix;
        String roleArn = role(account, role, STATES);
        String clusterArn = cluster(account, "sfn-sync-" + suffix);
        String taskDefinitionArn = taskDefinition(account, "sfn-sync-" + suffix);
        String machine = stateMachine(account, "sfn-sync-" + suffix, "STANDARD", roleArn, """
                {"StartAt":"Run","States":{"Run":{"Type":"Task","Resource":"arn:aws:states:::ecs:runTask.sync",
                  "Parameters":{"Cluster":"%s","TaskDefinition":"%s"},"End":true}}}"""
                .formatted(clusterArn, taskDefinitionArn));

        String execution = sfn(account, "StartExecution", "{\"stateMachineArn\":\"" + machine + "\",\"input\":\"{}\"}")
                .jsonPath().getString("executionArn");
        // ECS runs in mock mode, so the task stays RUNNING and the .sync Task waits on it until the execution stops.
        await().atMost(Duration.ofSeconds(20)).until(() -> count(account, "RunTask") == 1);
        sfn(account, "StopExecution", "{\"executionArn\":\"" + execution + "\"}");
        await().atMost(Duration.ofSeconds(20)).until(() -> count(account, "StopTask") == 1);

        JsonNode run = records(account, "RunTask", 1).getFirst();
        String session = assertInvoked(run, account, role, roleArn, STATES, "[A-Za-z]{32}");
        String taskArn = run.path("responseElements").path("tasks").get(0).path("taskArn").asString();
        JsonNode stop = records(account, "StopTask", 1).getFirst();
        assertThat(assertInvoked(stop, account, role, roleArn, STATES, "[A-Za-z]{32}"), equalTo(session));
        assertThat(stop.path("requestParameters").path("cluster").asString(), equalTo(clusterArn));
        assertThat(stop.path("requestParameters").path("task").asString(), equalTo(taskArn));
        assertThat(stop.path("requestParameters").path("reason").asString(),
                equalTo("The Task state in AWS Step Functions execution [" + execution
                        + "] which was managing this resource was aborted"));
        assertThat(stop.path("responseElements").path("task").path("taskArn").asString(), equalTo(taskArn));
    }

    /**
     * Checks that {@code record} is a call of a session of {@code role}, invoked by {@code service}, and returns the
     * session's name.
     */
    private static String assertInvoked(JsonNode record, String account, String role, String roleArn, String service,
                                        String sessionName) {
        assertThat(record.path("readOnly").asBoolean(true), equalTo(false));
        return assertInvokedIdentity(record, account, role, roleArn, service, sessionName);
    }

    /** {@link #assertInvoked} for a call of any kind. */
    private static String assertInvokedIdentity(JsonNode record, String account, String role, String roleArn,
                                                String service, String sessionName) {
        JsonNode identity = record.path("userIdentity");
        assertThat(record.toString(), identity.path("type").asString(), equalTo("AssumedRole"));
        assertThat(identity.path("arn").asString(),
                matchesPattern("arn:aws:sts::" + account + ":assumed-role/" + role + "/" + sessionName));
        String session = identity.path("arn").asString().substring(identity.path("arn").asString().lastIndexOf('/') + 1);
        JsonNode issuer = identity.path("sessionContext").path("sessionIssuer");
        assertThat(issuer.path("type").asString(), equalTo("Role"));
        assertThat(issuer.path("principalId").asString(), startsWith("AROA"));
        assertThat(issuer.path("arn").asString(), equalTo(roleArn));
        assertThat(issuer.path("accountId").asString(), equalTo(account));
        assertThat(issuer.path("userName").asString(), equalTo(role));
        assertThat(identity.path("principalId").asString(), equalTo(issuer.path("principalId").asString() + ":" + session));
        assertThat(identity.path("accountId").asString(), equalTo(account));
        assertThat(identity.path("accessKeyId").asString(), matchesPattern("ASIA[A-Z0-9]{16}"));
        JsonNode attributes = identity.path("sessionContext").path("attributes");
        assertThat(attributes.path("mfaAuthenticated").asString(), equalTo("false"));
        Instant created = Instant.parse(attributes.path("creationDate").asString());
        assertThat(created.isAfter(Instant.parse(record.path("eventTime").asString())), equalTo(false));
        assertThat(identity.path("invokedBy").asString(), equalTo(service));
        assertThat(record.path("sourceIPAddress").asString(), equalTo(service));
        assertThat(record.path("userAgent").asString(), equalTo(service));
        assertThat(record.has("tlsDetails"), equalTo(false));
        assertThat(record.path("eventType").asString(), equalTo("AwsApiCall"));
        assertThat(record.path("recipientAccountId").asString(), equalTo(account));
        assertThat(record.has("errorCode"), equalTo(false));
        return session;
    }

    /**
     * Checks that {@code record} is a call of a session of {@code role} made as a client of {@code host}: no
     * {@code invokedBy}, Scheduler's default source address and its user agent, and {@code tlsDetails}.
     */
    private static void assertSessionCall(JsonNode record, String account, String role, String roleArn,
                                          String host) throws Exception {
        JsonNode identity = record.path("userIdentity");
        assertThat(record.toString(), identity.path("type").asString(), equalTo("AssumedRole"));
        assertThat(identity.path("arn").asString(),
                matchesPattern("arn:aws:sts::" + account + ":assumed-role/" + role + "/[0-9a-f]{32}"));
        assertThat(identity.path("accountId").asString(), equalTo(account));
        assertThat(identity.path("accessKeyId").asString(), matchesPattern("ASIA[A-Z0-9]{16}"));
        assertThat(identity.path("sessionContext").path("sessionIssuer").path("arn").asString(), equalTo(roleArn));
        assertThat(identity.path("principalId").asString(), equalTo(identity.path("sessionContext")
                .path("sessionIssuer").path("principalId").asString() + ":" + sessionName(record)));
        assertThat(identity.has("invokedBy"), equalTo(false));
        assertThat(record.path("sourceIPAddress").asString(), equalTo("192.0.2.10"));
        assertThat(record.path("userAgent").asString(),
                equalTo("AmazonEventBridgeScheduler aws-sdk-java/2.50.3"));
        assertThat(record.path("tlsDetails"), equalTo(MAPPER.readTree("""
                {"tlsVersion":"TLSv1.3","cipherSuite":"TLS_AES_128_GCM_SHA256","clientProvidedHostHeader":"%s"}"""
                .formatted(host))));
        assertThat(record.path("recipientAccountId").asString(), equalTo(account));
        assertThat(record.has("errorCode"), equalTo(false));
    }

    private static String sessionName(JsonNode record) {
        String arn = record.path("userIdentity").path("arn").asString();
        return arn.substring(arn.lastIndexOf('/') + 1);
    }

    /** The one-time expression that fires at {@code time}, to the second. */
    private static String atExpression(Instant time) {
        return "at(" + DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss").withZone(ZoneOffset.UTC).format(time)
                + ")";
    }

    /** Creates a schedule of {@code account} whose target runs {@code taskDefinitionArn} on {@code clusterArn}. */
    private void schedule(String account, String name, String expression, String clusterArn, String roleArn,
                          String taskDefinitionArn) {
        String body = """
                {"ScheduleExpression":"%s","FlexibleTimeWindow":{"Mode":"OFF"},
                 "Target":{"Arn":"%s","RoleArn":"%s","EcsParameters":{"TaskDefinitionArn":"%s","TaskCount":1}}}"""
                .formatted(expression, clusterArn, roleArn, taskDefinitionArn);
        given().port(baseUri.getPort()).header("Authorization", auth(account, REGION, "scheduler"))
                .contentType("application/json").body(body)
                .when().post("/schedules/" + name).then().statusCode(200);
        cleanup.register(() -> given().port(baseUri.getPort())
                .header("Authorization", auth(account, REGION, "scheduler"))
                .when().delete("/schedules/" + name));
    }

    /** Creates a schedule of {@code account} that fires at {@code expression} and calls {@code target}. */
    private void scheduleTarget(String account, String name, String expression, ObjectNode target) {
        ObjectNode body = MAPPER.createObjectNode().put("ScheduleExpression", expression);
        body.putObject("FlexibleTimeWindow").put("Mode", "OFF");
        body.set("Target", target);
        given().port(baseUri.getPort()).header("Authorization", auth(account, REGION, "scheduler"))
                .contentType("application/json").body(body.toString())
                .when().post("/schedules/" + name).then().statusCode(200);
        cleanup.register(() -> given().port(baseUri.getPort())
                .header("Authorization", auth(account, REGION, "scheduler"))
                .when().delete("/schedules/" + name));
    }

    /** The {@code count} RunTask records of {@code account}'s event history, oldest first. */
    private static List<JsonNode> runTasks(String account, int count) throws Exception {
        return records(account, "RunTask", count);
    }

    /** The {@code count} records of {@code eventName} in {@code account}'s event history, oldest first. */
    private static List<JsonNode> records(String account, String eventName, int count) throws Exception {
        List<String> history = CloudTrailRequests.invokeCloudTrail(auth(account, REGION, "cloudtrail"),
                "LookupEvents", "{\"LookupAttributes\":[{\"AttributeKey\":\"EventName\","
                        + "\"AttributeValue\":\"" + eventName + "\"}]}")
                .then().statusCode(200).extract().jsonPath().getList("Events.CloudTrailEvent", String.class);
        assertThat(history, hasSize(count));
        List<JsonNode> records = new ArrayList<>();
        for (String event : history) {
            records.addFirst(MAPPER.readTree(event));
        }
        return records;
    }

    /** How many records of {@code eventName} {@code account}'s event history holds. */
    private static int count(String account, String eventName) {
        return CloudTrailRequests.invokeCloudTrail(auth(account, REGION, "cloudtrail"),
                "LookupEvents", "{\"LookupAttributes\":[{\"AttributeKey\":\"EventName\","
                        + "\"AttributeValue\":\"" + eventName + "\"}]}")
                .then().statusCode(200).extract().jsonPath().getList("Events").size();
    }

    private static String twoRunTasks(String clusterArn, String taskDefinitionArn) {
        String parameters = "{\"Cluster\":\"%s\",\"TaskDefinition\":\"%s\"}".formatted(clusterArn, taskDefinitionArn);
        return """
                {"StartAt":"First","States":{
                  "First":{"Type":"Task","Resource":"arn:aws:states:::ecs:runTask","Parameters":%s,"Next":"Second"},
                  "Second":{"Type":"Task","Resource":"arn:aws:states:::ecs:runTask","Parameters":%s,"End":true}}}"""
                .formatted(parameters, parameters);
    }

    /** An account of its own, so that each test reads only its own records. */
    private static String account() {
        return "6614" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    /** A role of {@code account} that {@code service} may assume. */
    private String role(String account, String role, String service) {
        return EnforcementFixtures.createRole(cleanup, baseUri.getPort(), account, "/", role, """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                  "Principal":{"Service":"%s"},"Action":"sts:AssumeRole"}]}""".formatted(service), """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}""");
    }

    private static String cluster(String account, String name) {
        return ecs(account, "CreateCluster", "{\"clusterName\":\"" + name + "\"}")
                .jsonPath().getString("cluster.clusterArn");
    }

    private static String taskDefinition(String account, String family) {
        return ecs(account, "RegisterTaskDefinition", """
                {"family":"%s","containerDefinitions":[{"name":"app","image":"floci-test/app:latest","memory":128}]}"""
                .formatted(family)).jsonPath().getString("taskDefinition.taskDefinitionArn");
    }

    private static String stateMachine(String account, String name, String type, String roleArn, String definition) {
        return sfn(account, "CreateStateMachine", MAPPER.createObjectNode().put("name", name).put("type", type)
                .put("roleArn", roleArn).put("definition", definition).toString())
                .jsonPath().getString("stateMachineArn");
    }

    private static Response ecs(String account, String action, String body) {
        return call(account, "ecs", "application/x-amz-json-1.1", "AmazonEC2ContainerServiceV20141113." + action, body);
    }

    private static Response events(String account, String action, String body) {
        return call(account, "events", "application/x-amz-json-1.1", "AWSEvents." + action, body);
    }

    private static Response sfn(String account, String action, String body) {
        return call(account, "states", "application/x-amz-json-1.0", "AWSStepFunctions." + action, body);
    }

    private static Response call(String account, String service, String contentType, String target, String body) {
        Response response = given().port(baseUri.getPort())
                .header("Authorization", auth(account, REGION, service))
                .header("X-Amz-Target", target)
                .contentType(contentType)
                .body(body)
                .when().post("/");
        response.then().statusCode(200);
        return response;
    }
}
