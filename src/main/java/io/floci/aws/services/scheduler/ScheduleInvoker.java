package io.floci.aws.services.scheduler;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.common.RequestScopes;
import io.floci.aws.core.common.ServiceRegistry;
import io.floci.aws.services.ecs.EcsCloudTrailEvents;
import io.floci.aws.services.ecs.EcsJsonHandler;
import io.floci.aws.services.ecs.EcsService;
import io.floci.aws.services.ecs.model.EcsTask;
import io.floci.aws.services.ecs.model.LaunchType;
import io.floci.aws.services.ecs.model.NetworkConfiguration;
import io.floci.aws.services.eventbridge.EventBridgeService;
import io.floci.aws.services.iam.ServiceRoleSessions;
import io.floci.aws.services.lambda.LambdaService;
import io.floci.aws.services.lambda.model.InvocationType;
import io.floci.aws.services.redshiftdata.RedshiftDataService;
import io.floci.aws.services.scheduler.model.AwsVpcConfiguration;
import io.floci.aws.services.scheduler.model.EcsParameters;
import io.floci.aws.services.scheduler.model.EventBridgeParameters;
import io.floci.aws.services.scheduler.model.Schedule;
import io.floci.aws.services.scheduler.model.Target;
import io.floci.aws.services.sns.SnsMessageAttributes;
import io.floci.aws.services.sns.SnsService;
import io.floci.aws.services.sqs.SqsCloudTrailEvents;
import io.floci.aws.services.sqs.SqsJsonHandler;
import io.floci.aws.services.sqs.SqsService;
import io.floci.aws.services.sqs.model.MessageAttributeValue;
import io.floci.aws.services.stepfunctions.StepFunctionsService;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.Callable;

/**
 * Delivers an EventBridge Scheduler target invocation to the underlying service.
 * Supports templated SQS, Lambda, SNS, Step Functions, and EventBridge PutEvents targets, plus
 * universal targets ({@code arn:aws:scheduler:::aws-sdk:<service>:<action>}) for
 * {@code sns:publish}, {@code sqs:sendMessage}, {@code ecs:runTask}, {@code redshiftdata:executeStatement} and
 * {@code redshiftdata:batchExecuteStatement}. Mirrors the subset handled by
 * {@code EventBridgeInvoker} but using Scheduler's {@link Target} model (raw
 * {@code input} string, no JSONPath/template).
 */
@ApplicationScoped
public class ScheduleInvoker {

    private static final Logger LOG = Logger.getLogger(ScheduleInvoker.class);
    private static final String ECS_STARTED_BY_PREFIX = "chronos-schedule/";
    private static final int ECS_STARTED_BY_MAX_LENGTH = 36;

    static final String CONTEXT_SCHEDULE_ARN = "<aws.scheduler.schedule-arn>";
    static final String CONTEXT_SCHEDULED_TIME = "<aws.scheduler.scheduled-time>";
    static final String CONTEXT_EXECUTION_ID = "<aws.scheduler.execution-id>";
    static final String CONTEXT_ATTEMPT_NUMBER = "<aws.scheduler.attempt-number>";

    private static final String UNIVERSAL_TARGET = "aws-sdk";

    private final SqsService sqsService;
    private final SqsJsonHandler sqsJson;
    private final LambdaService lambdaService;
    private final SnsService snsService;
    private final EventBridgeService eventBridgeService;
    private final EcsService ecsService;
    private final StepFunctionsService stepFunctionsService;
    private final RedshiftDataService redshiftDataService;
    private final ObjectMapper objectMapper;
    private final String baseUrl;
    private final RegionResolver regionResolver;
    private final ServiceRegistry serviceRegistry;
    private final ScheduleRoleSessions roleSessions;
    private final EcsJsonHandler ecsJsonHandler;
    private final EcsCloudTrailEvents ecsCloudTrailEvents;
    private final SqsCloudTrailEvents sqsCloudTrailEvents;

    @Inject
    public ScheduleInvoker(SqsService sqsService,
                           SqsJsonHandler sqsJson,
                           LambdaService lambdaService,
                           SnsService snsService,
                           EventBridgeService eventBridgeService,
                           EcsService ecsService,
                           StepFunctionsService stepFunctionsService,
                           RedshiftDataService redshiftDataService,
                           ObjectMapper objectMapper,
                           EmulatorConfig config,
                           RegionResolver regionResolver,
                           ServiceRegistry serviceRegistry,
                           ScheduleRoleSessions roleSessions,
                           EcsJsonHandler ecsJsonHandler,
                           EcsCloudTrailEvents ecsCloudTrailEvents,
                           SqsCloudTrailEvents sqsCloudTrailEvents) {
        this.sqsService = sqsService;
        this.sqsJson = sqsJson;
        this.lambdaService = lambdaService;
        this.snsService = snsService;
        this.eventBridgeService = eventBridgeService;
        this.ecsService = ecsService;
        this.stepFunctionsService = stepFunctionsService;
        this.redshiftDataService = redshiftDataService;
        this.objectMapper = objectMapper;
        this.baseUrl = config.baseUrl();
        this.regionResolver = regionResolver;
        this.serviceRegistry = serviceRegistry;
        this.roleSessions = roleSessions;
        this.ecsJsonHandler = ecsJsonHandler;
        this.ecsCloudTrailEvents = ecsCloudTrailEvents;
        this.sqsCloudTrailEvents = sqsCloudTrailEvents;
    }

    /**
     * Delivers the first attempt of one occurrence of {@code schedule}, under a fresh execution id.
     * See {@link #invoke(Schedule, Instant, String, int)}.
     */
    public String invoke(Schedule schedule, Instant scheduledAt) {
        return invoke(schedule, scheduledAt, newExecutionId(), 1);
    }

    /**
     * Delivers one attempt of the occurrence of {@code schedule} scheduled at {@code scheduledAt}
     * to its target and returns the JSON request that was sent (see {@link #materializeRequest}).
     * {@code executionId} and the 1-based {@code attemptNumber} fill the context attributes of
     * the target's {@code Input}.
     */
    public String invoke(Schedule schedule, Instant scheduledAt, String executionId, int attemptNumber) {
        Target target = schedule.getTarget();
        if (target == null || target.getArn() == null) {
            return "{}";
        }
        String arn = target.getArn();
        String region = regionResolver.regionOf(schedule.getArn());
        String input = contextualInput(schedule, scheduledAt, executionId, attemptNumber);
        if (isUniversalTarget(arn)) {
            invokeUniversalTarget(AwsArnUtils.parse(arn).resourceAfterType(),
                    input, region, schedule.getAccountId(), target.getRoleArn());
            return universalTargetRequest(input);
        }

        TargetKind kind = TargetKind.of(target);
        String payload = templatedPayload(schedule, input, scheduledAt);
        String targetRegion = AwsArnUtils.regionOrDefault(arn, region);
        switch (kind) {
            case SQS -> {
                String queueUrl = AwsArnUtils.arnToQueueUrl(arn, baseUrl);
                String messageGroupId = target.getSqsParameters() != null
                        ? target.getSqsParameters().getMessageGroupId() : null;
                deliverToSqs(target, queueUrl, payload, messageGroupId, targetRegion);
                LOG.debugv("Scheduler delivered to SQS: {0}", arn);
            }
            case LAMBDA -> {
                withRoleSession(target.getRoleArn(), targetRegion,
                        () -> lambdaService.invokeArn(arn, payload.getBytes(), InvocationType.Event));
                LOG.debugv("Scheduler delivered to Lambda: {0}", arn);
            }
            case SNS -> {
                withRoleSession(target.getRoleArn(), targetRegion,
                        () -> snsService.publish(arn, null, payload, "Scheduler", targetRegion));
                LOG.debugv("Scheduler delivered to SNS: {0}", arn);
            }
            case ECS_RUN_TASK -> {
                deliverToEcsRunTask(target, schedule.getAccountId(), targetRegion, schedule.getName());
                LOG.debugv("Scheduler delivered to ECS RunTask: {0}", arn);
            }
            case STEP_FUNCTIONS -> {
                String targetAccount = AwsArnUtils.parse(arn).accountId();
                withRoleSession(target.getRoleArn(), targetRegion, () -> RequestScopes.runAs(targetAccount,
                        () -> stepFunctionsService.startExecution(arn, executionId, payload, targetRegion)));
                LOG.debugv("Scheduler started Step Functions execution: {0}", arn);
            }
            case EVENT_BRIDGE -> {
                withRoleSession(target.getRoleArn(), targetRegion,
                        () -> deliverToEventBridge(target, payload, targetRegion));
                LOG.debugv("Scheduler delivered to EventBridge: {0}", arn);
            }
            case UNSUPPORTED ->
                    throw new UnsupportedOperationException("Scheduler: unsupported target ARN type: " + arn);
        }
        return templatedTargetRequest(target, kind, payload, executionId);
    }

    /**
     * Returns the JSON request sent to the target service, for invocation diagnostics and DLQs.
     * Templated targets use the members of the target service's SDK request (SQS SendMessage, Lambda
     * Invoke, SNS Publish, ECS RunTask, Step Functions StartExecution, EventBridge PutEvents) in
     * alphabetical order, as AWS writes them to a dead-letter queue.
     */
    public String materializeRequest(Schedule schedule, Instant scheduledAt) {
        return materializeRequest(schedule, scheduledAt, newExecutionId(), 1);
    }

    /** The request {@link #invoke(Schedule, Instant, String, int)} sends for the same attempt. */
    public String materializeRequest(Schedule schedule, Instant scheduledAt, String executionId,
                                     int attemptNumber) {
        Target target = schedule.getTarget();
        if (target == null || target.getArn() == null) {
            return "{}";
        }
        String input = contextualInput(schedule, scheduledAt, executionId, attemptNumber);
        if (isUniversalTarget(target.getArn())) {
            return universalTargetRequest(input);
        }
        return templatedTargetRequest(target, TargetKind.of(target),
                templatedPayload(schedule, input, scheduledAt), executionId);
    }

    static String formatScheduledTime(Instant scheduledAt) {
        return scheduledAt.truncatedTo(ChronoUnit.SECONDS).toString();
    }

    /** A Scheduler execution id, which AWS gives as a UUID. */
    public static String newExecutionId() {
        return UUID.randomUUID().toString();
    }

    /**
     * The target's {@code Input} with the Scheduler context attributes replaced: the schedule ARN,
     * the scheduled time as UTC seconds with a {@code Z} suffix, the execution id and the 1-based
     * attempt number. Null when the target has no {@code Input}, so the default event is untouched.
     */
    static String contextualInput(Schedule schedule, Instant scheduledAt, String executionId,
                                  int attemptNumber) {
        String input = schedule.getTarget().getInput();
        if (input == null || input.indexOf('<') < 0) {
            return input;
        }
        String scheduledTime = scheduledAt == null
                ? ""
                : formatScheduledTime(scheduledAt);
        return input
                .replace(CONTEXT_SCHEDULE_ARN, schedule.getArn() == null ? "" : schedule.getArn())
                .replace(CONTEXT_SCHEDULED_TIME, scheduledTime)
                .replace(CONTEXT_EXECUTION_ID, executionId == null ? "" : executionId)
                .replace(CONTEXT_ATTEMPT_NUMBER, String.valueOf(attemptNumber));
    }

    /** The templated target types Floci delivers to, in the order their ARNs are recognised. */
    private enum TargetKind {
        SQS, LAMBDA, SNS, ECS_RUN_TASK, STEP_FUNCTIONS, EVENT_BRIDGE, UNSUPPORTED;

        static TargetKind of(Target target) {
            String arn = target.getArn();
            if (AwsArnUtils.isArnFor(arn, "sqs")) {
                return SQS;
            }
            if (AwsArnUtils.isArnFor(arn, "lambda")) {
                return LAMBDA;
            }
            if (AwsArnUtils.isArnFor(arn, "sns")) {
                return SNS;
            }
            if (AwsArnUtils.isArnFor(arn, "ecs") && target.getEcsParameters() != null) {
                return ECS_RUN_TASK;
            }
            if (isStateMachineArn(arn)) {
                return STEP_FUNCTIONS;
            }
            if (isEventBridgePutEventsArn(arn)) {
                return EVENT_BRIDGE;
            }
            return UNSUPPORTED;
        }
    }

    /**
     * Universal targets (arn:aws:scheduler:::aws-sdk:&lt;service&gt;:&lt;action&gt;) carry the real
     * resource identifiers inside Input, not in the target ARN, whose service is always scheduler.
     */
    private static boolean isUniversalTarget(String arn) {
        return AwsArnUtils.isArnFor(arn, "scheduler", UNIVERSAL_TARGET);
    }

    private String universalTargetRequest(String input) {
        return validJsonOrString(input != null ? input : "{}");
    }

    private String templatedTargetRequest(Target target, TargetKind kind, String payload, String executionId) {
        String arn = target.getArn();
        Map<String, Object> request = new TreeMap<>();
        switch (kind) {
            case SQS -> {
                request.put("MessageBody", payload);
                request.put("QueueUrl", AwsArnUtils.arnToQueueUrl(arn, baseUrl));
                if (target.getSqsParameters() != null
                        && target.getSqsParameters().getMessageGroupId() != null) {
                    request.put("MessageGroupId", target.getSqsParameters().getMessageGroupId());
                }
            }
            case LAMBDA -> {
                request.put("FunctionName", arn);
                request.put("InvocationType", InvocationType.Event.name());
                request.put("Payload", payload);
            }
            case SNS -> {
                request.put("Message", payload);
                request.put("TopicArn", arn);
            }
            case ECS_RUN_TASK -> request.putAll(ecsRunTaskRequest(target));
            case STEP_FUNCTIONS -> {
                request.put("Input", payload);
                request.put("Name", executionId);
                request.put("StateMachineArn", arn);
            }
            case EVENT_BRIDGE -> request.put("Entries", List.of(eventBridgeEntry(target, payload)));
            case UNSUPPORTED -> {
                return validJsonOrString(payload);
            }
        }
        return writeJson(request);
    }

    private static Map<String, Object> ecsRunTaskRequest(Target target) {
        EcsParameters ecs = target.getEcsParameters();
        Map<String, Object> request = new TreeMap<>();
        request.put("Cluster", target.getArn());
        request.put("TaskDefinition", ecs.getTaskDefinitionArn());
        request.put("Count", ecs.getTaskCount() != null ? ecs.getTaskCount() : 1);
        putIfPresent(request, "LaunchType", ecs.getLaunchType());
        putIfPresent(request, "Group", ecs.getGroup());
        if (ecs.getNetworkConfiguration() != null && ecs.getNetworkConfiguration().getAwsvpcConfiguration() != null) {
            AwsVpcConfiguration vpc = ecs.getNetworkConfiguration().getAwsvpcConfiguration();
            Map<String, Object> awsvpc = new TreeMap<>();
            putIfPresent(awsvpc, "Subnets", vpc.getSubnets());
            putIfPresent(awsvpc, "SecurityGroups", vpc.getSecurityGroups());
            putIfPresent(awsvpc, "AssignPublicIp", vpc.getAssignPublicIp());
            request.put("NetworkConfiguration", Map.of("AwsvpcConfiguration", awsvpc));
        }
        return request;
    }

    /** {@code node} with each member, at every depth, named with a lower first letter ({@code TaskDefinition}). */
    private static ObjectNode lowerFirstNames(ObjectNode node) {
        ObjectNode named = node.objectNode();
        for (Map.Entry<String, JsonNode> member : node.properties()) {
            String name = member.getKey();
            JsonNode value = member.getValue();
            named.set(Character.toLowerCase(name.charAt(0)) + name.substring(1),
                    value instanceof ObjectNode object ? lowerFirstNames(object) : value);
        }
        return named;
    }

    private static void putIfPresent(Map<String, Object> map, String key, Object value) {
        if (value != null && !(value instanceof Collection<?> values && values.isEmpty())) {
            map.put(key, value);
        }
    }

    /**
     * The payload a templated target receives: the target's {@code Input}, or Scheduler's default
     * notification when no {@code Input} was configured (API reference, {@code Target.Input}).
     */
    private String templatedPayload(Schedule schedule, String input, Instant scheduledAt) {
        return input != null ? input : defaultScheduledEvent(schedule, scheduledAt);
    }

    /**
     * Scheduler's default notification: an EventBridge-style {@code Scheduled Event} whose
     * {@code resources} names the schedule and whose {@code detail} is the string "{}". The event
     * id is stable per occurrence so retries and the dead-letter body carry the same event.
     */
    private String defaultScheduledEvent(Schedule schedule, Instant scheduledAt) {
        AwsArnUtils.Arn scheduleArn = AwsArnUtils.parse(schedule.getArn());
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("version", "0");
        event.put("id", UUID.nameUUIDFromBytes(
                (schedule.getArn() + "@" + scheduledAt).getBytes(StandardCharsets.UTF_8)).toString());
        event.put("detail-type", "Scheduled Event");
        event.put("source", "aws.scheduler");
        event.put("account", scheduleArn.accountId());
        event.put("time", formatScheduledTime(scheduledAt));
        event.put("region", scheduleArn.region());
        event.put("resources", List.of(schedule.getArn()));
        event.put("detail", "{}");
        return writeJson(event);
    }

    private String validJsonOrString(String payload) {
        try {
            objectMapper.readTree(payload);
            return payload;
        } catch (Exception e) {
            return writeJson(Map.of("Input", payload));
        }
    }

    private String writeJson(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (Exception e) {
            return "{}";
        }
    }

    /**
     * Runs the target's task. With a role IAM holds, the task is run with a session of the role
     * ({@link ScheduleRoleSessions}) and its {@code RunTask} is recorded as that session's call; without one, it is
     * run as before, unrecorded.
     */
    private void deliverToEcsRunTask(Target target, String scheduleAccountId, String region, String scheduleName) {
        EcsParameters ecs = target.getEcsParameters();
        int count = ecs.getTaskCount() != null ? ecs.getTaskCount() : 1;
        LaunchType launchType = parseLaunchType(ecs.getLaunchType());
        String group = ecs.getGroup();
        String startedBy = ecsStartedBy(scheduleName);
        NetworkConfiguration network = ecsNetworkConfiguration(ecs.getNetworkConfiguration());
        Optional<ServiceRoleSessions.Session> session = ecsCloudTrailEvents == null
                ? Optional.empty() : roleSession(target.getRoleArn(), region);
        if (session.isEmpty()) {
            ecsService.runTask(target.getArn(), ecs.getTaskDefinitionArn(), count, launchType, group, startedBy,
                    List.of(), network, region);
            return;
        }
        // The request diagnostics and dead-letter messages report (materializeRequest), with the startedBy the task
        // is run with, its members named as ECS's JSON protocol and CloudTrail name them.
        ObjectNode request = lowerFirstNames(objectMapper.valueToTree(ecsRunTaskRequest(target)));
        if (startedBy != null) {
            request.put("startedBy", startedBy);
        }
        try {
            RequestScopes.runOnBehalf(AwsArnUtils.accountOrDefault(target.getArn(), scheduleAccountId), region,
                    session.get().caller(), () -> {
                        List<EcsTask> tasks;
                        try {
                            tasks = ecsService.runTask(target.getArn(), ecs.getTaskDefinitionArn(), count,
                                    launchType, group, startedBy, List.of(), network, region);
                        } catch (AwsException e) {
                            ecsCloudTrailEvents.recordInProcess("RunTask", request, region, null, e);
                            throw e;
                        }
                        ecsCloudTrailEvents.recordInProcess("RunTask", request, region,
                                ecsJsonHandler.launchAnswer(tasks), null);
                    });
        } finally {
            roleSessions.close(session.get());
        }
    }

    /** Sends {@code payload} to the target's queue, in a session of its role as {@link #sendInRoleSession} does. */
    private void deliverToSqs(Target target, String queueUrl, String payload, String messageGroupId, String region) {
        ObjectNode request = objectMapper.createObjectNode().put("QueueUrl", queueUrl).put("MessageBody", payload);
        if (messageGroupId != null) {
            request.put("MessageGroupId", messageGroupId);
        }
        if (!sendInRoleSession(target.getRoleArn(), AwsArnUtils.parse(target.getArn()).accountId(), region, request,
                () -> SqsJsonHandler.sendMessageAnswer(objectMapper,
                        sqsService.sendMessage(queueUrl, payload, 0, messageGroupId, null, region)))) {
            sqsService.sendMessage(queueUrl, payload, 0, messageGroupId, null, region);
        }
    }

    /**
     * With a role IAM holds, sends a message to a queue of {@code queueAccount} with {@code send}, which answers
     * SendMessage's answer, in a session of the role ({@link ScheduleRoleSessions}), and records its
     * {@code SendMessage}, {@code request} being the request Scheduler makes, as that session's data event. Without
     * one, sends nothing and answers false, for the caller to send it as before, unrecorded.
     */
    private boolean sendInRoleSession(String roleArn, String queueAccount, String region, JsonNode request,
                                      Callable<JsonNode> send) {
        Optional<ServiceRoleSessions.Session> session = sqsCloudTrailEvents == null
                ? Optional.empty() : roleSession(roleArn, region);
        if (session.isEmpty()) {
            return false;
        }
        try {
            RequestScopes.runOnBehalf(queueAccount, region, session.get().caller(), () -> {
                JsonNode answer;
                try {
                    answer = send.call();
                } catch (AwsException e) {
                    sqsCloudTrailEvents.recordInProcess("SendMessage", request, region, null, e);
                    throw e;
                } catch (RuntimeException e) {
                    throw e;
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
                sqsCloudTrailEvents.recordInProcess("SendMessage", request, region, answer, null);
            });
        } finally {
            roleSessions.close(session.get());
        }
        return true;
    }

    /**
     * Makes a target call no recorder writes, such as Lambda's {@code Invoke}, SNS's {@code Publish} or EventBridge's
     * {@code PutEvents}, while a session of the target's role {@code roleArn} is open: Scheduler assumes the role for
     * every delivery, so the session's {@code AssumeRole} is recorded as for a recorded call. The call itself runs as
     * before, outside the session, so that what it sets off, such as an SNS topic's deliveries, is not taken for the
     * session's own calls.
     */
    private void withRoleSession(String roleArn, String region, Runnable call) {
        Optional<ServiceRoleSessions.Session> session = roleSession(roleArn, region);
        try {
            call.run();
        } finally {
            session.ifPresent(open -> roleSessions.close(open));
        }
    }

    /** The session of the target's role {@code roleArn} for one delivery; empty without a role IAM holds. */
    private Optional<ServiceRoleSessions.Session> roleSession(String roleArn, String region) {
        if (roleSessions == null || roleArn == null) {
            return Optional.empty();
        }
        return roleSessions.open(roleArn, region);
    }

    /**
     * The target's {@code Group} "Specifies an ECS task group for the task" (EcsParameters): it is RunTask's
     * {@code group}, whose "default value is the family name of the task definition" (RunTask), not its
     * {@code startedBy}. A task a schedule starts is {@code startedBy} {@code chronos-schedule/} and the schedule's
     * name, cut to 36 characters, as DescribeTasks shows it for tasks EventBridge Scheduler started, such as
     * {@code "chronos-schedule/tfg-fraud-dev-sched"} for the schedule {@code tfg-fraud-dev-sched-p2p-daily}.
     * Whether a schedule outside the default group adds its group is not documented: the name alone is used.
     */
    private static String ecsStartedBy(String scheduleName) {
        if (scheduleName == null) {
            return null;
        }
        String startedBy = ECS_STARTED_BY_PREFIX + scheduleName;
        return startedBy.length() > ECS_STARTED_BY_MAX_LENGTH
                ? startedBy.substring(0, ECS_STARTED_BY_MAX_LENGTH) : startedBy;
    }

    private static LaunchType parseLaunchType(String launchType) {
        if (launchType == null || launchType.isBlank()) {
            return null;
        }
        try {
            return LaunchType.valueOf(launchType);
        } catch (IllegalArgumentException e) {
            LOG.warnv("Scheduler: unsupported ECS LaunchType: {0}", launchType);
            return null;
        }
    }

    // two NetworkConfiguration types: the ECS model's is imported, the scheduler model's is qualified.
    private static NetworkConfiguration ecsNetworkConfiguration(
            io.floci.aws.services.scheduler.model.NetworkConfiguration source) {
        if (source == null || source.getAwsvpcConfiguration() == null) {
            return null;
        }
        AwsVpcConfiguration sourceVpc = source.getAwsvpcConfiguration();
        // The ECS model's AwsVpcConfiguration clashes with the scheduler model's, which is imported.
        io.floci.aws.services.ecs.model.AwsVpcConfiguration targetVpc =
                new io.floci.aws.services.ecs.model.AwsVpcConfiguration();
        targetVpc.setSubnets(sourceVpc.getSubnets());
        targetVpc.setSecurityGroups(sourceVpc.getSecurityGroups());
        targetVpc.setAssignPublicIp(sourceVpc.getAssignPublicIp());

        NetworkConfiguration target = new NetworkConfiguration();
        target.setAwsvpcConfiguration(targetVpc);
        return target;
    }

    /**
     * Dispatches an EventBridge Scheduler universal target ({@code aws-sdk:<service>:<action>}),
     * reading the call parameters from the target's {@code Input} payload. Supports the
     * common {@code sns:publish} and {@code sqs:sendMessage} actions; other actions fail
     * as unsupported. {@code scheduleAccountId} scopes the Redshift Data calls, whose cluster and
     * statement storage is account-aware and the dispatcher thread carries no request account.
     */
    private void invokeUniversalTarget(String serviceAction, String input, String region,
                                       String scheduleAccountId, String principal) {
        JsonNode params;
        try {
            params = objectMapper.readTree(input == null || input.isBlank() ? "{}" : input);
        } catch (Exception e) {
            throw new AwsException("InvalidParameterValue",
                    "Universal target Input is not valid JSON", 400);
        }
        switch (serviceAction) {
            case "sns:publish" -> {
                String topicArn = text(params, "TopicArn");
                String targetArn = text(params, "TargetArn");
                String message = text(params, "Message");
                String subject = text(params, "Subject");
                String messageGroupId = text(params, "MessageGroupId");
                String messageDeduplicationId = text(params, "MessageDeduplicationId");
                Map<String, MessageAttributeValue> messageAttributes = SnsMessageAttributes.parse(params.path("MessageAttributes"));
                String snsRegion = AwsArnUtils.regionOrDefault(topicArn != null ? topicArn : targetArn, region);
                withRoleSession(principal, region, () -> snsService.publish(topicArn, targetArn, null, message,
                        subject, messageAttributes, messageGroupId, messageDeduplicationId, snsRegion));
                LOG.debugv("Scheduler delivered to SNS (universal target): {0}", topicArn);
            }
            case "sqs:sendMessage" -> {
                String queueUrl = text(params, "QueueUrl");
                ObjectNode request = params instanceof ObjectNode object
                        ? object.deepCopy() : objectMapper.createObjectNode();
                binaryValuesAsText(request.get("MessageAttributes"));
                binaryValuesAsText(request.get("MessageSystemAttributes"));
                String queueAccount = queueUrl == null ? null : SqsService.queueAccount(queueUrl);
                if (!sendInRoleSession(principal, queueAccount != null ? queueAccount : scheduleAccountId, region,
                        params, () -> (JsonNode) sqsJson.handle("SendMessage", request, region).getEntity())) {
                    sendThroughSqsJson(request, region, scheduleAccountId);
                }
                LOG.debugv("Scheduler delivered to SQS (universal target): {0}", queueUrl);
            }
            case "ecs:runTask" -> {
                runTask(params, principal, scheduleAccountId, region);
                LOG.debugv("Scheduler ran an ECS task (universal target): {0}", text(params, "Cluster"));
            }
            case "redshiftdata:executeStatement" -> {
                requireRedshiftData();
                JsonNode executeParams = withoutWait(params);
                withRoleSession(principal, region, () -> RequestScopes.callAs(scheduleAccountId, region,
                        () -> redshiftDataService.executeStatement(executeParams, region, principal)));
                LOG.debugv("Scheduler submitted to the Redshift Data API (universal target): {0}", serviceAction);
            }
            case "redshiftdata:batchExecuteStatement" -> {
                requireRedshiftData();
                JsonNode batchParams = withoutWait(params);
                withRoleSession(principal, region, () -> RequestScopes.callAs(scheduleAccountId, region,
                        () -> redshiftDataService.batchExecuteStatement(batchParams, region, principal)));
                LOG.debugv("Scheduler submitted to the Redshift Data API (universal target): {0}", serviceAction);
            }
            default -> throw new UnsupportedOperationException(
                    "Scheduler: unsupported universal target action: " + serviceAction);
        }
    }

    /**
     * Calls RunTask with {@code params}, the universal target's {@code Input}: "the request parameters that
     * EventBridge Scheduler sends to the target API" (Scheduler User Guide, universal targets), named as the SDK
     * names them ({@code Cluster}), which ECS's JSON handler reads in the API's own names ({@code cluster}). With a
     * role IAM holds, the task is run with a session of the role and its {@code RunTask} is recorded as that
     * session's call, as a templated ECS target's is; without one, it is run unrecorded. A call ECS refuses fails
     * the delivery.
     */
    private void runTask(JsonNode params, String roleArn, String scheduleAccountId, String region) {
        ObjectNode request = apiMemberNames(params);
        String account = AwsArnUtils.accountOrDefault(text(request, "cluster"), scheduleAccountId);
        Optional<ServiceRoleSessions.Session> session = ecsCloudTrailEvents == null
                ? Optional.empty() : roleSession(roleArn, region);
        if (session.isEmpty()) {
            RequestScopes.runAs(account, region, () -> ecsJsonHandler.handle("RunTask", request, region).close());
            return;
        }
        try {
            RequestScopes.runOnBehalf(account, region, session.get().caller(),
                    () -> ecsCloudTrailEvents.recordedInProcess("RunTask", request, region,
                            () -> ecsJsonHandler.handle("RunTask", request, region)).close());
        } finally {
            roleSessions.close(session.get());
        }
    }

    /** {@code node} with each member, at every depth, named with a lower first letter ({@code TaskDefinition}). */
    private ObjectNode apiMemberNames(JsonNode node) {
        ObjectNode named = objectMapper.createObjectNode();
        if (node == null || !node.isObject()) {
            return named;
        }
        for (Map.Entry<String, JsonNode> member : node.properties()) {
            String name = member.getKey();
            named.set(name.isEmpty() ? name : Character.toLowerCase(name.charAt(0)) + name.substring(1),
                    apiMemberValue(member.getValue()));
        }
        return named;
    }

    private JsonNode apiMemberValue(JsonNode value) {
        if (value.isObject()) {
            return apiMemberNames(value);
        }
        if (value.isArray()) {
            ArrayNode items = objectMapper.createArrayNode();
            value.forEach(item -> items.add(apiMemberValue(item)));
            return items;
        }
        return value;
    }

    // The shared dispatcher thread must never wait for a statement to finish.
    private static JsonNode withoutWait(JsonNode params) {
        if (params instanceof ObjectNode object && object.has("WaitTimeSeconds")) {
            ObjectNode copy = object.deepCopy();
            copy.remove("WaitTimeSeconds");
            return copy;
        }
        return params;
    }

    private void requireRedshiftData() {
        if (!serviceRegistry.isServiceEnabled("redshift-data")) {
            throw new AwsException("ServiceNotAvailableException", "Service redshift-data is not enabled.", 400);
        }
    }

    private static void binaryValuesAsText(JsonNode attributes) {
        if (attributes == null || !attributes.isObject()) {
            return;
        }
        for (JsonNode attribute : attributes.values()) {
            if (attribute instanceof ObjectNode object && object.path("BinaryValue").isString()) {
                String text = object.path("BinaryValue").asString();
                object.put("BinaryValue",
                        Base64.getEncoder().encodeToString(text.getBytes(StandardCharsets.UTF_8)));
            }
        }
    }

    private void sendThroughSqsJson(JsonNode request, String region, String accountId) {
        try {
            RequestScopes.callAsChecked(accountId, region, () -> sqsJson.handle("SendMessage", request, region));
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value != null && !value.isNull() ? JsonNodes.asText(value) : null;
    }

    private static boolean isEventBridgePutEventsArn(String arn) {
        return AwsArnUtils.isArnFor(arn, "events", "event-bus");
    }

    private static boolean isStateMachineArn(String arn) {
        if (!AwsArnUtils.isArnFor(arn, "states")) {
            return false;
        }
        String resource = AwsArnUtils.parse(arn).resource();
        String prefix = "stateMachine:";
        return resource.startsWith(prefix) && resource.indexOf(':', prefix.length()) < 0;
    }

    private void deliverToEventBridge(Target target, String payload, String region) {
        eventBridgeService.putEvents(List.of(eventBridgeEntry(target, payload)), region);
    }

    /** One PutEvents entry for an event-bus target, as delivered and as reported in diagnostics. */
    private Map<String, Object> eventBridgeEntry(Target target, String payload) {
        String busArn = target.getArn();

        // AWS requires DetailType and Source on the target's EventBridgeParameters for
        // event-bus targets; honor them. Keep the historical defaults as a fallback for
        // schedules created without those parameters.
        EventBridgeParameters ebp = target.getEventBridgeParameters();
        String source = ebp != null && ebp.getSource() != null && !ebp.getSource().isBlank()
                ? ebp.getSource() : "aws.scheduler";
        String detailType = ebp != null && ebp.getDetailType() != null && !ebp.getDetailType().isBlank()
                ? ebp.getDetailType() : "Scheduled Event";

        Map<String, Object> entry = new TreeMap<>();
        entry.put("EventBusName", busArn);
        entry.put("Source", source);
        entry.put("DetailType", detailType);
        entry.put("Detail", asDetail(payload));
        return entry;
    }

    private String asDetail(String payload) {
        try {
            objectMapper.readTree(payload);
            return payload;
        } catch (Exception e) {
            try {
                return objectMapper.writeValueAsString(Map.of("payload", payload));
            } catch (Exception inner) {
                return "{}";
            }
        }
    }
}
