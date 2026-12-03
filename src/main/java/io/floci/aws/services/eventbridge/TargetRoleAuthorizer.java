package io.floci.aws.services.eventbridge;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.PassedRoleLookups;
import io.floci.aws.core.common.RequestChecks;
import io.floci.aws.core.common.RequestChecks.Check;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.core.common.StoredResourceArns;
import io.floci.aws.services.batch.BatchStoredResourceArns;
import io.floci.aws.services.ecs.EcsService;
import io.floci.aws.services.eventbridge.model.BatchParameters;
import io.floci.aws.services.eventbridge.model.EcsParameters;
import io.floci.aws.services.eventbridge.model.Target;
import io.floci.aws.services.iam.RoleResourceAccessAuthorizer;
import io.floci.aws.services.iam.ServiceRoleAuthorizer;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Decides whether a rule target with a {@code RoleArn} may be delivered as that role, with IAM enforcement on.
 * EventBridge assumes the role to call the target, so the role has to trust {@code events.amazonaws.com} and be
 * allowed the call: "If you specify a RoleArn for Lambda, Amazon SNS, or Amazon SQS targets, ensure the role has the
 * required permissions (for example, lambda:InvokeFunction, sns:Publish, or sqs:SendMessage)" (EventBridge User
 * Guide, "Using resource-based policies for Amazon EventBridge"); a Kinesis stream needs {@code kinesis:PutRecord}, a
 * state machine {@code states:StartExecution}, an ECS task {@code ecs:RunTask} on its task definition under
 * {@code ecs:cluster} and {@code iam:PassRole} for {@code ecs-tasks.amazonaws.com}, an event bus
 * {@code events:PutEvents} and an API destination {@code events:InvokeApiDestination} ("IAM roles for sending events
 * to targets in Amazon EventBridge"); a Batch job queue {@code batch:SubmitJob} (AWS Batch User Guide, "EventBridge
 * IAM role").
 *
 * <p>The role is judged as any role calling the target is: its identity policies, permissions boundary and service
 * control policies, with the target's own policy, either sufficing within one account and both needed across
 * accounts. A target type whose invoker authorizes its role itself (Redshift, AppSync), or whose permissions the
 * guides do not name (Firehose), is not checked here.
 */
@ApplicationScoped
public class TargetRoleAuthorizer {

    private static final String EVENTS = ServicePrincipals.of("events");

    private final EmulatorConfig config;
    private final ServiceRoleAuthorizer trust;
    private final RoleResourceAccessAuthorizer access;
    private final PassedRoleLookups passedRoles;
    private final StoredResourceArns ecs;
    private final StoredResourceArns batch;

    @Inject
    public TargetRoleAuthorizer(EmulatorConfig config, ServiceRoleAuthorizer trust, RoleResourceAccessAuthorizer access,
                                PassedRoleLookups passedRoles, EcsService ecs, BatchStoredResourceArns batch) {
        this.config = config;
        this.trust = trust;
        this.access = access;
        this.passedRoles = passedRoles;
        this.ecs = ecs;
        this.batch = batch;
    }

    /**
     * Refuses the delivery of {@code target} for {@code ruleArn} with an {@code AccessDeniedException}, which the
     * dispatcher dead-letters as {@code NO_PERMISSIONS} without retrying, when its role may not make it.
     */
    public void authorize(Target target, String ruleArn) {
        String roleArn = target.getRoleArn();
        if (!config.services().iam().enforcementEnabled() || roleArn == null || roleArn.isBlank()
                || !AwsArnUtils.isArn(ruleArn) || !AwsArnUtils.isArn(target.getArn())) {
            return;
        }
        AwsArnUtils.Arn rule = AwsArnUtils.parse(ruleArn);
        List<Check> checks = checks(target, rule.accountId());
        if (checks.isEmpty()) {
            return;
        }
        refuse(trust.refusal(roleArn, rule.accountId(), EVENTS, ruleArn, List.of()));
        String region = AwsArnUtils.parse(target.getArn()).region();
        for (Check check : checks) {
            refuse(access.refusal(roleArn, check.action(), check.resource(), region, check.context()));
        }
    }

    private static void refuse(Optional<String> refusal) {
        if (refusal.isPresent()) {
            throw new AwsException("AccessDeniedException", refusal.get(), 403);
        }
    }

    private List<Check> checks(Target target, String accountId) {
        String arn = target.getArn();
        AwsArnUtils.Arn parsed = AwsArnUtils.parse(arn);
        String resource = parsed.resource();
        return switch (parsed.service()) {
            case "lambda" -> resource.startsWith("function:") ? single("lambda:InvokeFunction", arn) : List.of();
            case "sqs" -> single("sqs:SendMessage", arn);
            case "sns" -> single("sns:Publish", arn);
            case "kinesis" -> resource.startsWith("stream/") ? single("kinesis:PutRecord", arn) : List.of();
            case "states" -> resource.startsWith("stateMachine:") ? single("states:StartExecution", arn) : List.of();
            case "events" -> resource.startsWith("event-bus/") ? single("events:PutEvents", arn)
                    : resource.startsWith("api-destination/") ? single("events:InvokeApiDestination", arn)
                    : List.of();
            case "ecs" -> resource.startsWith("cluster/") && target.getEcsParameters() != null
                    ? runTask(arn, target.getEcsParameters(), parsed, accountId) : List.of();
            case "batch" -> resource.startsWith("job-queue/") && target.getBatchParameters() != null
                    ? submitJob(target.getBatchParameters(), parsed, accountId) : List.of();
            default -> List.of();
        };
    }

    private static List<Check> single(String action, String resourceArn) {
        return List.of(new Check(action, resourceArn, Map.of()));
    }

    /**
     * The checks of the {@code RunTask} request EventBridge makes, as the same request made directly gets them:
     * {@code ecs:RunTask} on the task definition revision, and {@code iam:PassRole} on the roles it passes, the
     * task definition's task and execution roles. The guide's example scopes {@code ecs:RunTask} with
     * {@code ecs:cluster}, the cluster the target names.
     */
    private List<Check> runTask(String clusterArn, EcsParameters parameters, AwsArnUtils.Arn cluster,
                                String accountId) {
        ObjectNode request = JsonNodeFactory.instance.objectNode()
                .put("cluster", clusterArn)
                .put("taskDefinition", parameters.getTaskDefinitionArn());
        return RequestChecks.of("ecs:RunTask", request, cluster.partition(), cluster.region(), accountId, ecs,
                        passedRoles).stream()
                .map(check -> "ecs:RunTask".equals(check.action()) ? withCluster(check, clusterArn) : check)
                .toList();
    }

    private static Check withCluster(Check check, String clusterArn) {
        Map<String, List<String>> context = new HashMap<>(check.context());
        context.put("ecs:cluster", List.of(clusterArn));
        return new Check(check.action(), check.resource(), Map.copyOf(context));
    }

    /** The checks of the {@code SubmitJob} request EventBridge makes, as the same request made directly gets them. */
    private List<Check> submitJob(BatchParameters parameters, AwsArnUtils.Arn queue, String accountId) {
        // SubmitJob takes the queue by name or ARN; the name is what the request-resource table fills the ARN with.
        ObjectNode request = JsonNodeFactory.instance.objectNode()
                .put("jobQueue", queue.resource().substring("job-queue/".length()))
                .put("jobDefinition", parameters.getJobDefinition())
                .put("jobName", parameters.getJobName());
        return RequestChecks.of("batch:SubmitJob", request, queue.partition(), queue.region(), accountId, batch,
                passedRoles);
    }
}
