package io.floci.aws.services.eventbridge;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.PassedRoleLookups;
import io.floci.aws.core.common.RequestChecks.Check;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.services.eventbridge.model.BatchParameters;
import io.floci.aws.services.eventbridge.model.EcsParameters;
import io.floci.aws.services.eventbridge.model.Target;
import io.floci.aws.services.iam.RoleResourceAccessAuthorizer;
import io.floci.aws.services.iam.ServiceRoleAuthorizer;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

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

    @Inject
    public TargetRoleAuthorizer(EmulatorConfig config, ServiceRoleAuthorizer trust, RoleResourceAccessAuthorizer access,
                                PassedRoleLookups passedRoles) {
        this.config = config;
        this.trust = trust;
        this.access = access;
        this.passedRoles = passedRoles;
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
        AwsArnUtils.Arn targetArn = AwsArnUtils.parse(target.getArn());
        List<Check> checks = checks(target);
        Optional<Call> call = call(target, targetArn);
        if (checks.isEmpty() && call.isEmpty()) {
            return;
        }
        refuse(trust.refusal(roleArn, rule.accountId(), EVENTS, ruleArn, List.of()));
        String region = targetArn.region();
        for (Check check : checks) {
            refuse(access.refusal(roleArn, check.action(), check.resource(), region, check.context()));
        }
        // The request is checked as the same request made directly is, with the condition keys it carries, such as
        // the ecs:cluster of the cluster an ECS target names.
        if (call.isPresent()) {
            refuse(access.requestRefusal(roleArn, call.get().operation(), call.get().request(), targetArn.partition(),
                    region, rule.accountId(), passedRoles));
        }
    }

    private static void refuse(Optional<String> refusal) {
        if (refusal.isPresent()) {
            throw new AwsException("AccessDeniedException", refusal.get(), 403);
        }
    }

    private static List<Check> checks(Target target) {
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
            default -> List.of();
        };
    }

    private static List<Check> single(String action, String resourceArn) {
        return List.of(new Check(action, resourceArn, Map.of()));
    }

    /** A request EventBridge sends as the role, for {@code operation} as {@code <namespace>:<Operation>}. */
    private record Call(String operation, ObjectNode request) {
    }

    /**
     * The request EventBridge sends to an ECS cluster or a Batch job queue target: a {@code RunTask} of the target's
     * task definition on the cluster, or a {@code SubmitJob} of its job to the queue, which needs the checks the same
     * request made directly does ({@code ecs:RunTask} on the task definition revision, {@code iam:PassRole} on its
     * task and execution roles, {@code batch:SubmitJob}). The guide's example scopes {@code ecs:RunTask} with
     * {@code ecs:cluster}, which the request carries as the cluster the target names.
     */
    private static Optional<Call> call(Target target, AwsArnUtils.Arn arn) {
        String resource = arn.resource();
        if ("ecs".equals(arn.service()) && resource.startsWith("cluster/") && target.getEcsParameters() != null) {
            EcsParameters parameters = target.getEcsParameters();
            return Optional.of(new Call("ecs:RunTask", JsonNodeFactory.instance.objectNode()
                    .put("cluster", target.getArn())
                    .put("taskDefinition", parameters.getTaskDefinitionArn())));
        }
        if ("batch".equals(arn.service()) && resource.startsWith("job-queue/") && target.getBatchParameters() != null) {
            BatchParameters parameters = target.getBatchParameters();
            // SubmitJob takes the queue by name or ARN; the name is what the request-resource table fills the ARN
            // with.
            return Optional.of(new Call("batch:SubmitJob", JsonNodeFactory.instance.objectNode()
                    .put("jobQueue", resource.substring("job-queue/".length()))
                    .put("jobDefinition", parameters.getJobDefinition())
                    .put("jobName", parameters.getJobName())));
        }
        return Optional.empty();
    }
}
