package io.floci.aws.services.iot;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.SentRequest;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.services.iam.RoleResourceAccessAuthorizer;
import io.floci.aws.services.iam.ServiceRoleAuthorizer;
import io.floci.aws.services.s3.S3ObjectKeyAccess;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

import java.util.List;
import java.util.Optional;
import java.util.function.Function;

/**
 * The role a topic rule action acts as. "The rules engine assumes that role when the rule's action is invoked. The
 * role must be defined in the same AWS account as the rule" (AWS IoT developer guide, Passing role permissions), and
 * each action's guide page names the operations the role performs. With IAM enforcement on, an action whose role IoT
 * may not assume for the rule, or that may not make one of the action's calls, fails before it calls anything, and
 * the rule's error action receives the failure. Each call is checked as the same request made directly, the requests
 * its service then makes to KMS as the role included, as each action's page says of a customer managed key: "the
 * service must have permission to use the AWS KMS key on the caller's behalf". With it off, no role is checked.
 */
@ApplicationScoped
public class IotRuleActionRole {

    /** One call an action makes, as {@code <namespace>:<Operation>}, with the request members naming its target. */
    record Call(String operation, JsonNode request) {

        static Call of(String operation, String... membersAndValues) {
            ObjectNode request = JsonNodeFactory.instance.objectNode();
            for (int i = 0; i + 1 < membersAndValues.length; i += 2) {
                request.put(membersAndValues[i], membersAndValues[i + 1]);
            }
            return new Call(operation, request);
        }
    }

    private final EmulatorConfig config;
    private final ServiceRoleAuthorizer serviceRoles;
    private final RoleResourceAccessAuthorizer roleAccess;
    private final S3ObjectKeyAccess objectKeys;

    @Inject
    public IotRuleActionRole(EmulatorConfig config, ServiceRoleAuthorizer serviceRoles,
                             RoleResourceAccessAuthorizer roleAccess, S3ObjectKeyAccess objectKeys) {
        this.config = config;
        this.serviceRoles = serviceRoles;
        this.roleAccess = roleAccess;
        this.objectKeys = objectKeys;
    }

    /**
     * Throws an access denied exception when IoT may not take on the {@code roleArn} of {@code action}, an action of
     * the rule {@code ruleArn}, or the role may not make every one of {@code calls} in {@code region}.
     */
    void authorize(String ruleArn, JsonNode action, String region, Call... calls) {
        authorize(ruleArn, action, region, List.of(calls), roleArn -> Optional.empty());
    }

    /**
     * As {@link #authorize(String, JsonNode, String, Call...)} for the s3 action's write of {@code key} to
     * {@code bucket}, which also needs the requests S3 makes to KMS as the role for the key the bucket's default
     * encryption writes it under ({@link S3ObjectKeyAccess}).
     */
    void authorizeObjectWrite(String ruleArn, JsonNode action, String region, String bucket, String key) {
        Call put = Call.of("s3:PutObject", "Bucket", bucket, "Key", key);
        authorize(ruleArn, action, region, List.of(put),
                roleArn -> objectKeys.writeRefusal(roleArn, put.operation(), bucket, key, region));
    }

    private void authorize(String ruleArn, JsonNode action, String region, List<Call> calls,
                           Function<String, Optional<String>> keyRefusal) {
        if (!config.services().iam().enforcementEnabled()) {
            return;
        }
        String roleArn = JsonNodes.asText(action.path("roleArn"), null);
        refusal(ruleArn, roleArn, region, calls).or(() -> keyRefusal.apply(roleArn)).ifPresent(reason -> {
            throw new AwsException("AccessDeniedException", reason, 403);
        });
    }

    private Optional<String> refusal(String ruleArn, String roleArn, String region, List<Call> calls) {
        if (roleArn == null || roleArn.isBlank()) {
            return Optional.of("The action has no roleArn.");
        }
        AwsArnUtils.Arn rule = AwsArnUtils.parse(ruleArn);
        // The developer guide's trust policy for a rule's role conditions it on aws:SourceArn, the rule's ARN, and
        // aws:SourceAccount, the rule's account.
        Optional<String> assume = serviceRoles.refusal(roleArn, rule.accountId(), ServicePrincipals.of("iot"), ruleArn,
                List.of());
        if (assume.isPresent()) {
            return assume;
        }
        for (Call call : calls) {
            Optional<String> refused = roleAccess.requestRefusal(roleArn, call.operation(),
                    SentRequest.json(call.request()), rule.partition(), region, rule.accountId());
            if (refused.isPresent()) {
                return refused;
            }
        }
        return Optional.empty();
    }
}
