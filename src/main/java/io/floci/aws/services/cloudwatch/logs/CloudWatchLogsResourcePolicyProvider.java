package io.floci.aws.services.cloudwatch.logs;

import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.services.iam.ResourcePolicyProvider;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tools.jackson.databind.ObjectMapper;

import java.util.List;
import java.util.Optional;

/**
 * Supplies a CloudWatch Logs destination's access policy to IAM policy evaluation, owned by the account the ARN names:
 * the policy that authorizes other accounts to register a subscription filter against the destination. A call on
 * another account's destination is judged by it beside the caller's own policies, as AWS judges it. The resource
 * policies {@code PutResourcePolicy} sets are supplied only for a call an AWS service makes on its own behalf
 * ({@link #getServicePrincipalPolicies}): AWS enforces them only for AWS service principals, "not IAM users, roles, or
 * cross-account principals".
 */
@ApplicationScoped
public class CloudWatchLogsResourcePolicyProvider implements ResourcePolicyProvider {

    private static final String LOG_GROUP_PREFIX = "log-group:";
    private static final String LOG_STREAM_MARKER = ":log-stream:";

    private final CloudWatchLogsCrossAccountService crossAccount;
    private final CloudWatchLogsService logsService;
    private final ObjectMapper objectMapper;

    @Inject
    public CloudWatchLogsResourcePolicyProvider(CloudWatchLogsCrossAccountService crossAccount,
                                                CloudWatchLogsService logsService, ObjectMapper objectMapper) {
        this.crossAccount = crossAccount;
        this.logsService = logsService;
        this.objectMapper = objectMapper;
    }

    @Override
    public List<ResourcePolicy> getResourcePolicies(String credentialScope, String resourceArn) {
        return ResourcePolicyProvider.regionalArn(resourceArn, "logs").isEmpty() ? List.of()
                : ResourcePolicyProvider.attached(objectMapper, resourceArn,
                        crossAccount.storedDestinationPolicy(resourceArn).orElse(null));
    }

    /**
     * For a log group or log stream ARN, the account's resource policies of the Region and the one attached to the
     * group: what decides whether a service may create a stream and put events in the group, as EventBridge may only
     * when "CloudWatch Logs ... include[s] a resource-based policy that enables EventBridge to write to CloudWatch
     * Logs".
     */
    @Override
    public List<ResourcePolicy> getServicePrincipalPolicies(String credentialScope, String resourceArn) {
        Optional<AwsArnUtils.Arn> arn = ResourcePolicyProvider.regionalArn(resourceArn, "logs");
        if (arn.isEmpty() || !arn.get().resource().startsWith(LOG_GROUP_PREFIX)) {
            return List.of();
        }
        String group = arn.get().resource().substring(LOG_GROUP_PREFIX.length());
        int stream = group.indexOf(LOG_STREAM_MARKER);
        if (stream >= 0) {
            group = group.substring(0, stream);
        } else if (group.endsWith(":*")) {
            group = group.substring(0, group.length() - 2);
        }
        String owner = arn.get().accountId();
        return logsService.servicePrincipalPolicyDocuments(owner, arn.get().region(), group).stream()
                .map(document -> new ResourcePolicy(document, owner))
                .toList();
    }
}
