package io.floci.aws.services.sqs;

import io.floci.aws.core.common.AwsArnShapes;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.services.iam.RequestPrincipal;

import java.util.Set;

/**
 * The calls a queue policy cannot refuse the queue owner's root user. The IAM User Guide lists "Edit or delete an
 * Amazon SQS resource-based policy that denies all principals" among the tasks that require root user credentials,
 * and gives the privileged task that does it from AssumeRoot the calls it makes: ListQueues, GetQueueUrl,
 * GetQueueAttributes and SetQueueAttributes. ListQueues names no queue, so no queue policy applies to it. IAM
 * enforcement leaves the queue policy out of the three others; service control policies and a session's task
 * policy still apply.
 */
public final class SqsQueuePolicyLockout {

    private static final Set<String> ACTIONS =
            Set.of("sqs:GetQueueUrl", "sqs:GetQueueAttributes", "sqs:SetQueueAttributes");

    private SqsQueuePolicyLockout() {
    }

    /**
     * Whether the queue policy of a queue {@code queueOwnerAccountId} owns has no say on {@code action} for
     * {@code principal}: one of the three actions, called by the root user of the owner's account, its root key or a
     * privileged session's.
     */
    public static boolean exempts(String action, RequestPrincipal principal, String queueOwnerAccountId) {
        return ACTIONS.contains(action)
                && principal != null
                && queueOwnerAccountId != null
                && AwsArnShapes.isAccountRoot(principal.arn())
                && queueOwnerAccountId.equals(AwsArnUtils.parse(principal.arn()).accountId());
    }
}
