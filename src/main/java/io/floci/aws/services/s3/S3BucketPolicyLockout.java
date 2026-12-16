package io.floci.aws.services.s3;

import io.floci.aws.core.common.AwsArnShapes;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.services.iam.RequestPrincipal;

import java.util.Set;

/**
 * The calls a bucket policy cannot refuse the bucket owner's root user. The PutBucketPolicy API reference: "To ensure
 * that bucket owners don't inadvertently lock themselves out of their own buckets, the root principal in a bucket
 * owner's AWS account can perform the GetBucketPolicy, PutBucketPolicy, and DeleteBucketPolicy API actions, even if
 * their bucket policy explicitly denies the root principal's access. Bucket owner root principals can only be blocked
 * from performing these API actions by VPC endpoint policies and AWS Organizations policies." Both of S3's checks of
 * a bucket policy, its own and IAM enforcement's, leave the policy out of such a call; service control policies still
 * apply.
 */
public final class S3BucketPolicyLockout {

    private static final Set<String> ACTIONS =
            Set.of("s3:GetBucketPolicy", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy");

    private S3BucketPolicyLockout() {
    }

    /**
     * Whether the bucket policy of a bucket {@code bucketOwnerAccountId} owns has no say on {@code action} for
     * {@code principal}: one of the three actions, called by the root user of the owner's account, its root key or a
     * privileged session's.
     */
    public static boolean exempts(String action, RequestPrincipal principal, String bucketOwnerAccountId) {
        return ACTIONS.contains(action)
                && principal != null
                && bucketOwnerAccountId != null
                && AwsArnShapes.isAccountRoot(principal.arn())
                && bucketOwnerAccountId.equals(AwsArnUtils.parse(principal.arn()).accountId());
    }
}
