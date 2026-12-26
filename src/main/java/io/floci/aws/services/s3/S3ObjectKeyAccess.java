package io.floci.aws.services.s3;

import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.services.iam.IamAuthorizedActions;
import io.floci.aws.services.iam.RoleResourceAccessAuthorizer;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.util.Optional;

/**
 * Decides whether a role a service writes an object as may have S3 use the KMS key the object is written under, as S3
 * asks KMS for each request the table gives the write action ({@link IamAuthorizedActions#forwarded}) on the role's
 * behalf: "If you've enabled encryption with your own KMS key for an S3 destination, your function's execution role
 * must also have permission to call kms:GenerateDataKey" (Lambda developer guide), and for an AWS IoT rule's s3 action
 * "the service must have permission to use the AWS KMS key on the caller's behalf" (AWS IoT developer guide). Each is
 * checked as the role's own request through S3 ({@link RoleResourceAccessAuthorizer#forwardedRefusal}).
 */
@ApplicationScoped
public class S3ObjectKeyAccess {

    private final RoleResourceAccessAuthorizer roleAccess;
    private final S3Service s3Service;

    @Inject
    public S3ObjectKeyAccess(RoleResourceAccessAuthorizer roleAccess, S3Service s3Service) {
        this.roleAccess = roleAccess;
        this.s3Service = s3Service;
    }

    /**
     * Returns why {@code roleArn} may not have S3 use the key {@code action}, such as {@code s3:PutObject}, writes
     * {@code key} of {@code bucket} under, the key the bucket's default encryption gives it, or nothing when it may or
     * the object is written under no KMS key. The request is made in the bucket's Region, or in {@code region} for a
     * bucket S3 does not hold. Runs in the request scope of the account S3 looks the bucket up from.
     */
    public Optional<String> writeRefusal(String roleArn, String action, String bucket, String key, String region) {
        S3Service.NamedKmsKey kmsKey = s3Service.creationKmsKey(bucket, key, null, null, false, null, null);
        if (kmsKey == null) {
            return Optional.empty();
        }
        String calledIn = s3Service.findBucketRegion(bucket).orElse(region);
        String account = AwsArnUtils.parse(roleArn).accountId();
        return IamAuthorizedActions.forwarded(action).stream()
                .map(use -> roleAccess.forwardedRefusal(roleArn, use, kmsKey.name(), account, calledIn,
                        s3Service.forwardedKmsRequest(use.context(), kmsKey)))
                .flatMap(Optional::stream)
                .findFirst();
    }
}
