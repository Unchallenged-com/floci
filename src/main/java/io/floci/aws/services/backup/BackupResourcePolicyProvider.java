package io.floci.aws.services.backup;

import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.services.iam.ResourcePolicyProvider;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tools.jackson.databind.ObjectMapper;

import java.util.List;
import java.util.Optional;

/**
 * Supplies the access policy AWS Backup holds on a backup vault to IAM policy evaluation, for a call on the vault or
 * on a recovery point it holds, owned by the account its ARN names.
 *
 * <p>AWS Backup rejects every cross-account request but {@code backup:CopyIntoBackupVault} "regardless of the AWS
 * Backup vault's access policy" (Developer Guide, Vault access policies), so for any other action a caller of another
 * account is given no policy: the request is then judged as cross-account with no allow from the owner, and refused.
 */
@ApplicationScoped
public class BackupResourcePolicyProvider implements ResourcePolicyProvider {

    private static final String CROSS_ACCOUNT_ACTION = "backup:CopyIntoBackupVault";

    private final BackupService backup;
    private final ObjectMapper objectMapper;
    private final RegionResolver regionResolver;

    @Inject
    public BackupResourcePolicyProvider(BackupService backup, ObjectMapper objectMapper,
                                        RegionResolver regionResolver) {
        this.backup = backup;
        this.objectMapper = objectMapper;
        this.regionResolver = regionResolver;
    }

    @Override
    public List<ResourcePolicy> getResourcePolicies(String credentialScope, String resourceArn) {
        return ResourcePolicyProvider.regionalArn(resourceArn, "backup").isEmpty() ? List.of()
                : ResourcePolicyProvider.attached(objectMapper, resourceArn,
                        backup.storedAccessPolicy(resourceArn).orElse(null));
    }

    @Override
    public List<ResourcePolicy> getResourcePolicies(String credentialScope, String action, String resourceArn) {
        Optional<AwsArnUtils.Arn> arn = ResourcePolicyProvider.regionalArn(resourceArn, "backup");
        if (arn.isPresent() && !arn.get().accountId().equals(regionResolver.getAccountId())
                && !CROSS_ACCOUNT_ACTION.equalsIgnoreCase(action)) {
            return List.of();
        }
        return getResourcePolicies(credentialScope, resourceArn);
    }
}
