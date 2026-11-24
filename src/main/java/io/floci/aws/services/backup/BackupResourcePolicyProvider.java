package io.floci.aws.services.backup;

import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.services.iam.ResourcePolicyProvider;
import io.quarkus.vertx.http.runtime.CurrentVertxRequest;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Supplies a backup vault's access policy to IAM policy evaluation, for a call on the vault or on a recovery point it
 * holds, together with the account that owns the resource: the one in its ARN, also when the resource does not exist
 * or has no policy, so a call on another account's resource is judged as cross-account.
 *
 * <p>AWS Backup refuses every cross-account request but {@code backup:CopyIntoBackupVault} "regardless of the AWS
 * Backup vault's access policy" (Developer Guide, Vault access policies), so for any other action a caller of another
 * account is given no policy to be allowed by, and is refused for lacking the owner's allow.
 *
 * <p>A call on a recovery point checked on {@code *}, which the Service Reference's recovery point format leaves it
 * at by writing its account as a literal {@code *}, names no vault in the resource. Its vault is then the one the
 * request names in its path ({@code /backup-vaults/{backupVaultName}/recovery-points/{recoveryPointArn}}), whose policy
 * applies to it: AWS Backup's policies apply "to backup vaults and the resources they contain", as the Developer
 * Guide's policy denying {@code backup:DeleteRecoveryPoint} in a vault shows (Vault access policies).
 */
@ApplicationScoped
public class BackupResourcePolicyProvider implements ResourcePolicyProvider {

    private static final String NAMESPACE = "backup";
    private static final String CROSS_ACCOUNT_ACTION = "backup:CopyIntoBackupVault";
    /** The routes of a call on one recovery point of a vault: Describe, Delete, UpdateLifecycle, restore metadata. */
    private static final Pattern RECOVERY_POINT_PATH = Pattern.compile("^/backup-vaults/([^/]+)/recovery-points/[^/]+");

    private final BackupService backup;
    private final RegionResolver regionResolver;
    private final CurrentVertxRequest currentRequest;

    @Inject
    public BackupResourcePolicyProvider(BackupService backup, RegionResolver regionResolver,
                                        CurrentVertxRequest currentRequest) {
        this.backup = backup;
        this.regionResolver = regionResolver;
        this.currentRequest = currentRequest;
    }

    @Override
    public List<ResourcePolicy> getResourcePolicies(String credentialScope, String resourceArn) {
        return getResourcePolicies(credentialScope, null, resourceArn);
    }

    @Override
    public List<ResourcePolicy> getResourcePolicies(String credentialScope, String action, String resourceArn) {
        if (!NAMESPACE.equals(credentialScope)) {
            return List.of();
        }
        if ("*".equals(resourceArn)) {
            return requestedVaultArn().map(vaultArn -> getResourcePolicies(credentialScope, action, vaultArn))
                    .orElse(List.of());
        }
        Optional<AwsArnUtils.Arn> parsed = ResourcePolicyProvider.regionalArn(resourceArn, NAMESPACE);
        if (parsed.isEmpty() || parsed.get().resource().contains("*")) {
            return List.of();
        }
        String owner = parsed.get().accountId();
        boolean applies = owner.equals(regionResolver.getAccountId()) || CROSS_ACCOUNT_ACTION.equalsIgnoreCase(action);
        String policy = applies ? backup.findVaultAccessPolicy(resourceArn).orElse(null) : null;
        return List.of(new ResourcePolicy(policy, owner));
    }

    /** The ARN of the vault a call on one of its recovery points names in its path; empty for any other request. */
    private Optional<String> requestedVaultArn() {
        RoutingContext context = currentRequest == null ? null : currentRequest.getCurrent();
        if (context == null) {
            return Optional.empty();
        }
        Matcher matcher = RECOVERY_POINT_PATH.matcher(context.request().path());
        if (!matcher.find()) {
            return Optional.empty();
        }
        // A vault name is letters, digits, hyphens and underscores, which a path carries as they are.
        return Optional.of(regionResolver.buildArn(NAMESPACE, regionResolver.getRegion(),
                "backup-vault:" + matcher.group(1)));
    }
}
