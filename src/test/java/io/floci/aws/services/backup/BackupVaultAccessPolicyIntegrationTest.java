package io.floci.aws.services.backup;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.api.function.Executable;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.backup.BackupClient;
import software.amazon.awssdk.services.backup.model.BackupException;
import software.amazon.awssdk.services.backup.model.BackupJobState;
import software.amazon.awssdk.services.backup.model.ResourceNotFoundException;

import java.net.URI;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static org.awaitility.Awaitility.await;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Under IAM enforcement a backup vault's access policy takes part in the check of a call on the vault or on a recovery
 * point it holds, and AWS Backup refuses a call from another account whatever the policy allows.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class BackupVaultAccessPolicyIntegrationTest {

    private static final Region REGION = Region.US_EAST_1;

    @TestHTTPResource("/")
    URI baseUri;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void aVaultPolicyDenyingDeleteRecoveryPointRefusesAnAllowedCaller() {
        String account = account();
        String vault = "policy-vault-" + suffix();
        UserCredentials user = user(account, statement("Allow", "\"backup:*\"", "*"));

        try (BackupClient root = root(account); BackupClient backup = as(user)) {
            String point = recoveryPoint(root, account, vault);
            root.putBackupVaultAccessPolicy(request -> request.backupVaultName(vault)
                    .policy(denyDeleteRecoveryPoint(account)));

            refused(() -> backup.deleteRecoveryPoint(request -> request.backupVaultName(vault)
                    .recoveryPointArn(point)), "backup:DeleteRecoveryPoint");
            backup.describeRecoveryPoint(request -> request.backupVaultName(vault).recoveryPointArn(point));
            root.deleteRecoveryPoint(request -> request.backupVaultName(vault).recoveryPointArn(point));
        }
    }

    @Test
    void aVaultPolicyDenyingDeleteBackupVaultRefusesAnAllowedCaller() {
        String account = account();
        String vault = "policy-vault-" + suffix();
        UserCredentials user = user(account, statement("Allow", "\"backup:*\"", "*"));

        try (BackupClient root = root(account); BackupClient backup = as(user)) {
            vault(account, root, vault, Map.of());
            root.putBackupVaultAccessPolicy(request -> request.backupVaultName(vault).policy(
                    "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Deny\",\"Principal\":\"*\","
                            + "\"Action\":\"backup:DeleteBackupVault\",\"Resource\":\"*\",\"Condition\":"
                            + "{\"ArnNotEquals\":{\"aws:PrincipalArn\":\"arn:aws:iam::" + account + ":root\"}}}]}"));

            refused(() -> backup.deleteBackupVault(request -> request.backupVaultName(vault)),
                    "backup:DeleteBackupVault");
            backup.describeBackupVault(request -> request.backupVaultName(vault));
        }
    }

    @Test
    void aRecoveryPointIsGovernedByItsOwnVaultsPolicyAlone() {
        String account = account();
        String kept = "policy-kept-" + suffix();
        String open = "policy-open-" + suffix();
        UserCredentials user = user(account, statement("Allow", "\"backup:*\"", "*"));

        try (BackupClient root = root(account); BackupClient backup = as(user)) {
            recoveryPoint(root, account, kept);
            String point = recoveryPoint(root, account, open);
            root.putBackupVaultAccessPolicy(request -> request.backupVaultName(kept)
                    .policy(denyDeleteRecoveryPoint(account)));

            backup.deleteRecoveryPoint(request -> request.backupVaultName(open).recoveryPointArn(point));
            assertThat(root.listRecoveryPointsByBackupVault(request -> request.backupVaultName(open))
                    .recoveryPoints(), hasSize(0));
        }
    }

    @Test
    void aVaultPolicyAllowingAnotherAccountDoesNotLetItIn() {
        String owner = account();
        String other = account();
        String vault = "policy-vault-" + suffix();

        try (BackupClient root = root(owner)) {
            String arn = vault(owner, root, vault, Map.of("team", "ops"));
            root.putBackupVaultAccessPolicy(request -> request.backupVaultName(vault).policy(
                    "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\","
                            + "\"Principal\":{\"AWS\":\"arn:aws:iam::" + other + ":root\"},"
                            + "\"Action\":[\"backup:ListTags\",\"backup:TagResource\"],\"Resource\":\"*\"}]}"));
            UserCredentials user = user(other, statement("Allow", "\"backup:*\"", "*"));
            try (BackupClient backup = as(user)) {
                refused(() -> backup.listTags(request -> request.resourceArn(arn)), "backup:ListTags");
                refused(() -> backup.tagResource(request -> request.resourceArn(arn).tags(Map.of("team", "x"))),
                        "backup:TagResource");
            }
            assertThat(root.listTags(request -> request.resourceArn(arn)).tags(), equalTo(Map.of("team", "ops")));
        }
    }

    /** The Developer Guide's "Deny access to delete recovery points" policy, sparing the account's root. */
    private static String denyDeleteRecoveryPoint(String account) {
        return "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"DenyDeleteRecoveryPoint\","
                + "\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"backup:DeleteRecoveryPoint\","
                + "\"Resource\":\"*\",\"Condition\":{\"ArnNotEquals\":{\"aws:PrincipalArn\":"
                + "[\"arn:aws:iam::" + account + ":root\"]}}}]}";
    }

    /** Asserts {@code call} is refused as AWS Backup refuses a caller lacking {@code action}. */
    private static void refused(Executable call, String action) {
        BackupException error = assertThrows(BackupException.class, call);
        assertThat(error.statusCode(), equalTo(403));
        assertThat(error.awsErrorDetails().errorCode(), equalTo("AccessDeniedException"));
        assertThat(error.awsErrorDetails().errorMessage(), containsString(action));
    }

    /** A vault named {@code name} with {@code tags}, deleted afterwards, and its ARN. */
    private String vault(String account, BackupClient root, String name, Map<String, String> tags) {
        String arn = root.createBackupVault(request -> request.backupVaultName(name).backupVaultTags(tags))
                .backupVaultArn();
        afterwards(account, client -> {
            try {
                client.deleteBackupVault(request -> request.backupVaultName(name));
            } catch (ResourceNotFoundException alreadyDeleted) {
                // The test deleted it.
            }
        });
        return arn;
    }

    /**
     * A completed recovery point in {@code vault}, created with the vault on first use; the recovery points go with the
     * vault, which is deleted afterwards.
     */
    private String recoveryPoint(BackupClient root, String account, String vault) {
        boolean exists;
        try {
            root.describeBackupVault(request -> request.backupVaultName(vault));
            exists = true;
        } catch (ResourceNotFoundException missing) {
            exists = false;
        }
        if (!exists) {
            vault(account, root, vault, Map.of());
            afterwards(account, client -> client.listRecoveryPointsByBackupVault(request -> request
                    .backupVaultName(vault)).recoveryPoints().forEach(point -> client.deleteRecoveryPoint(request ->
                            request.backupVaultName(vault).recoveryPointArn(point.recoveryPointArn()))));
        }
        String job = root.startBackupJob(request -> request.backupVaultName(vault)
                .resourceArn("arn:aws:dynamodb:us-east-1:" + account + ":table/policy-" + suffix())
                .iamRoleArn("arn:aws:iam::" + account + ":role/backup")).backupJobId();
        await().atMost(Duration.ofSeconds(15)).pollInterval(Duration.ofMillis(100)).until(() ->
                root.describeBackupJob(request -> request.backupJobId(job)).state() == BackupJobState.COMPLETED);
        return root.describeBackupJob(request -> request.backupJobId(job)).recoveryPointArn();
    }

    /** Runs {@code action} as {@code account}'s root after the test, with a client of its own. */
    private void afterwards(String account, Consumer<BackupClient> action) {
        cleanup.register(() -> {
            try (BackupClient client = root(account)) {
                action.accept(client);
            }
        });
    }

    /** An IAM user of {@code account} holding {@code statements} inline; removed afterwards. */
    private UserCredentials user(String account, String statements) {
        String name = "policy-backup-" + suffix();
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), name);
        EnforcementFixtures.putUserPolicy(baseUri.getPort(), auth(account, "iam"), name, "backup",
                "{\"Version\":\"2012-10-17\",\"Statement\":[" + statements + "]}");
        return credentials;
    }

    private static String statement(String effect, String actions, String resource) {
        return "{\"Effect\":\"" + effect + "\",\"Action\":" + actions + ",\"Resource\":\"" + resource + "\"}";
    }

    private BackupClient as(UserCredentials user) {
        return AwsTestClients.create(BackupClient.builder(), user.accessKeyId(), user.secretAccessKey(), REGION,
                baseUri);
    }

    private BackupClient root(String account) {
        return AwsTestClients.create(BackupClient.builder(), account, REGION, baseUri);
    }

    private static String account() {
        return "6617" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private static String suffix() {
        return UUID.randomUUID().toString().substring(0, 8);
    }
}
