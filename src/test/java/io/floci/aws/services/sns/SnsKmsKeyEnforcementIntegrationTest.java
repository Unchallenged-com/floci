package io.floci.aws.services.sns;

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
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.KeyState;
import software.amazon.awssdk.services.sns.SnsClient;
import software.amazon.awssdk.services.sns.model.KmsAccessDeniedException;
import software.amazon.awssdk.services.sns.model.KmsDisabledException;
import software.amazon.awssdk.services.sns.model.KmsInvalidStateException;
import software.amazon.awssdk.services.sns.model.KmsNotFoundException;
import software.amazon.awssdk.services.sns.model.PublishBatchRequestEntry;
import software.amazon.awssdk.services.sns.model.SnsException;

import java.net.URI;
import java.util.Map;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Under IAM enforcement, a publisher to a topic encrypted with a KMS key needs that key's permissions of its own, and
 * the key has to exist and be enabled: "The publisher must have the kms:GenerateDataKey* and kms:Decrypt permissions
 * for the AWS KMS key" (Amazon SNS Developer Guide, Managing Amazon SNS encryption keys and costs). SNS answers with
 * the {@code KMS*} errors its API reference lists for Publish.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class SnsKmsKeyEnforcementIntegrationTest {

    private static final String ACCOUNT = "000000002743";
    private static final Region REGION = Region.US_EAST_1;
    private static final String PUBLISH = "{\"Effect\":\"Allow\",\"Action\":\"sns:Publish\",\"Resource\":\"*\"}";

    @TestHTTPResource("/")
    URI endpoint;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void aPublisherNeedsGenerateDataKeyAndDecryptOnTheTopicsKey() {
        try (SnsClient admin = sns(); KmsClient kms = kms()) {
            String keyArn = customerKey(kms);
            String topicArn = topic(admin, keyArn);

            refused(KmsAccessDeniedException.class, "KMSAccessDenied",
                    () -> publisher(PUBLISH).publish(r -> r.topicArn(topicArn).message("no key access")));
            refused(KmsAccessDeniedException.class, "KMSAccessDenied",
                    () -> publisher(PUBLISH, keyAccess(keyArn, "kms:Decrypt"))
                            .publish(r -> r.topicArn(topicArn).message("no data key")));
            refused(KmsAccessDeniedException.class, "KMSAccessDenied",
                    () -> publisher(PUBLISH, keyAccess(keyArn, "kms:GenerateDataKey*"))
                            .publish(r -> r.topicArn(topicArn).message("no decrypt")));

            publisher(PUBLISH, keyAccess(keyArn, "kms:GenerateDataKey*", "kms:Decrypt"))
                    .publish(r -> r.topicArn(topicArn).message("allowed"));
        }
    }

    @Test
    void aBatchIsRefusedAsAWholeWithoutTheKeysPermissions() {
        try (SnsClient admin = sns(); KmsClient kms = kms()) {
            String keyArn = customerKey(kms);
            String topicArn = topic(admin, keyArn);
            PublishBatchRequestEntry entry = PublishBatchRequestEntry.builder().id("one").message("b").build();

            refused(KmsAccessDeniedException.class, "KMSAccessDenied",
                    () -> publisher(PUBLISH).publishBatch(r -> r.topicArn(topicArn).publishBatchRequestEntries(entry)));
            assertEquals(1, publisher(PUBLISH, keyAccess(keyArn, "kms:GenerateDataKey", "kms:Decrypt"))
                    .publishBatch(r -> r.topicArn(topicArn).publishBatchRequestEntries(entry)).successful().size());
        }
    }

    @Test
    void aDisabledKeyRefusesThePublishWhateverThePolicies() {
        try (SnsClient admin = sns(); KmsClient kms = kms()) {
            String keyArn = customerKey(kms);
            String topicArn = topic(admin, keyArn);
            SnsClient publisher = publisher(PUBLISH, keyAccess(keyArn, "kms:GenerateDataKey", "kms:Decrypt"));
            kms.disableKey(r -> r.keyId(keyArn));

            refused(KmsDisabledException.class, "KMSDisabled",
                    () -> publisher.publish(r -> r.topicArn(topicArn).message("disabled")));
            kms.enableKey(r -> r.keyId(keyArn));
            publisher.publish(r -> r.topicArn(topicArn).message("enabled again"));
        }
    }

    @Test
    void aKeyPendingDeletionRefusesThePublishAsAnInvalidState() {
        try (SnsClient admin = sns(); KmsClient kms = kms()) {
            String keyArn = customerKey(kms);
            String topicArn = topic(admin, keyArn);
            kms.scheduleKeyDeletion(r -> r.keyId(keyArn).pendingWindowInDays(7));

            refused(KmsInvalidStateException.class, "KMSInvalidState",
                    () -> publisher(PUBLISH, keyAccess(keyArn, "kms:GenerateDataKey", "kms:Decrypt"))
                            .publish(r -> r.topicArn(topicArn).message("pending deletion")));
        }
    }

    @Test
    void aKeyThatDoesNotExistRefusesThePublish() {
        try (SnsClient admin = sns()) {
            String topicArn = topic(admin, "alias/no-such-key-" + UUID.randomUUID());

            refused(KmsNotFoundException.class, "KMSNotFound",
                    () -> publisher(PUBLISH, keyAccess("*", "kms:GenerateDataKey", "kms:Decrypt"))
                            .publish(r -> r.topicArn(topicArn).message("missing key")));
        }
    }

    @Test
    void theAwsManagedKeyNeedsNoKeyPermissionOfTheCallers() {
        try (SnsClient admin = sns()) {
            String topicArn = topic(admin, "alias/aws/sns");

            publisher(PUBLISH).publish(r -> r.topicArn(topicArn).message("managed key"));
        }
    }

    @Test
    void aTopicWithoutAKmsKeyNeedsNoKeyPermission() {
        try (SnsClient admin = sns()) {
            String topicArn = admin.createTopic(r -> r.name("plain-" + UUID.randomUUID())).topicArn();
            cleanup.register(() -> {
                try (SnsClient owner = sns()) {
                    owner.deleteTopic(r -> r.topicArn(topicArn));
                }
            });

            publisher(PUBLISH).publish(r -> r.topicArn(topicArn).message("plain"));
        }
    }

    private static <T extends SnsException> void refused(Class<T> type, String code, Executable call) {
        T error = assertThrows(type, call);
        assertEquals(code, error.awsErrorDetails().errorCode());
        assertEquals(400, error.statusCode());
    }

    private String customerKey(KmsClient kms) {
        String keyArn = kms.createKey(r -> r.description("sns sse-kms")).keyMetadata().arn();
        cleanup.register(() -> {
            try (KmsClient owner = kms()) {
                if (owner.describeKey(r -> r.keyId(keyArn)).keyMetadata().keyState() != KeyState.PENDING_DELETION) {
                    owner.scheduleKeyDeletion(r -> r.keyId(keyArn).pendingWindowInDays(7));
                }
            }
        });
        return keyArn;
    }

    private String topic(SnsClient admin, String keyId) {
        String topicArn = admin.createTopic(r -> r.name("sse-kms-" + UUID.randomUUID())
                .attributes(Map.of("KmsMasterKeyId", keyId))).topicArn();
        cleanup.register(() -> {
            try (SnsClient owner = sns()) {
                owner.deleteTopic(r -> r.topicArn(topicArn));
            }
        });
        return topicArn;
    }

    private static String keyAccess(String keyArn, String... actions) {
        return "{\"Effect\":\"Allow\",\"Action\":[\"" + String.join("\",\"", actions) + "\"],\"Resource\":\""
                + keyArn + "\"}";
    }

    private SnsClient publisher(String... statements) {
        String name = "sse-kms-" + UUID.randomUUID();
        String authorization = auth(ACCOUNT, "iam");
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, endpoint.getPort(), authorization, name);
        EnforcementFixtures.putUserPolicy(endpoint.getPort(), authorization, name, "p",
                "{\"Version\":\"2012-10-17\",\"Statement\":[" + String.join(",", statements) + "]}");
        SnsClient client = AwsTestClients.create(SnsClient.builder(), credentials.accessKeyId(),
                credentials.secretAccessKey(), REGION, endpoint);
        cleanup.register(client::close);
        return client;
    }

    private SnsClient sns() {
        return AwsTestClients.create(SnsClient.builder(), ACCOUNT, REGION, endpoint);
    }

    private KmsClient kms() {
        return AwsTestClients.create(KmsClient.builder(), ACCOUNT, REGION, endpoint);
    }
}
