package io.floci.aws.services.sqs;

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
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.KmsAccessDeniedException;
import software.amazon.awssdk.services.sqs.model.KmsDisabledException;
import software.amazon.awssdk.services.sqs.model.KmsInvalidStateException;
import software.amazon.awssdk.services.sqs.model.KmsNotFoundException;
import software.amazon.awssdk.services.sqs.model.QueueAttributeName;
import software.amazon.awssdk.services.sqs.model.SendMessageBatchRequestEntry;
import software.amazon.awssdk.services.sqs.model.SqsException;

import java.net.URI;
import java.util.Map;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Under IAM enforcement, a producer sending to a queue encrypted with a KMS key, and a consumer receiving from one,
 * need that key's permissions of their own, and the key has to exist and be enabled: "the producer must have the
 * kms:Decrypt and kms:GenerateDataKey permissions for the KMS key", and "the consumer must have the kms:Decrypt
 * permission for any KMS key that is used to encrypt the messages in the specified queue" (Amazon SQS Developer
 * Guide, Amazon SQS Key management). SQS answers with the {@code Kms*} errors its API reference lists.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class SqsKmsKeyEnforcementIntegrationTest {

    private static final String ACCOUNT = "000000001743";
    private static final Region REGION = Region.US_EAST_1;
    private static final String SEND = "{\"Effect\":\"Allow\",\"Action\":\"sqs:SendMessage\",\"Resource\":\"*\"}";
    private static final String RECEIVE = "{\"Effect\":\"Allow\",\"Action\":\"sqs:ReceiveMessage\",\"Resource\":\"*\"}";

    @TestHTTPResource("/")
    URI endpoint;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void aProducerNeedsGenerateDataKeyAndDecryptOnTheQueuesKey() {
        try (SqsClient admin = sqs(); KmsClient kms = kms()) {
            String keyArn = customerKey(kms);
            String url = queue(admin, keyArn);

            refused(KmsAccessDeniedException.class, "KmsAccessDenied",
                    () -> producer(SEND).sendMessage(r -> r.queueUrl(url).messageBody("no key access")));
            refused(KmsAccessDeniedException.class, "KmsAccessDenied",
                    () -> producer(SEND, keyAccess(keyArn, "kms:GenerateDataKey"))
                            .sendMessage(r -> r.queueUrl(url).messageBody("no decrypt")));
            refused(KmsAccessDeniedException.class, "KmsAccessDenied",
                    () -> producer(SEND, keyAccess(keyArn, "kms:Decrypt"))
                            .sendMessage(r -> r.queueUrl(url).messageBody("no data key")));

            producer(SEND, keyAccess(keyArn, "kms:GenerateDataKey", "kms:Decrypt"))
                    .sendMessage(r -> r.queueUrl(url).messageBody("allowed"));
            assertEquals("allowed", admin.receiveMessage(r -> r.queueUrl(url)).messages().getFirst().body());
        }
    }

    @Test
    void aBatchIsRefusedAsAWholeWithoutTheKeysPermissions() {
        try (SqsClient admin = sqs(); KmsClient kms = kms()) {
            String keyArn = customerKey(kms);
            String url = queue(admin, keyArn);
            SendMessageBatchRequestEntry entry = SendMessageBatchRequestEntry.builder().id("one").messageBody("b").build();

            refused(KmsAccessDeniedException.class, "KmsAccessDenied",
                    () -> producer(SEND).sendMessageBatch(r -> r.queueUrl(url).entries(entry)));
            assertEquals(1, producer(SEND, keyAccess(keyArn, "kms:GenerateDataKey", "kms:Decrypt"))
                    .sendMessageBatch(r -> r.queueUrl(url).entries(entry)).successful().size());
        }
    }

    @Test
    void aConsumerNeedsDecryptOnTheQueuesKey() {
        try (SqsClient admin = sqs(); KmsClient kms = kms()) {
            String keyArn = customerKey(kms);
            String url = queue(admin, keyArn);
            admin.sendMessage(r -> r.queueUrl(url).messageBody("for the consumer"));

            refused(KmsAccessDeniedException.class, "KmsAccessDenied",
                    () -> producer(RECEIVE).receiveMessage(r -> r.queueUrl(url)));
            assertEquals("for the consumer", producer(RECEIVE, keyAccess(keyArn, "kms:Decrypt"))
                    .receiveMessage(r -> r.queueUrl(url)).messages().getFirst().body());
        }
    }

    /**
     * SQS reaches KMS as the caller from its own endpoint, which a policy limiting the key to SQS names with
     * {@code kms:ViaService}.
     */
    @Test
    void aKeyGrantLimitedToSqsByViaServiceIsHonored() {
        try (SqsClient admin = sqs(); KmsClient kms = kms()) {
            String keyArn = customerKey(kms);
            String url = queue(admin, keyArn);
            String viaSqs = """
                    {"Effect":"Allow","Action":["kms:GenerateDataKey","kms:Decrypt"],"Resource":"%s",
                     "Condition":{"StringEquals":{"kms:ViaService":"sqs.%s.amazonaws.com"}}}""".formatted(keyArn, REGION);
            String viaSns = viaSqs.replace("\"sqs.", "\"sns.");

            refused(KmsAccessDeniedException.class, "KmsAccessDenied",
                    () -> producer(SEND, viaSns).sendMessage(r -> r.queueUrl(url).messageBody("through sns")));
            producer(SEND, viaSqs).sendMessage(r -> r.queueUrl(url).messageBody("through sqs"));
        }
    }

    @Test
    void aDisabledKeyRefusesTheSendWhateverThePolicies() {
        try (SqsClient admin = sqs(); KmsClient kms = kms()) {
            String keyArn = customerKey(kms);
            String url = queue(admin, keyArn);
            SqsClient producer = producer(SEND, keyAccess(keyArn, "kms:GenerateDataKey", "kms:Decrypt"));
            kms.disableKey(r -> r.keyId(keyArn));

            refused(KmsDisabledException.class, "KmsDisabled",
                    () -> producer.sendMessage(r -> r.queueUrl(url).messageBody("disabled")));
            kms.enableKey(r -> r.keyId(keyArn));
            producer.sendMessage(r -> r.queueUrl(url).messageBody("enabled again"));
        }
    }

    @Test
    void aKeyPendingDeletionRefusesTheSendAsAnInvalidState() {
        try (SqsClient admin = sqs(); KmsClient kms = kms()) {
            String keyArn = customerKey(kms);
            String url = queue(admin, keyArn);
            kms.scheduleKeyDeletion(r -> r.keyId(keyArn).pendingWindowInDays(7));

            refused(KmsInvalidStateException.class, "KmsInvalidState",
                    () -> producer(SEND, keyAccess(keyArn, "kms:GenerateDataKey", "kms:Decrypt"))
                            .sendMessage(r -> r.queueUrl(url).messageBody("pending deletion")));
        }
    }

    @Test
    void aKeyThatDoesNotExistRefusesTheSend() {
        try (SqsClient admin = sqs()) {
            String url = queue(admin, "alias/no-such-key-" + UUID.randomUUID());

            refused(KmsNotFoundException.class, "KmsNotFound",
                    () -> producer(SEND, keyAccess("*", "kms:GenerateDataKey", "kms:Decrypt"))
                            .sendMessage(r -> r.queueUrl(url).messageBody("missing key")));
        }
    }

    /**
     * "The policy for this KMS key includes permissions for all principals in the account (that are authorized to
     * use Amazon SQS) to use encrypted queues" (Amazon SQS Key management): the AWS managed key needs no KMS
     * permission of the caller's.
     */
    @Test
    void theAwsManagedKeyNeedsNoKeyPermissionOfTheCallers() {
        try (SqsClient admin = sqs()) {
            String url = queue(admin, "alias/aws/sqs");

            producer(SEND).sendMessage(r -> r.queueUrl(url).messageBody("managed key"));
            assertEquals("managed key", producer(RECEIVE).receiveMessage(r -> r.queueUrl(url)).messages()
                    .getFirst().body());
        }
    }

    @Test
    void aQueueWithoutAKmsKeyNeedsNoKeyPermission() {
        try (SqsClient admin = sqs()) {
            String url = admin.createQueue(r -> r.queueName("sse-sqs-" + UUID.randomUUID())
                    .attributes(Map.of(QueueAttributeName.SQS_MANAGED_SSE_ENABLED, "true"))).queueUrl();
            cleanup.register(() -> {
                try (SqsClient owner = sqs()) {
                    owner.deleteQueue(r -> r.queueUrl(url));
                }
            });

            producer(SEND).sendMessage(r -> r.queueUrl(url).messageBody("sse-sqs"));
        }
    }

    private static <T extends SqsException> void refused(Class<T> type, String code, Executable call) {
        T error = assertThrows(type, call);
        assertEquals(code, error.awsErrorDetails().errorCode());
        assertEquals(400, error.statusCode());
    }

    private String customerKey(KmsClient kms) {
        String keyArn = kms.createKey(r -> r.description("sqs sse-kms")).keyMetadata().arn();
        cleanup.register(() -> {
            try (KmsClient owner = kms()) {
                if (owner.describeKey(r -> r.keyId(keyArn)).keyMetadata().keyState() != KeyState.PENDING_DELETION) {
                    owner.scheduleKeyDeletion(r -> r.keyId(keyArn).pendingWindowInDays(7));
                }
            }
        });
        return keyArn;
    }

    private String queue(SqsClient admin, String keyId) {
        String url = admin.createQueue(r -> r.queueName("sse-kms-" + UUID.randomUUID())
                .attributes(Map.of(QueueAttributeName.KMS_MASTER_KEY_ID, keyId))).queueUrl();
        cleanup.register(() -> {
            try (SqsClient owner = sqs()) {
                owner.deleteQueue(r -> r.queueUrl(url));
            }
        });
        return url;
    }

    private static String keyAccess(String keyArn, String... actions) {
        return "{\"Effect\":\"Allow\",\"Action\":[\"" + String.join("\",\"", actions) + "\"],\"Resource\":\""
                + keyArn + "\"}";
    }

    private SqsClient producer(String... statements) {
        String name = "sse-kms-" + UUID.randomUUID();
        String authorization = auth(ACCOUNT, "iam");
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, endpoint.getPort(), authorization, name);
        EnforcementFixtures.putUserPolicy(endpoint.getPort(), authorization, name, "p",
                "{\"Version\":\"2012-10-17\",\"Statement\":[" + String.join(",", statements) + "]}");
        SqsClient client = AwsTestClients.create(SqsClient.builder(), credentials.accessKeyId(),
                credentials.secretAccessKey(), REGION, endpoint);
        cleanup.register(client::close);
        return client;
    }

    private SqsClient sqs() {
        return AwsTestClients.create(SqsClient.builder(), ACCOUNT, REGION, endpoint);
    }

    private KmsClient kms() {
        return AwsTestClients.create(KmsClient.builder(), ACCOUNT, REGION, endpoint);
    }
}
