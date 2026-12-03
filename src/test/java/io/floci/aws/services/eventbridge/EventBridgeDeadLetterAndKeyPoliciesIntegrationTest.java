package io.floci.aws.services.eventbridge;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.eventbridge.EventBridgeClient;
import software.amazon.awssdk.services.eventbridge.model.DeadLetterConfig;
import software.amazon.awssdk.services.eventbridge.model.PutEventsResponse;
import software.amazon.awssdk.services.eventbridge.model.Target;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.sns.SnsClient;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.Message;
import software.amazon.awssdk.services.sqs.model.MessageSystemAttributeName;
import software.amazon.awssdk.services.sqs.model.QueueAttributeName;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * With IAM enforcement on, EventBridge sends a failed event to a target's dead-letter queue, and uses a customer
 * managed KMS key, only as far as the queue's policy and the key's policy let {@code events.amazonaws.com}.
 *
 * <ul>
 *   <li>"To successfully deliver events to the queue, EventBridge must have permission to do so", granted by a queue
 *   policy that allows {@code events.amazonaws.com} {@code sqs:SendMessage} with {@code aws:SourceArn} the rule
 *   (EventBridge User Guide, "Using dead-letter queues to process undelivered events in EventBridge").</li>
 *   <li>"If your Amazon SQS queue is encrypted, you must create a customer-managed KMS key and include the following
 *   permission section in your KMS key policy", {@code kms:Decrypt} and {@code kms:GenerateDataKey} for
 *   {@code events.amazonaws.com}, and the same for an encrypted SNS topic (EventBridge User Guide, "Troubleshooting
 *   Amazon EventBridge").</li>
 *   <li>"If you use a customer managed key in your account to protect your EventBridge resources, the policies on that
 *   KMS key must give EventBridge permission to use it on your behalf" (EventBridge User Guide, "Authorizing
 *   EventBridge to use a customer managed key"); an event EventBridge cannot encrypt or decrypt on the bus goes no
 *   further than the bus's own dead-letter queue (EventBridge User Guide, "Using dead-letter queues to capture
 *   encrypted event errors in EventBridge").</li>
 * </ul>
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class EventBridgeDeadLetterAndKeyPoliciesIntegrationTest {

    private static final String ACCOUNT = "000000001712";
    private static final String OTHER_RULE = "arn:aws:events:us-east-1:" + ACCOUNT + ":rule/another-rule";
    private static final String ROOT = "arn:aws:iam::" + ACCOUNT + ":root";

    @TestHTTPResource("/")
    URI endpoint;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    private EventBridgeClient events;
    private SqsClient sqs;
    private SnsClient sns;
    private KmsClient kms;
    private String suffix;

    @BeforeEach
    void setUp() {
        suffix = UUID.randomUUID().toString().substring(0, 8);
        events = AwsTestClients.create(EventBridgeClient.builder(), ACCOUNT, Region.US_EAST_1, endpoint);
        sqs = AwsTestClients.create(SqsClient.builder(), ACCOUNT, Region.US_EAST_1, endpoint);
        sns = AwsTestClients.create(SnsClient.builder(), ACCOUNT, Region.US_EAST_1, endpoint);
        kms = AwsTestClients.create(KmsClient.builder(), ACCOUNT, Region.US_EAST_1, endpoint);
        cleanup.register(events::close);
        cleanup.register(sqs::close);
        cleanup.register(sns::close);
        cleanup.register(kms::close);
    }

    // ── The target's dead-letter queue ──────────────────────────────────────────

    @Test
    void aDeadLetterQueueWithoutAPolicyDoesNotTakeTheFailedEvent() {
        String rule = rule("default");
        Queue deadLetters = queue("dlq-no-policy-", null);
        target(rule, "default", queue("refusing-", null).arn(), deadLetters.arn());

        send("default");

        assertEquals(List.of(), deadLetters.receive());
    }

    @Test
    void aDeadLetterQueueThatAllowsEventBridgeForAnotherRuleDoesNotTakeTheFailedEvent() {
        String rule = rule("default");
        Queue deadLetters = queue("dlq-other-rule-", null);
        deadLetters.allowEventBridge(OTHER_RULE);
        target(rule, "default", queue("refusing-", null).arn(), deadLetters.arn());

        send("default");

        assertEquals(List.of(), deadLetters.receive());
    }

    @Test
    void aDeadLetterQueueThatAllowsEventBridgeForTheRuleTakesTheFailedEvent() {
        String rule = rule("default");
        Queue deadLetters = queue("dlq-allowed-", null);
        deadLetters.allowEventBridge(rule);
        target(rule, "default", queue("refusing-", null).arn(), deadLetters.arn());

        send("default");

        assertRefused(deadLetters, "NO_PERMISSIONS");
    }

    @Test
    void aDeadLetterQueueEncryptedWithAKeyThatDoesNotAllowEventBridgeDoesNotTakeTheFailedEvent() {
        String rule = rule("default");
        Queue deadLetters = queue("dlq-key-refusing-", key(rootOnly()));
        deadLetters.allowEventBridge(rule);
        target(rule, "default", queue("refusing-", null).arn(), deadLetters.arn());

        send("default");

        assertEquals(List.of(), deadLetters.receive());
    }

    @Test
    void aDeadLetterQueueEncryptedWithAKeyThatAllowsEventBridgeTakesTheFailedEvent() {
        String rule = rule("default");
        Queue deadLetters = queue("dlq-key-allowing-", key(allowingEventBridge(null)));
        deadLetters.allowEventBridge(rule);
        target(rule, "default", queue("refusing-", null).arn(), deadLetters.arn());

        send("default");

        assertRefused(deadLetters, "NO_PERMISSIONS");
    }

    // ── An encrypted target queue or topic ──────────────────────────────────────

    @Test
    void aQueueEncryptedWithAKeyThatAllowsEventBridgeReceivesTheEvent() {
        String rule = rule("default");
        Queue target = queue("key-allowing-", key(allowingEventBridge(null)));
        target.allowEventBridge(rule);
        target(rule, "default", target.arn(), null);

        send("default");

        assertDelivered(target);
    }

    @Test
    void aQueueEncryptedWithAKeyThatDoesNotAllowEventBridgeDoesNotReceiveTheEvent() {
        String rule = rule("default");
        Queue target = queue("key-refusing-", key(rootOnly()));
        target.allowEventBridge(rule);
        Queue deadLetters = deadLetterQueue(rule);
        target(rule, "default", target.arn(), deadLetters.arn());

        send("default");

        assertEquals(List.of(), target.receive());
        assertRefused(deadLetters, "NO_PERMISSIONS");
    }

    @Test
    void aQueueEncryptedWithTheAwsManagedKeyDoesNotReceiveTheEvent() {
        String rule = rule("default");
        Queue target = queue("aws-managed-key-", "alias/aws/sqs");
        target.allowEventBridge(rule);
        Queue deadLetters = deadLetterQueue(rule);
        target(rule, "default", target.arn(), deadLetters.arn());

        send("default");

        assertEquals(List.of(), target.receive());
        assertRefused(deadLetters, "NO_PERMISSIONS");
    }

    @Test
    void aQueueEncryptedWithADisabledKeyDoesNotReceiveTheEvent() {
        String rule = rule("default");
        String key = key(allowingEventBridge(null));
        kms.disableKey(request -> request.keyId(key));
        Queue target = queue("key-disabled-", key);
        target.allowEventBridge(rule);
        Queue deadLetters = deadLetterQueue(rule);
        target(rule, "default", target.arn(), deadLetters.arn());

        send("default");

        assertEquals(List.of(), target.receive());
        assertEquals(1, deadLetters.receive().size());
    }

    @Test
    void aTopicEncryptedWithAKeyThatDoesNotAllowEventBridgeDoesNotTakeTheEvent() {
        String rule = rule("default");
        String key = key(rootOnly());
        String topicArn = sns.createTopic(request -> request.name("key-refusing-" + suffix)
                .attributes(Map.of("KmsMasterKeyId", key))).topicArn();
        cleanup.register(() -> sns.deleteTopic(request -> request.topicArn(topicArn)));
        sns.setTopicAttributes(request -> request.topicArn(topicArn).attributeName("Policy").attributeValue("""
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                 "Principal":{"Service":"events.amazonaws.com"},"Action":"sns:Publish","Resource":"%s"}]}"""
                .formatted(topicArn)));
        Queue deadLetters = deadLetterQueue(rule);
        target(rule, "default", topicArn, deadLetters.arn());

        send("default");

        assertRefused(deadLetters, "NO_PERMISSIONS");
    }

    // ── An event bus encrypted with a customer managed key ──────────────────────

    @Test
    void aBusEncryptedWithAKeyThatAllowsEventBridgeForTheBusDeliversTheEvent() {
        String busArn = busArnOf("allowed-");
        bus(busArn, key(allowingEventBridge(busArn)));
        Queue target = deliveredTo(busArn);

        send(busName(busArn));

        assertDelivered(target);
    }

    @Test
    void aBusEncryptedWithAKeyThatDoesNotAllowEventBridgeDeliversNothing() {
        String busArn = busArnOf("refused-");
        bus(busArn, key(rootOnly()));
        Queue target = deliveredTo(busArn);

        send(busName(busArn));

        assertEquals(List.of(), target.receive());
    }

    @Test
    void aBusEncryptedWithAKeyThatAllowsEventBridgeForAnotherBusDeliversNothing() {
        String busArn = busArnOf("other-bus-");
        bus(busArn, key(allowingEventBridge("arn:aws:events:us-east-1:" + ACCOUNT + ":event-bus/another-bus")));
        Queue target = deliveredTo(busArn);

        send(busName(busArn));

        assertEquals(List.of(), target.receive());
    }

    @Test
    void aBusEncryptedWithADisabledKeyDeliversNothing() {
        String busArn = busArnOf("disabled-");
        String key = key(allowingEventBridge(busArn));
        bus(busArn, key);
        kms.disableKey(request -> request.keyId(key));
        Queue target = deliveredTo(busArn);

        send(busName(busArn));

        assertEquals(List.of(), target.receive());
    }

    // ── Fixtures ────────────────────────────────────────────────────────────────

    private String busArnOf(String prefix) {
        return "arn:aws:events:us-east-1:" + ACCOUNT + ":event-bus/" + prefix + suffix;
    }

    private static String busName(String busArn) {
        return busArn.substring(busArn.lastIndexOf('/') + 1);
    }

    private void bus(String busArn, String keyArn) {
        String name = busName(busArn);
        events.createEventBus(request -> request.name(name).kmsKeyIdentifier(keyArn));
        cleanup.register(() -> events.deleteEventBus(request -> request.name(name)));
    }

    /** A rule on the bus, and a queue that lets EventBridge deliver its events. */
    private Queue deliveredTo(String busArn) {
        String rule = rule(busName(busArn));
        Queue target = queue("bus-target-", null);
        target.allowEventBridge(rule);
        target(rule, busName(busArn), target.arn(), null);
        return target;
    }

    private String rule(String bus) {
        String name = "rule-" + UUID.randomUUID().toString().substring(0, 8);
        String arn = events.putRule(request -> request.name(name).eventBusName(bus)
                .eventPattern("{\"source\":[\"keys." + suffix + "\"]}")).ruleArn();
        cleanup.register(() -> events.deleteRule(request -> request.name(name).eventBusName(bus)));
        return arn;
    }

    private void target(String ruleArn, String bus, String arn, String deadLetterArn) {
        String name = ruleArn.substring(ruleArn.lastIndexOf('/') + 1);
        Target.Builder target = Target.builder().id("target").arn(arn);
        if (deadLetterArn != null) {
            target.deadLetterConfig(DeadLetterConfig.builder().arn(deadLetterArn).build());
        }
        events.putTargets(request -> request.rule(name).eventBusName(bus).targets(target.build()));
        cleanup.register(() -> events.removeTargets(request -> request.rule(name).eventBusName(bus).ids("target")));
    }

    private void send(String bus) {
        PutEventsResponse put = events.putEvents(request -> request.entries(entry -> entry.eventBusName(bus)
                .source("keys." + suffix).detailType("delivered").detail("{}")));
        assertEquals(0, put.failedEntryCount());
        assertTrue(put.entries().getFirst().eventId() != null);
    }

    private Queue deadLetterQueue(String ruleArn) {
        Queue queue = queue("dead-letters-", null);
        queue.allowEventBridge(ruleArn);
        return queue;
    }

    private Queue queue(String prefix, String kmsKeyId) {
        Map<QueueAttributeName, String> attributes = kmsKeyId == null
                ? Map.of() : Map.of(QueueAttributeName.KMS_MASTER_KEY_ID, kmsKeyId);
        String url = sqs.createQueue(request -> request.queueName(prefix + suffix).attributes(attributes)).queueUrl();
        cleanup.register(() -> sqs.deleteQueue(request -> request.queueUrl(url)));
        String arn = sqs.getQueueAttributes(request -> request.queueUrl(url)
                .attributeNames(QueueAttributeName.QUEUE_ARN)).attributes().get(QueueAttributeName.QUEUE_ARN);
        return new Queue(url, arn);
    }

    private String key(String policy) {
        String arn = kms.createKey(request -> request.policy(policy)).keyMetadata().arn();
        cleanup.register(() -> kms.scheduleKeyDeletion(request -> request.keyId(arn).pendingWindowInDays(7)));
        return arn;
    }

    private static String rootOnly() {
        return """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"%s"},
                 "Action":"kms:*","Resource":"*"}]}""".formatted(ROOT);
    }

    /**
     * The root's statement and EventBridge's: for an event bus, the guide's statement with its encryption context
     * and {@code aws:SourceArn} conditions; for a queue or topic, the troubleshooting guide's, without conditions.
     */
    private static String allowingEventBridge(String busArn) {
        String condition = busArn == null ? "" : """
                ,"Condition":{"StringEquals":{"kms:EncryptionContext:aws:events:event-bus:arn":"%s",
                 "aws:SourceArn":"%s"}}""".formatted(busArn, busArn);
        return """
                {"Version":"2012-10-17","Statement":[
                 {"Effect":"Allow","Principal":{"AWS":"%s"},"Action":"kms:*","Resource":"*"},
                 {"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"kms:DescribeKey",
                  "Resource":"*"},
                 {"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},
                  "Action":["kms:GenerateDataKey","kms:Decrypt"],"Resource":"*"%s}]}"""
                .formatted(ROOT, condition);
    }

    private void assertDelivered(Queue queue) {
        List<Message> received = queue.receive();
        assertEquals(1, received.size());
        assertTrue(received.getFirst().body().contains("keys." + suffix), received.getFirst().body());
    }

    private void assertRefused(Queue deadLetters, String errorCode) {
        List<Message> dead = deadLetters.receive();
        assertEquals(1, dead.size());
        assertEquals(errorCode, dead.getFirst().messageAttributes().get("ERROR_CODE").stringValue());
        assertTrue(dead.getFirst().body().contains("keys." + suffix), dead.getFirst().body());
    }

    private final class Queue {

        private final String url;
        private final String arn;

        Queue(String url, String arn) {
            this.url = url;
            this.arn = arn;
        }

        String arn() {
            return arn;
        }

        /** The queue policy the dead-letter guide shows: EventBridge may send for {@code sourceArn} alone. */
        void allowEventBridge(String sourceArn) {
            String policy = """
                    {"Version":"2012-10-17","Statement":[{"Sid":"Dead-letter queue permissions","Effect":"Allow",
                     "Principal":{"Service":"events.amazonaws.com"},"Action":"sqs:SendMessage","Resource":"%s",
                     "Condition":{"ArnEquals":{"aws:SourceArn":"%s"}}}]}""".formatted(arn, sourceArn);
            sqs.setQueueAttributes(request -> request.queueUrl(url).attributes(Map.of(QueueAttributeName.POLICY, policy)));
        }

        List<Message> receive() {
            return sqs.receiveMessage(request -> request.queueUrl(url).maxNumberOfMessages(10)
                    .messageAttributeNames("All").messageSystemAttributeNames(MessageSystemAttributeName.ALL))
                    .messages();
        }
    }
}
