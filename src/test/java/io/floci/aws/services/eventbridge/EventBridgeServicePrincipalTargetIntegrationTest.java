package io.floci.aws.services.eventbridge;

import io.floci.aws.services.sqs.SqsService;
import io.floci.aws.services.sqs.model.Message;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.SqsTestQueue;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.eventbridge.EventBridgeClient;
import software.amazon.awssdk.services.eventbridge.model.DeadLetterConfig;
import software.amazon.awssdk.services.eventbridge.model.PutEventsResponse;
import software.amazon.awssdk.services.eventbridge.model.Target;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A Lambda function, SNS topic or SQS queue target without a {@code RoleArn} is reached as EventBridge itself: "If no
 * execution role is configured, EventBridge uses resource-based policies on the target resource" (EventBridge User
 * Guide, "Using resource-based policies for Amazon EventBridge"), which name the service principal
 * {@code events.amazonaws.com}. Whoever sent the event plays no part: a policy that grants only the sender does not
 * let EventBridge deliver, and one that grants only EventBridge does.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class EventBridgeServicePrincipalTargetIntegrationTest {

    private static final String ACCOUNT = "000000001665";
    private static final String REGION = "us-east-1";
    private static final String PUT_EVENTS = """
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"events:PutEvents","Resource":"*"}]}""";

    @TestHTTPResource("/")
    URI endpoint;

    @Inject
    SqsService sqsService;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    private EventBridgeClient owner;
    private String suffix;
    private String ruleArn;
    private String senderArn;
    private EventBridgeClient sender;

    @BeforeEach
    void setUp() {
        suffix = UUID.randomUUID().toString().substring(0, 8);
        owner = AwsTestClients.create(EventBridgeClient.builder(), ACCOUNT, Region.US_EAST_1, endpoint);
        cleanup.register(owner::close);
        String ruleName = "service-principal-" + suffix;
        ruleArn = owner.putRule(request -> request.name(ruleName)
                .eventPattern("{\"source\":[\"principal." + suffix + "\"]}")).ruleArn();
        cleanup.register(() -> owner.deleteRule(request -> request.name(ruleName)));

        String senderName = "event-sender-" + suffix;
        String authorization = auth(ACCOUNT, "iam");
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, endpoint.getPort(), authorization,
                senderName);
        EnforcementFixtures.putUserPolicy(endpoint.getPort(), authorization, senderName, "put-events", PUT_EVENTS);
        senderArn = "arn:aws:iam::" + ACCOUNT + ":user/" + senderName;
        sender = AwsTestClients.create(EventBridgeClient.builder(), credentials.accessKeyId(),
                credentials.secretAccessKey(), Region.US_EAST_1, endpoint);
        cleanup.register(sender::close);
    }

    @Test
    void aQueueThatGrantsOnlyEventBridgeReceivesTheEvent() throws Exception {
        SqsTestQueue queue = queue("events-only-");
        queue.setPolicy(grant("Service", "events.amazonaws.com", "sqs:SendMessage", queue.arn()));
        target(queue.arn(), null);

        send();

        assertEquals("principal." + suffix, queue.awaitJson(Duration.ofSeconds(5)).path("source").asString());
    }

    @Test
    void aQueueThatGrantsOnlyTheSenderDoesNotTakeTheEventFromEventBridge() {
        SqsTestQueue queue = queue("sender-only-");
        queue.setPolicy(grant("AWS", senderArn, "sqs:SendMessage", queue.arn()));
        SqsTestQueue deadLetters = deadLetterQueue();
        target(queue.arn(), deadLetters.arn());

        send();

        assertEquals(List.of(), queue.receive());
        assertRefused(deadLetters);
    }

    @Test
    void aTopicThatGrantsOnlyTheSenderDoesNotTakeTheEventFromEventBridge() {
        String topicArn = EnforcementFixtures.createTopic(cleanup, endpoint.getPort(), auth(ACCOUNT, "sns"),
                "sender-only-" + suffix);
        EnforcementFixtures.setTopicPolicy(endpoint.getPort(), auth(ACCOUNT, "sns"), topicArn,
                grant("AWS", senderArn, "sns:Publish", topicArn));
        SqsTestQueue deadLetters = deadLetterQueue();
        target(topicArn, deadLetters.arn());

        send();

        assertRefused(deadLetters);
    }

    private void assertRefused(SqsTestQueue deadLetters) {
        List<Message> dead = deadLetters.receive();
        assertEquals(1, dead.size());
        assertEquals("NO_PERMISSIONS", dead.getFirst().getMessageAttributes().get("ERROR_CODE").getStringValue());
        assertTrue(dead.getFirst().getBody().contains("principal." + suffix), dead.getFirst().getBody());
    }

    private void send() {
        PutEventsResponse put = sender.putEvents(request -> request.entries(entry -> entry
                .source("principal." + suffix).detailType("delivered").detail("{}")));
        assertEquals(0, put.failedEntryCount());
    }

    private void target(String arn, String deadLetterArn) {
        String ruleName = ruleArn.substring(ruleArn.lastIndexOf('/') + 1);
        Target.Builder target = Target.builder().id("target").arn(arn);
        if (deadLetterArn != null) {
            target.deadLetterConfig(DeadLetterConfig.builder().arn(deadLetterArn).build());
        }
        owner.putTargets(request -> request.rule(ruleName).targets(target.build()));
        cleanup.register(() -> owner.removeTargets(request -> request.rule(ruleName).ids("target")));
    }

    private SqsTestQueue deadLetterQueue() {
        SqsTestQueue queue = queue("dead-letters-");
        queue.setPolicy(grant("Service", "events.amazonaws.com", "sqs:SendMessage", queue.arn()));
        return queue;
    }

    private SqsTestQueue queue(String prefix) {
        SqsTestQueue queue = SqsTestQueue.create(sqsService, ACCOUNT, REGION, prefix);
        cleanup.register(queue::delete);
        return queue;
    }

    private String grant(String principalType, String principal, String action, String resource) {
        // The confused-deputy condition the guide's examples carry, for the service principal only.
        String condition = "Service".equals(principalType)
                ? ",\"Condition\":{\"ArnEquals\":{\"aws:SourceArn\":\"" + ruleArn + "\"}}" : "";
        return """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"%s":"%s"},
                 "Action":"%s","Resource":"%s"%s}]}"""
                .formatted(principalType, principal, action, resource, condition);
    }
}
