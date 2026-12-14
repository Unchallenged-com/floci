package io.floci.aws.services.eventbridge;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.IamEnforcementProfile;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudwatchlogs.CloudWatchLogsClient;
import software.amazon.awssdk.services.eventbridge.EventBridgeClient;
import software.amazon.awssdk.services.eventbridge.model.Target;

import java.time.Instant;
import java.util.UUID;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.hasSize;

/**
 * With IAM enforcement on, EventBridge writes to a log group only when a CloudWatch Logs resource policy allows it:
 * "For Amazon CloudWatch Logs resources, EventBridge uses resource-based policies", and "CloudWatch Logs must include
 * a resource-based policy that enables EventBridge to write to CloudWatch Logs" (EventBridge User Guide, "Using
 * resource-based policies for Amazon EventBridge").
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class EventBridgeCloudWatchLogsTargetPolicyIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final Region REGION = Region.US_EAST_1;

    private EventBridgeClient events;
    private CloudWatchLogsClient logs;
    private String suffix;

    @BeforeEach
    void setUp() {
        events = AwsTestClients.create(EventBridgeClient.builder(), ACCOUNT, REGION);
        logs = AwsTestClients.create(CloudWatchLogsClient.builder(), ACCOUNT, REGION);
        suffix = UUID.randomUUID().toString().substring(0, 8);
    }

    @AfterEach
    void tearDown() {
        events.close();
        logs.close();
    }

    @Test
    void theDocumentedPolicyLetsEventBridgeWriteToTheGroup() {
        String group = "/aws/events/allowed-" + suffix;
        logs.createLogGroup(r -> r.logGroupName(group));
        putPolicy("EventBridgeToCWLogsPolicy-" + suffix, """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                "Principal":{"Service":["events.amazonaws.com","delivery.logs.amazonaws.com"]},
                "Action":["logs:CreateLogStream","logs:PutLogEvents"],
                "Resource":"arn:aws:logs:%s:%s:log-group:/aws/events/allowed-%s*:*"}]}"""
                .formatted(REGION.id(), ACCOUNT, suffix));
        route("allowed-" + suffix, group);

        putEvent();

        assertThat(logs.filterLogEvents(r -> r.logGroupName(group)).events(), hasSize(1));
    }

    @Test
    void withoutAResourcePolicyNothingIsWritten() {
        String group = "/aws/events/no-policy-" + suffix;
        logs.createLogGroup(r -> r.logGroupName(group));
        route("no-policy-" + suffix, group);

        putEvent();

        assertThat(logs.filterLogEvents(r -> r.logGroupName(group)).events(), empty());
    }

    @Test
    void aPolicyThatNamesAnotherRuleAsTheSourceWritesNothing() {
        String group = "/aws/events/other-rule-" + suffix;
        logs.createLogGroup(r -> r.logGroupName(group));
        putPolicy("OtherRule-" + suffix, """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                "Principal":{"Service":"events.amazonaws.com"},
                "Action":["logs:CreateLogStream","logs:PutLogEvents"],
                "Resource":"arn:aws:logs:%s:%s:log-group:%s:*",
                "Condition":{"ArnEquals":{"aws:SourceArn":"arn:aws:events:%s:%s:rule/someone-else"}}}]}"""
                .formatted(REGION.id(), ACCOUNT, group, REGION.id(), ACCOUNT));
        route("other-rule-" + suffix, group);

        putEvent();

        assertThat(logs.filterLogEvents(r -> r.logGroupName(group)).events(), empty());
    }

    @Test
    void aPolicyAttachedToTheGroupItselfLetsEventBridgeWrite() {
        String group = "/aws/events/attached-" + suffix;
        logs.createLogGroup(r -> r.logGroupName(group));
        String arn = "arn:aws:logs:" + REGION.id() + ":" + ACCOUNT + ":log-group:" + group;
        logs.putResourcePolicy(r -> r.resourceArn(arn).policyDocument("""
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                "Principal":{"Service":"events.amazonaws.com"},
                "Action":["logs:CreateLogStream","logs:PutLogEvents"],
                "Resource":"%s:*",
                "Condition":{"ArnEquals":{"aws:SourceArn":"arn:aws:events:%s:%s:rule/attached-%s"}}}]}"""
                .formatted(arn, REGION.id(), ACCOUNT, suffix)));
        route("attached-" + suffix, group);

        putEvent();

        assertThat(logs.filterLogEvents(r -> r.logGroupName(group)).events(), hasSize(1));
    }

    private void putPolicy(String name, String document) {
        logs.putResourcePolicy(r -> r.policyName(name).policyDocument(document));
    }

    private void route(String rule, String group) {
        events.putRule(r -> r.name(rule).eventPattern("{\"source\":[\"logs.policy." + suffix + "\"]}"));
        events.putTargets(r -> r.rule(rule).targets(Target.builder().id("group")
                .arn("arn:aws:logs:" + REGION.id() + ":" + ACCOUNT + ":log-group:" + group).build()));
    }

    private void putEvent() {
        events.putEvents(r -> r.entries(e -> e.source("logs.policy." + suffix).detailType("Test").detail("{}")
                .time(Instant.now())));
    }
}
