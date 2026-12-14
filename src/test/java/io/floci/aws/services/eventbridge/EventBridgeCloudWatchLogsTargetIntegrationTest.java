package io.floci.aws.services.eventbridge;

import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudwatchlogs.CloudWatchLogsClient;
import software.amazon.awssdk.services.cloudwatchlogs.model.FilteredLogEvent;
import software.amazon.awssdk.services.eventbridge.EventBridgeClient;
import software.amazon.awssdk.services.eventbridge.model.InputTransformer;
import software.amazon.awssdk.services.eventbridge.model.Target;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;

/**
 * A rule whose target is a CloudWatch Logs log group writes each matched event to the group: "If you don't use an
 * InputTransformer with a CloudWatch Logs target, the event payload is used as the log message, and the source of the
 * event as the timestamp. If you do use an InputTransformer, the template must be
 * {"timestamp":&lt;timestamp&gt;,"message":&lt;message&gt;}" (EventBridge User Guide, "Event bus targets").
 */
@QuarkusTest
class EventBridgeCloudWatchLogsTargetIntegrationTest {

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
    void matchedEventIsWrittenAsTheMessageWithTheEventTimeAsTheTimestamp() {
        String group = "/aws/events/orders-" + suffix;
        logs.createLogGroup(r -> r.logGroupName(group));
        route("logs-plain-" + suffix, "logs.plain." + suffix, Target.builder().id("group")
                .arn(groupArn(group)).build());
        Instant time = Instant.now().truncatedTo(ChronoUnit.SECONDS).minusSeconds(30);

        String eventId = putEvent("logs.plain." + suffix, time, "{\"state\":\"RUNNING\"}");

        List<FilteredLogEvent> written = logs.filterLogEvents(r -> r.logGroupName(group)).events();
        assertThat(written, hasSize(1));
        assertThat(written.getFirst().message(), containsString("\"source\":\"logs.plain." + suffix + "\""));
        assertThat(written.getFirst().message(), containsString("\"state\":\"RUNNING\""));
        assertThat(written.getFirst().timestamp(), equalTo(time.toEpochMilli()));
        assertThat(written.getFirst().logStreamName(), equalTo(eventId));
    }

    @Test
    void logGroupArnWithTheStreamWildcardIsTheSameGroup() {
        String group = "/aws/events/wildcard-" + suffix;
        logs.createLogGroup(r -> r.logGroupName(group));
        route("logs-wildcard-" + suffix, "logs.wildcard." + suffix, Target.builder().id("group")
                .arn(groupArn(group) + ":*").build());

        putEvent("logs.wildcard." + suffix, Instant.now(), "{}");

        assertThat(logs.filterLogEvents(r -> r.logGroupName(group)).events(), hasSize(1));
    }

    @Test
    void inputTransformerOutputGivesTheTimestampAndTheMessage() {
        String group = "/aws/events/transformed-" + suffix;
        logs.createLogGroup(r -> r.logGroupName(group));
        route("logs-transformed-" + suffix, "logs.transformed." + suffix, Target.builder().id("group")
                .arn(groupArn(group))
                .inputTransformer(InputTransformer.builder()
                        .inputPathsMap(Map.of("timestamp", "$.time", "state", "$.detail.state"))
                        .inputTemplate("{\"timestamp\":<timestamp>,\"message\":\"instance is <state>\"}")
                        .build())
                .build());
        Instant time = Instant.now().truncatedTo(ChronoUnit.SECONDS).minusSeconds(60);

        putEvent("logs.transformed." + suffix, time, "{\"state\":\"STOPPED\"}");

        List<FilteredLogEvent> written = logs.filterLogEvents(r -> r.logGroupName(group)).events();
        assertThat(written, hasSize(1));
        assertThat(written.getFirst().message(), equalTo("instance is STOPPED"));
        assertThat(written.getFirst().timestamp(), equalTo(time.toEpochMilli()));
    }

    @Test
    void eventForALogGroupThatDoesNotExistIsNotWrittenAnywhere() {
        String group = "/aws/events/missing-" + suffix;
        route("logs-missing-" + suffix, "logs.missing." + suffix, Target.builder().id("group")
                .arn(groupArn(group)).build());

        putEvent("logs.missing." + suffix, Instant.now(), "{}");

        assertThat(logs.describeLogGroups(r -> r.logGroupNamePrefix(group)).logGroups(), empty());
    }

    private void route(String rule, String source, Target target) {
        events.putRule(r -> r.name(rule).eventPattern("{\"source\":[\"" + source + "\"]}"));
        events.putTargets(r -> r.rule(rule).targets(target));
    }

    private String putEvent(String source, Instant time, String detail) {
        return events.putEvents(r -> r.entries(e -> e.source(source).detailType("Test").detail(detail).time(time)))
                .entries().getFirst().eventId();
    }

    private static String groupArn(String group) {
        return "arn:aws:logs:" + REGION.id() + ":" + ACCOUNT + ":log-group:" + group;
    }
}
