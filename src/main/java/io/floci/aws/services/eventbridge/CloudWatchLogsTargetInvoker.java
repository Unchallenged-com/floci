package io.floci.aws.services.eventbridge;

import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.ServiceCallAuthorizer;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.core.common.ServiceRegistry;
import io.floci.aws.services.cloudwatch.logs.CloudWatchLogsService;
import io.floci.aws.services.eventbridge.model.Target;
import io.floci.aws.services.iam.IamPolicyEvaluator.Decision;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.time.Clock;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Map;

/**
 * Delivers to a CloudWatch Logs log group: EventBridge "creates log streams, and CloudWatch Logs stores the text from
 * the events as log entries" (EventBridge User Guide, "Using resource-based policies for Amazon EventBridge"). It
 * writes as itself, under the log group's resource policies, never under a role.
 */
@ApplicationScoped
public class CloudWatchLogsTargetInvoker {

    private static final String EVENTS = "events";
    private static final String LOG_GROUP_PREFIX = "log-group:";
    private static final List<String> WRITE_ACTIONS = List.of("logs:CreateLogStream", "logs:PutLogEvents");

    private final CloudWatchLogsService logs;
    private final ServiceCallAuthorizer authorizer;
    private final ServiceRegistry registry;
    private final ObjectMapper mapper;
    private final Clock clock;

    @Inject
    public CloudWatchLogsTargetInvoker(CloudWatchLogsService logs, ServiceCallAuthorizer authorizer,
                                       ServiceRegistry registry, ObjectMapper mapper, Clock clock) {
        this.logs = logs;
        this.authorizer = authorizer;
        this.registry = registry;
        this.mapper = mapper;
        this.clock = clock;
    }

    /**
     * Puts one log event in the group {@code target} names. Without an input transformer "the event payload is used
     * as the log message, and the source of the event as the timestamp"; with one, its output must be
     * {@code {"timestamp":<timestamp>,"message":<message>}} (EventBridge User Guide, "Event bus targets", CloudWatch
     * Logs groups as targets).
     */
    public void invoke(Target target, String payload, String eventJson, String ruleArn) {
        if (registry != null && !registry.isServiceEnabled("logs")) {
            throw new AwsException("ServiceNotAvailableException", "Service logs is not enabled.", 400);
        }
        AwsArnUtils.Arn groupArn = AwsArnUtils.parse(target.getArn());
        String group = groupName(groupArn);
        JsonNode event = readJson(eventJson, "The event is not JSON.");
        LogEntry entry = target.getInputTransformer() != null
                ? transformedEntry(payload)
                : new LogEntry(eventTime(event), payload);
        // AWS does not document how it names the streams it creates; one per event, named by the event id.
        String stream = JsonNodes.asText(event.path("id"));
        if (stream.isBlank()) {
            stream = Long.toString(entry.timestamp());
        }
        AwsArnUtils.Arn streamArn = new AwsArnUtils.Arn(groupArn.partition(), "logs", groupArn.region(),
                groupArn.accountId(), LOG_GROUP_PREFIX + group + ":log-stream:" + stream);
        authorize(streamArn.toString(), ruleArn);

        try {
            logs.createLogStreamForAccount(groupArn.accountId(), group, stream, groupArn.region());
        } catch (AwsException e) {
            if (!"ResourceAlreadyExistsException".equals(e.getErrorCode())) {
                throw e;
            }
        }
        logs.putLogEventsForAccount(groupArn.accountId(), group, stream,
                List.of(Map.of("timestamp", entry.timestamp(), "message", entry.message())), groupArn.region());
    }

    private void authorize(String streamArn, String ruleArn) {
        String sourceAccount = AwsArnUtils.isArn(ruleArn) ? AwsArnUtils.parse(ruleArn).accountId() : null;
        for (String action : WRITE_ACTIONS) {
            if (authorizer != null
                    && authorizer.authorize(EVENTS, action, streamArn, ruleArn, sourceAccount) != Decision.ALLOW) {
                throw new AwsException("AccessDeniedException", ServicePrincipals.of(EVENTS)
                        + " is not authorized to perform " + action + " on " + streamArn
                        + ": no resource policy of the log group allows it.", 403);
            }
        }
    }

    private static String groupName(AwsArnUtils.Arn arn) {
        String resource = arn.resource();
        if (!resource.startsWith(LOG_GROUP_PREFIX)) {
            throw new AwsException("InvalidParameterException", "The target " + arn + " is not a log group.", 400);
        }
        String group = resource.substring(LOG_GROUP_PREFIX.length());
        if (group.endsWith(":*")) {
            group = group.substring(0, group.length() - 2);
        }
        if (group.isEmpty() || group.contains(":")) {
            throw new AwsException("InvalidParameterException", "The target " + arn + " is not a log group.", 400);
        }
        return group;
    }

    private long eventTime(JsonNode event) {
        Instant time = parseTime(JsonNodes.asText(event.path("time")));
        return time != null ? time.toEpochMilli() : clock.millis();
    }

    private static Instant parseTime(String time) {
        if (time == null || time.isBlank()) {
            return null;
        }
        try {
            return Instant.parse(time);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private LogEntry transformedEntry(String payload) {
        JsonNode output = readJson(payload, "The input template of a CloudWatch Logs target does not produce JSON.");
        JsonNode timestamp = output.path("timestamp");
        JsonNode message = output.path("message");
        if (!output.isObject() || !timestamp.isString() || message.isMissingNode() || message.isNull()) {
            throw new AwsException("InvalidParameterException", "The input template of a CloudWatch Logs target"
                    + " must be {\"timestamp\":<timestamp>,\"message\":<message>}.", 400);
        }
        Instant time = parseTime(JsonNodes.asText(timestamp));
        if (time == null) {
            throw new AwsException("InvalidParameterException",
                    "The timestamp of a CloudWatch Logs target is not an ISO 8601 time.", 400);
        }
        return new LogEntry(time.toEpochMilli(), message.isString() ? JsonNodes.asText(message) : message.toString());
    }

    private JsonNode readJson(String json, String failure) {
        try {
            return mapper.readTree(json);
        } catch (JacksonException e) {
            throw new AwsException("InvalidParameterException", failure, 400);
        }
    }

    private record LogEntry(long timestamp, String message) {
    }
}
