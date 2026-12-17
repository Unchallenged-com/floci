package io.floci.aws.services.sns;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.AwsArnShapes;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.Digests;
import io.floci.aws.core.common.RequestScopes;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.services.cloudwatch.logs.CloudWatchLogsService;
import io.floci.aws.services.cloudwatch.logs.LogsCloudTrailEvents;
import io.floci.aws.services.iam.ServiceRoleAuthorizer;
import io.floci.aws.services.iam.ServiceRoleSessions;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * A topic's delivery status logs. With a {@code <protocol>SuccessFeedbackRoleArn}, the share of successful
 * deliveries its {@code <protocol>SuccessFeedbackSampleRate} gives (all of them when it is not set) is logged to
 * {@code sns/<region>/<account>/<topic>}; with a {@code <protocol>FailureFeedbackRoleArn}, every failed delivery to
 * {@code sns/<region>/<account>/<topic>/Failure}. SNS writes them as the role: it creates the log group and the log
 * stream when they are missing and puts the record, and a role that may not do so, or that does not trust SNS, gets
 * nothing written. The {@code sqs}, {@code lambda}, {@code firehose}, {@code http} and {@code https} protocols are
 * logged, {@code http} and {@code https} with the {@code HTTP} attributes.
 *
 * <p>Each write is made with a session of the role SNS assumes for it, named {@code AWS-SNS}, and CloudTrail records
 * SNS's {@code AssumeRole} and the session's {@code CreateLogGroup} and {@code CreateLogStream}, invoked by SNS, as
 * 2026 records of a topic's delivery status logging show them; {@code PutLogEvents} is not a management event.
 */
@ApplicationScoped
public class SnsDeliveryStatusLogs {

    private static final Logger LOG = Logger.getLogger(SnsDeliveryStatusLogs.class);

    /** What the records of a failed delivery give for the endpoint's request id. */
    static final String UNRECOVERABLE = "Unrecoverable";

    private static final DateTimeFormatter NOTIFICATION_TIMESTAMP =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS").withZone(ZoneOffset.UTC);
    private static final Map<String, String> ATTRIBUTE_PREFIXES = Map.of(
            "sqs", "SQS", "lambda", "Lambda", "firehose", "Firehose", "http", "HTTP", "https", "HTTP");
    private static final int FULL_SAMPLE = 100;
    private static final Pattern ROLE_ATTRIBUTE =
            Pattern.compile("(?:Application|HTTP|Firehose|Lambda|SQS)(?:Success|Failure)FeedbackRoleArn");
    private static final Pattern SAMPLE_RATE_ATTRIBUTE =
            Pattern.compile("(?:Application|HTTP|Firehose|Lambda|SQS)SuccessFeedbackSampleRate");
    private static final Pattern DIGITS = Pattern.compile("[0-9]{1,9}");
    private static final String SNS = ServicePrincipals.of("sns");
    /** The name of the session SNS writes delivery status logs with, as 2026 records name it. */
    static final String SESSION_NAME = "AWS-SNS";

    /**
     * One delivery attempt of a published message, or of an HTTP subscription confirmation, to a subscription, and
     * the endpoint's answer. A confirmation has no {@code message} and no {@code redrivePolicy}; {@code attempts}
     * numbers an HTTP retry and is {@code null} on a first attempt.
     */
    record Delivery(String topicArn, String protocol, String destination, String redrivePolicy, String message,
                    String messageId, Instant published, boolean succeeded, String providerResponse,
                    int statusCode, Integer attempts) {
    }

    private final boolean enabled;
    private final CloudWatchLogsService logs;
    private final ServiceRoleAuthorizer roles;
    private final ServiceRoleSessions sessions;
    private final LogsCloudTrailEvents logsCloudTrailEvents;
    private final SecureRandom random = new SecureRandom();

    @Inject
    public SnsDeliveryStatusLogs(EmulatorConfig config, CloudWatchLogsService logs, ServiceRoleAuthorizer roles,
                                 ServiceRoleSessions sessions, LogsCloudTrailEvents logsCloudTrailEvents) {
        this(config.services().cloudwatchlogs().enabled(), logs, roles, sessions, logsCloudTrailEvents);
    }

    SnsDeliveryStatusLogs(boolean enabled, CloudWatchLogsService logs, ServiceRoleAuthorizer roles,
                          ServiceRoleSessions sessions, LogsCloudTrailEvents logsCloudTrailEvents) {
        this.enabled = enabled;
        this.logs = logs;
        this.roles = roles;
        this.sessions = sessions;
        this.logsCloudTrailEvents = logsCloudTrailEvents;
    }

    /** Logs nothing: for a service built without CDI. */
    public static SnsDeliveryStatusLogs disabled() {
        return new SnsDeliveryStatusLogs(false, null, null, null, null);
    }

    /** What the record of an HTTP or HTTPS delivery gives as the endpoint's answer: its status code's reason phrase. */
    static String httpAnswer(int statusCode) {
        Response.Status status = Response.Status.fromStatusCode(statusCode);
        return status == null ? "" : status.getReasonPhrase();
    }

    /** The answer an endpoint gave to a delivery it took. */
    static ObjectNode accepted(String requestIdField, String requestId) {
        return JsonNodeFactory.instance.objectNode().put(requestIdField, requestId);
    }

    /**
     * The answer of an endpoint that refused a delivery with {@code refusal}. SQS and Lambda name the error by its
     * code and give the request id as {@link #UNRECOVERABLE}; Firehose names it by its status code alone.
     */
    static ObjectNode refused(String protocol, AwsException refusal) {
        ObjectNode response = JsonNodeFactory.instance.objectNode();
        if ("firehose".equals(protocol)) {
            return response.put("ErrorCode", refusal.getHttpStatus()).put("ErrorMessage", refusal.getMessage());
        }
        response.put("ErrorCode", refusal.getErrorCode()).put("ErrorMessage", refusal.getMessage());
        return response.put("sqs".equals(protocol) ? "sqsRequestId" : "lambdaRequestId", UNRECOVERABLE);
    }

    /** Logs the delivery when the topic's attributes ask for it. Nothing here fails the delivery. */
    void log(Map<String, String> topicAttributes, Delivery delivery) {
        String prefix = ATTRIBUTE_PREFIXES.get(delivery.protocol());
        if (!enabled || prefix == null || topicAttributes == null) {
            return;
        }
        String roleArn = topicAttributes.get(prefix + (delivery.succeeded() ? "Success" : "Failure")
                + "FeedbackRoleArn");
        if (roleArn == null || roleArn.isEmpty()
                || delivery.succeeded() && !sampled(topicAttributes.get(prefix + "SuccessFeedbackSampleRate"))) {
            return;
        }
        try {
            write(roleArn, delivery);
        } catch (RuntimeException e) {
            LOG.warnv(e, "Could not write the delivery status log of message {0} of topic {1}",
                    delivery.messageId(), delivery.topicArn());
        }
    }

    private boolean sampled(String sampleRate) {
        int rate = FULL_SAMPLE;
        if (sampleRate != null && !sampleRate.isEmpty()) {
            try {
                rate = Integer.parseInt(sampleRate);
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return random.nextInt(FULL_SAMPLE) < rate;
    }

    private void write(String roleArn, Delivery delivery) {
        AwsArnUtils.Arn topic = AwsArnUtils.parse(delivery.topicArn());
        String group = "sns/" + topic.region() + "/" + topic.accountId() + "/" + topic.resource()
                + (delivery.succeeded() ? "" : "/Failure");
        // AWS names a topic's stream with a name-based UUID; one stream per log group takes every record.
        String stream = UUID.nameUUIDFromBytes(group.getBytes(StandardCharsets.UTF_8)).toString();
        String groupArn = AwsArnUtils.Arn.of("logs", topic.region(), topic.accountId(), "log-group:" + group)
                .toString();
        String streamArn = groupArn + ":log-stream:" + stream;
        String message = record(delivery).toString();
        if (refused(roleArn, delivery, List.of())) {
            return;
        }
        Optional<ServiceRoleSessions.Session> session = sessions == null ? Optional.empty()
                : sessions.assumeForDefaultDuration(SNS, roleArn, topic.accountId(), SESSION_NAME, topic.region());
        try {
            RequestScopes.runOnBehalf(topic.accountId(), topic.region(),
                    session.map(ServiceRoleSessions.Session::caller).orElse(null), () -> {
                        if (!logs.logGroupExists(group, topic.region())) {
                            if (refused(roleArn, delivery, "logs:CreateLogGroup", groupArn)) {
                                return;
                            }
                            created(session.isPresent(), "CreateLogGroup", topic.region(),
                                    JsonNodeFactory.instance.objectNode().put("logGroupName", group),
                                    () -> logs.createLogGroup(group, null, null, topic.region()));
                        }
                        boolean streamExists = logs.describeLogStreams(group, stream, topic.region()).stream()
                                .anyMatch(existing -> stream.equals(existing.getLogStreamName()));
                        if (!streamExists) {
                            if (refused(roleArn, delivery, "logs:CreateLogStream", streamArn)) {
                                return;
                            }
                            created(session.isPresent(), "CreateLogStream", topic.region(),
                                    JsonNodeFactory.instance.objectNode().put("logGroupName", group)
                                            .put("logStreamName", stream),
                                    () -> logs.createLogStream(group, stream, topic.region()));
                        }
                        if (refused(roleArn, delivery, "logs:PutLogEvents", streamArn)) {
                            return;
                        }
                        logs.putLogEvents(group, stream, List.of(Map.of("timestamp", Instant.now().toEpochMilli(),
                                "message", message)), topic.region());
                    });
        } finally {
            session.ifPresent(sessions::close);
        }
    }

    /**
     * Runs {@code create}, the {@code action} SNS makes with {@code request}, and records it in CloudTrail when it is
     * made with a session of the feedback role; a log group or stream another write created meanwhile is left as is,
     * and its call is not recorded.
     */
    private void created(boolean recorded, String action, String region, ObjectNode request, Runnable create) {
        try {
            create.run();
        } catch (AwsException e) {
            if (!"ResourceAlreadyExistsException".equals(e.getErrorCode())) {
                throw e;
            }
            return;
        }
        if (recorded && logsCloudTrailEvents != null) {
            logsCloudTrailEvents.recordInProcess(action, request, region, null, null);
        }
    }

    private boolean refused(String roleArn, Delivery delivery, String action, String resourceArn) {
        return refused(roleArn, delivery, List.of(new ServiceRoleAuthorizer.Permission(action, resourceArn)));
    }

    /** Whether SNS may not use {@code roleArn}, or the role may not do what {@code permissions} name. */
    private boolean refused(String roleArn, Delivery delivery, List<ServiceRoleAuthorizer.Permission> permissions) {
        AwsArnUtils.Arn topic = AwsArnUtils.parse(delivery.topicArn());
        Optional<String> refusal = roles.refusal(roleArn, topic.accountId(), SNS, delivery.topicArn(), permissions);
        refusal.ifPresent(reason -> LOG.infov("Topic {0} logs no delivery status: {1}", delivery.topicArn(),
                reason));
        return refusal.isPresent();
    }

    private static ObjectNode record(Delivery delivery) {
        ObjectNode record = JsonNodeFactory.instance.objectNode();
        ObjectNode notification = record.putObject("notification");
        if (delivery.message() != null) {
            notification.put("messageMD5Sum", Digests.md5Hex(delivery.message().getBytes(StandardCharsets.UTF_8)));
        }
        notification.put("messageId", delivery.messageId());
        notification.put("topicArn", delivery.topicArn());
        notification.put("timestamp", NOTIFICATION_TIMESTAMP.format(delivery.published()));
        ObjectNode details = record.putObject("delivery");
        details.put("deliveryId", UUID.randomUUID().toString());
        if (delivery.redrivePolicy() != null && !delivery.redrivePolicy().isEmpty()) {
            details.put("redrivePolicy", delivery.redrivePolicy());
        }
        details.put("destination", delivery.destination());
        details.put("providerResponse", delivery.providerResponse());
        details.put("dwellTimeMs", Math.max(0, Duration.between(delivery.published(), Instant.now()).toMillis()));
        if (delivery.attempts() != null) {
            details.put("attempts", delivery.attempts());
        }
        details.put("statusCode", delivery.statusCode());
        record.put("status", delivery.succeeded() ? "SUCCESS" : "FAILURE");
        return record;
    }

    /**
     * Refuses a topic's delivery status attribute SNS cannot use, as SetTopicAttributes does on AWS: a
     * {@code <ENDPOINT>SuccessFeedbackSampleRate} that is not an integer from 0 to 100, and a
     * {@code <ENDPOINT>SuccessFeedbackRoleArn} or {@code <ENDPOINT>FailureFeedbackRoleArn} that is not an IAM role
     * ARN or, under IAM enforcement, names a role of the topic's account that does not trust SNS. An empty role
     * clears it. Any other attribute is left alone.
     */
    void requireValidAttribute(String topicArn, String name, String value) {
        if (SAMPLE_RATE_ATTRIBUTE.matcher(name).matches() && !sampleRate(value)) {
            String given = value == null || value.isEmpty() ? "" : value + " ";
            throw new AwsException("InvalidParameter", "Invalid parameter: " + name + ": " + given
                    + "value provided is not an integer between 0-100", 400);
        }
        if (ROLE_ATTRIBUTE.matcher(name).matches() && value != null && !value.isEmpty() && !role(topicArn, value)) {
            throw new AwsException("InvalidParameter", "Invalid parameter: " + name + ": " + value
                    + " is not a valid role to allow SNS to write to Cloudwatch Logs", 400);
        }
    }

    private static boolean sampleRate(String value) {
        return value != null && DIGITS.matcher(value).matches() && Integer.parseInt(value) <= FULL_SAMPLE;
    }

    private boolean role(String topicArn, String roleArn) {
        if (!AwsArnUtils.isArn(roleArn) || AwsArnShapes.roleName(AwsArnUtils.parse(roleArn)).isEmpty()) {
            return false;
        }
        if (roles == null) {
            return true;
        }
        Optional<String> refusal = roles.refusal(roleArn, AwsArnUtils.parse(topicArn).accountId(),
                ServicePrincipals.of("sns"), topicArn, List.of());
        refusal.ifPresent(reason -> LOG.infov("Topic {0} refuses its delivery status role: {1}", topicArn, reason));
        return refusal.isEmpty();
    }
}
