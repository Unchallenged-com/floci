package io.floci.aws.services.pipes;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.RequestScopes;
import io.floci.aws.services.iam.ServiceRoleSessions;
import io.floci.aws.services.pipes.model.Pipe;
import io.floci.aws.services.sqs.SqsCloudTrailEvents;
import io.floci.aws.services.sqs.SqsJsonHandler;
import io.floci.aws.services.sqs.SqsService;
import io.floci.aws.services.sqs.model.Message;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;

/**
 * The calls EventBridge Pipes' poller makes to a pipe's SQS source queue, as 2026 records of a pipe from an SQS
 * queue show them, each made with a session of the pipe's role ({@link PipesRoleSessions}) and recorded as that
 * session's data event when IAM holds the role; without one, the same calls are made, unrecorded.
 *
 * <p>When the pipe is created, updated, started or stopped, the poller probes the queue ({@link #probe}): a
 * {@code ReceiveMessage} with {@code maxNumberOfMessages} -1, recorded as answered though it receives nothing, a
 * {@code DeleteMessage} of the receipt handle {@code DummyReceiptHandle} and a {@code GetQueueAttributes} of
 * {@code DummyAttributeName}, which SQS refuses. While the pipe runs, each poller ({@link #poller}) reads the
 * queue's {@code VisibilityTimeout}, {@code CreatedTimestamp} and {@code ApproximateNumberOfMessages} as it starts,
 * then long-polls the queue for 20 seconds at a time for a batch of the pipe's size, every attribute and message
 * attribute, and deletes what it disposed of with one {@code DeleteMessageBatch} whose entries are named by the
 * messages' ids. A poll the pipe's stop interrupts ends within a second; what it received then is made visible again,
 * unrecorded, rather than delivered by a stopped pipe.
 */
@ApplicationScoped
public class PipesSqsSource {

    private static final Logger LOG = Logger.getLogger(PipesSqsSource.class);
    static final int LONG_POLL_SECONDS = 20;
    static final String DUMMY_RECEIPT_HANDLE = "DummyReceiptHandle";
    static final String DUMMY_ATTRIBUTE_NAME = "DummyAttributeName";
    private static final List<String> STARTING_ATTRIBUTES =
            List.of("VisibilityTimeout", "CreatedTimestamp", "ApproximateNumberOfMessages");
    /**
     * How long a poller keeps its session before it assumes the role again, some minutes short of the session's
     * hour; the records do not show when Pipes renews it.
     */
    static final long RENEW_AFTER_MS = (PipesRoleSessions.SESSION_DURATION_SECONDS - 300) * 1000L;

    private final SqsService sqsService;
    private final SqsJsonHandler sqsJsonHandler;
    private final SqsCloudTrailEvents sqsCloudTrailEvents;
    private final PipesRoleSessions roleSessions;
    private final ObjectMapper mapper;
    private final String baseUrl;
    private volatile LongSupplier clockMs = System::currentTimeMillis;

    @Inject
    public PipesSqsSource(SqsService sqsService, SqsJsonHandler sqsJsonHandler,
                          SqsCloudTrailEvents sqsCloudTrailEvents, PipesRoleSessions roleSessions,
                          ObjectMapper mapper, EmulatorConfig config) {
        this(sqsService, sqsJsonHandler, sqsCloudTrailEvents, roleSessions, mapper, config.effectiveBaseUrl());
    }

    PipesSqsSource(SqsService sqsService, SqsJsonHandler sqsJsonHandler, SqsCloudTrailEvents sqsCloudTrailEvents,
                   PipesRoleSessions roleSessions, ObjectMapper mapper, String baseUrl) {
        this.sqsService = sqsService;
        this.sqsJsonHandler = sqsJsonHandler;
        this.sqsCloudTrailEvents = sqsCloudTrailEvents;
        this.roleSessions = roleSessions;
        this.mapper = mapper;
        this.baseUrl = baseUrl;
    }

    void setClockForTest(LongSupplier clockMs) {
        this.clockMs = clockMs;
    }

    /**
     * Probes the pipe's source queue under a session opened for it, as the poller does when the pipe is created,
     * updated, started or stopped; nothing when IAM holds no such role.
     */
    public void probe(Pipe pipe) {
        if (roleSessions == null || sqsCloudTrailEvents == null) {
            return;
        }
        Optional<ServiceRoleSessions.Session> session = roleSessions.openProbe(pipe);
        if (session.isEmpty()) {
            return;
        }
        String queueUrl = queueUrl(pipe);
        String region = regionOf(pipe);
        try {
            onBehalf(session, pipe, region, () -> {
                // A probe of the permission alone: it is recorded as answered and receives nothing.
                sqsCloudTrailEvents.recordInProcess("ReceiveMessage", mapper.createObjectNode()
                        .put("QueueUrl", queueUrl).put("MaxNumberOfMessages", -1), region, null, null);
                refusedProbe("DeleteMessage", mapper.createObjectNode().put("QueueUrl", queueUrl)
                        .put("ReceiptHandle", DUMMY_RECEIPT_HANDLE), region);
                ObjectNode attributes = mapper.createObjectNode().put("QueueUrl", queueUrl);
                attributes.putArray("AttributeNames").add(DUMMY_ATTRIBUTE_NAME);
                refusedProbe("GetQueueAttributes", attributes, region);
                return null;
            });
        } catch (Exception e) {
            LOG.warnv("Pipe {0}: source probe failed: {1}", pipe.getName(), e.getMessage());
        } finally {
            roleSessions.close(session.get());
        }
    }

    /** A probe call SQS is expected to refuse; recorded as SQS answers it either way. */
    private void refusedProbe(String action, JsonNode request, String region) throws Exception {
        try {
            sqsJsonHandler.handleApiCall(action, request, region);
        } catch (AwsException e) {
            LOG.debugv("Pipes probe {0} refused as expected: {1}", action, e.getErrorCode());
        }
    }

    /** Starts one poller of the pipe's source queue: its session, and the queue's attributes it reads first. */
    public Poller poller(Pipe pipe) {
        Poller poller = new Poller(pipe);
        poller.readStartingAttributes();
        return poller;
    }

    /** One of a pipe's pollers, with its session of the pipe's role, renewed before it expires. */
    public final class Poller implements AutoCloseable {

        private final Pipe pipe;
        private final String queueUrl;
        private final String region;
        private Optional<ServiceRoleSessions.Session> session;
        private long sessionOpenedAt;

        private Poller(Pipe pipe) {
            this.pipe = pipe;
            this.queueUrl = queueUrl(pipe);
            this.region = regionOf(pipe);
            openSession();
        }

        private void openSession() {
            session = roleSessions == null || sqsCloudTrailEvents == null
                    ? Optional.empty() : roleSessions.openPoller(pipe);
            sessionOpenedAt = clockMs.getAsLong();
        }

        private void renewSessionIfDue() {
            if (session.isPresent() && clockMs.getAsLong() - sessionOpenedAt >= RENEW_AFTER_MS) {
                roleSessions.close(session.get());
                openSession();
            }
        }

        private void readStartingAttributes() {
            ObjectNode request = mapper.createObjectNode().put("QueueUrl", queueUrl);
            ArrayNode names = request.putArray("AttributeNames");
            STARTING_ATTRIBUTES.forEach(names::add);
            try {
                call("GetQueueAttributes", request);
            } catch (Exception e) {
                LOG.debugv("Pipe {0}: could not read its source queue's attributes: {1}", pipe.getName(),
                        e.getMessage());
            }
        }

        /**
         * One long poll for up to {@code maxMessages} messages: it returns as soon as some arrive, after 20 seconds
         * otherwise, or once {@code polling} turns false, so that stopping a pipe ends its polls within a second.
         */
        public List<Message> receive(int maxMessages, BooleanSupplier polling) throws Exception {
            renewSessionIfDue();
            ObjectNode request = mapper.createObjectNode().put("QueueUrl", queueUrl);
            request.putArray("AttributeNames").add("All");
            request.putArray("MessageAttributeNames").add("All");
            request.put("MaxNumberOfMessages", maxMessages).put("WaitTimeSeconds", LONG_POLL_SECONDS);
            return onBehalf(session, pipe, region, () -> {
                List<Message> received = List.of();
                try {
                    for (int second = 0; second < LONG_POLL_SECONDS && received.isEmpty()
                            && polling.getAsBoolean(); second++) {
                        received = sqsService.receiveMessage(queueUrl, maxMessages, -1, 1, region);
                    }
                } catch (AwsException e) {
                    record("ReceiveMessage", request, e);
                    throw e;
                }
                record("ReceiveMessage", request, null);
                if (!received.isEmpty() && !polling.getAsBoolean()) {
                    // The pipe stopped while this poll waited: what it received is left for a later poll.
                    release(received);
                    return List.of();
                }
                return received;
            });
        }

        /** Makes {@code messages} visible again, without a call of the poller's own. */
        private void release(List<Message> messages) {
            for (Message message : messages) {
                try {
                    sqsService.changeMessageVisibility(queueUrl, message.getReceiptHandle(), 0, region);
                } catch (AwsException e) {
                    LOG.debugv("Pipe {0}: message {1} not released: {2}", pipe.getName(), message.getMessageId(),
                            e.getMessage());
                }
            }
        }

        /** Deletes {@code messages} with one {@code DeleteMessageBatch}, each entry named by its message's id. */
        public void delete(List<Message> messages) throws Exception {
            if (messages.isEmpty()) {
                return;
            }
            ObjectNode request = mapper.createObjectNode().put("QueueUrl", queueUrl);
            ArrayNode entries = request.putArray("Entries");
            for (Message message : messages) {
                entries.addObject().put("Id", message.getMessageId())
                        .put("ReceiptHandle", message.getReceiptHandle());
            }
            Object answer = call("DeleteMessageBatch", request).getEntity();
            JsonNode failed = answer == null ? null : mapper.valueToTree(answer).path("Failed");
            if (failed != null && !failed.isEmpty()) {
                LOG.warnv("Pipe {0}: failed to delete SQS message(s): {1}", pipe.getName(), failed);
            }
        }

        private Response call(String action, JsonNode request) throws Exception {
            return onBehalf(session, pipe, region, () -> session.isPresent()
                    ? sqsJsonHandler.handleApiCall(action, request, region)
                    : sqsJsonHandler.handle(action, request, region));
        }

        private void record(String action, JsonNode request, AwsException error) {
            if (session.isPresent()) {
                sqsCloudTrailEvents.recordInProcess(action, request, region, null, error);
            }
        }

        /** Ends the poller's session. */
        @Override
        public void close() {
            if (session.isPresent()) {
                roleSessions.close(session.get());
            }
        }
    }

    private static <T> T onBehalf(Optional<ServiceRoleSessions.Session> session, Pipe pipe, String region,
                                  Callable<T> body) throws Exception {
        if (session.isEmpty()) {
            return body.call();
        }
        return RequestScopes.callOnBehalf(session.get().accountId(), region, session.get().caller(), body);
    }

    private String queueUrl(Pipe pipe) {
        return AwsArnUtils.arnToQueueUrl(pipe.getSource(), baseUrl);
    }

    private static String regionOf(Pipe pipe) {
        return AwsArnUtils.parse(pipe.getSource()).region();
    }
}
