package io.floci.aws.services.pipes;

import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.core.storage.AccountAwareStorageBackend;
import io.floci.aws.core.storage.StorageFactory;
import io.floci.aws.services.iam.ServiceRoleSessions;
import io.floci.aws.services.pipes.model.Pipe;
import io.floci.core.storage.StorageBackend;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tools.jackson.core.type.TypeReference;

import java.util.Map;
import java.util.Optional;

/**
 * The sessions of a pipe's role that EventBridge Pipes makes its calls with, as 2026 records of a pipe from an SQS
 * queue to an SQS queue show them. Each is opened by an {@code AssumeRole} Pipes makes in its own name, recorded
 * with its {@code durationSeconds}, and its calls are invoked by {@code pipes.amazonaws.com}:
 * <ul>
 *   <li>the poller's, all named {@code poller-platform-customer-role-session}: 900 seconds for the calls that probe
 *   the source when the pipe is created, updated, started or stopped, an hour for each poller that reads it;</li>
 *   <li>the target's, an hour, opened for each delivery under a name of 32 hexadecimal digits that is the pipe's,
 *   the same for each of its deliveries, kept by the pipe's ARN.</li>
 * </ul>
 */
@ApplicationScoped
public class PipesRoleSessions {

    static final String PIPES_PRINCIPAL = ServicePrincipals.of("pipes");
    static final String POLLER_SESSION_NAME = "poller-platform-customer-role-session";
    static final int PROBE_DURATION_SECONDS = 900;
    static final int SESSION_DURATION_SECONDS = 3600;

    private final ServiceRoleSessions serviceRoleSessions;
    private final StorageBackend<String, String> targetSessionNames;

    @Inject
    public PipesRoleSessions(ServiceRoleSessions serviceRoleSessions, StorageFactory storageFactory) {
        this(serviceRoleSessions, storageFactory.create("pipes", "pipes-role-sessions.json",
                new TypeReference<Map<String, String>>() {}));
    }

    PipesRoleSessions(ServiceRoleSessions serviceRoleSessions, StorageBackend<String, String> targetSessionNames) {
        this.serviceRoleSessions = serviceRoleSessions;
        this.targetSessionNames = targetSessionNames;
    }

    /** A session of the pipe's poller for one set of probes; empty when IAM holds no such role. */
    public Optional<ServiceRoleSessions.Session> openProbe(Pipe pipe) {
        return open(pipe, POLLER_SESSION_NAME, PROBE_DURATION_SECONDS);
    }

    /** A session of one of the pipe's pollers; empty when IAM holds no such role. */
    public Optional<ServiceRoleSessions.Session> openPoller(Pipe pipe) {
        return open(pipe, POLLER_SESSION_NAME, SESSION_DURATION_SECONDS);
    }

    /** A session for one delivery to the pipe's target; empty when IAM holds no such role. */
    public Optional<ServiceRoleSessions.Session> openTarget(Pipe pipe) {
        String accountId = accountOf(pipe);
        if (accountId == null) {
            return Optional.empty();
        }
        return open(pipe, targetSessionName(accountId, pipe.getArn()), SESSION_DURATION_SECONDS);
    }

    /** Ends {@code session}: its credentials no longer sign anything. */
    public void close(ServiceRoleSessions.Session session) {
        serviceRoleSessions.close(session);
    }

    private Optional<ServiceRoleSessions.Session> open(Pipe pipe, String sessionName, int durationSeconds) {
        String accountId = accountOf(pipe);
        if (accountId == null || pipe.getArn() == null || !AwsArnUtils.isArnFor(pipe.getRoleArn(), "iam")) {
            return Optional.empty();
        }
        return serviceRoleSessions.assume(PIPES_PRINCIPAL, pipe.getRoleArn(), accountId, sessionName,
                AwsArnUtils.parse(pipe.getArn()).region(), durationSeconds);
    }

    private static String accountOf(Pipe pipe) {
        if (pipe.getAccountId() != null) {
            return pipe.getAccountId();
        }
        return pipe.getArn() != null && AwsArnUtils.isArnFor(pipe.getArn(), "pipes")
                ? AwsArnUtils.parse(pipe.getArn()).accountId() : null;
    }

    private synchronized String targetSessionName(String accountId, String pipeArn) {
        Optional<String> stored = AccountAwareStorageBackend.getInAccount(targetSessionNames, accountId, pipeArn);
        if (stored.isPresent()) {
            return stored.get();
        }
        String name = ServiceRoleSessions.hexName(32);
        AccountAwareStorageBackend.putInAccount(targetSessionNames, accountId, pipeArn, name);
        return name;
    }
}
