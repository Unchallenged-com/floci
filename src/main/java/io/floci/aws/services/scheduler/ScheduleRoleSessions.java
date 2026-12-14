package io.floci.aws.services.scheduler;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.RequestScopes;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.core.storage.AccountAwareStorageBackend;
import io.floci.aws.core.storage.StorageFactory;
import io.floci.aws.services.iam.ServiceRoleSessions;
import io.floci.core.storage.StorageBackend;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tools.jackson.core.type.TypeReference;

import java.util.Map;
import java.util.Optional;

/**
 * The sessions of a schedule's role that EventBridge Scheduler calls the schedule's target with, as 2026 records of a
 * schedule's delivery to an SQS queue show them: an {@code AssumeRole} by {@code scheduler.amazonaws.com} for each
 * delivery, without {@code durationSeconds}, under a session name of 32 hexadecimal digits that is the same for
 * every schedule with that role, and the target call made as the session's own, with no {@code invokedBy}, from
 * Scheduler's source address and with its user agent ({@link RequestScopes.OnBehalf#serviceRoleSessionAsClient}).
 */
@ApplicationScoped
public class ScheduleRoleSessions {

    static final String SCHEDULER_PRINCIPAL = ServicePrincipals.of("scheduler");

    /**
     * The user agent of Scheduler's target calls: the prefix the 2026 records' {@code userAgent} begins with
     * ({@code AmazonEventBridgeScheduler aws-sdk-java/2.50.3 md/io#async ...}), without the details of the SDK's
     * host.
     */
    static final String USER_AGENT = "AmazonEventBridgeScheduler aws-sdk-java/2.50.3";

    private final ServiceRoleSessions serviceRoleSessions;
    private final StorageBackend<String, String> sessionNames;
    private final String sourceIp;

    @Inject
    public ScheduleRoleSessions(ServiceRoleSessions serviceRoleSessions, StorageFactory storageFactory,
                                EmulatorConfig config) {
        this(serviceRoleSessions,
                storageFactory.create("scheduler", "scheduler-role-sessions.json",
                        new TypeReference<Map<String, String>>() {}),
                config.services().scheduler().targetCallSourceIp());
    }

    ScheduleRoleSessions(ServiceRoleSessions serviceRoleSessions, StorageBackend<String, String> sessionNames,
                         String sourceIp) {
        this.serviceRoleSessions = serviceRoleSessions;
        this.sessionNames = sessionNames;
        this.sourceIp = sourceIp;
    }

    /**
     * Opens a session of {@code roleArn} for one delivery, by an {@code AssumeRole} recorded in {@code region}; empty
     * when IAM holds no such role, so the target is called as it was without one.
     */
    public Optional<ServiceRoleSessions.Session> open(String roleArn, String region) {
        if (roleArn == null || !AwsArnUtils.isArnFor(roleArn, "iam")) {
            return Optional.empty();
        }
        String accountId = AwsArnUtils.parse(roleArn).accountId();
        return serviceRoleSessions.assumeAsClient(SCHEDULER_PRINCIPAL, roleArn, accountId,
                sessionName(accountId, roleArn), region, new RequestScopes.OnBehalf.Client(sourceIp, USER_AGENT));
    }

    /** Ends {@code session}: its credentials no longer sign anything. */
    public void close(ServiceRoleSessions.Session session) {
        serviceRoleSessions.close(session);
    }

    /** The name of {@code roleArn}'s sessions, the same for every schedule and every delivery. */
    private synchronized String sessionName(String accountId, String roleArn) {
        Optional<String> stored = AccountAwareStorageBackend.getInAccount(sessionNames, accountId, roleArn);
        if (stored.isPresent()) {
            return stored.get();
        }
        String name = ServiceRoleSessions.hexName(32);
        AccountAwareStorageBackend.putInAccount(sessionNames, accountId, roleArn, name);
        return name;
    }
}
