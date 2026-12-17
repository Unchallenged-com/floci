package io.floci.aws.services.iam;

import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.RequestScopes;
import io.floci.aws.services.iam.model.IamRole;
import io.floci.aws.services.iam.model.SessionCreds;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Optional;

/**
 * The sessions of the roles a service assumes to make calls for a customer, such as an EventBridge rule target's role
 * or a Step Functions execution role: CloudTrail records each call made with one as that session's, "requests made by
 * [...] service roles used by an AWS service", with {@code invokedBy} naming the service (CloudTrail userIdentity
 * reference). A session is opened for a role IAM holds and closed by the service once its calls are made.
 */
@ApplicationScoped
public class ServiceRoleSessions {

    private static final String UPPER_ALPHANUMERIC = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    private static final String SECRET_CHARACTERS =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    private static final String HEX = "0123456789abcdef";
    private static final String LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    /** The credentials are what IAM enforcement authorizes a caller against, so they come from a CSPRNG. */
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    /**
     * The {@code durationSeconds} of the AssumeRole a service records for a session, as 2026 records of an
     * EventBridge rule's deliveries carry it.
     */
    private static final int RECORDED_DURATION_SECONDS = 3600;

    private final IamService iamService;
    private final StsCloudTrailEvents stsCloudTrailEvents;
    private final Clock clock;

    @Inject
    public ServiceRoleSessions(IamService iamService, StsCloudTrailEvents stsCloudTrailEvents) {
        this(iamService, stsCloudTrailEvents, Clock.systemUTC());
    }

    ServiceRoleSessions(IamService iamService, StsCloudTrailEvents stsCloudTrailEvents, Clock clock) {
        this.iamService = iamService;
        this.stsCloudTrailEvents = stsCloudTrailEvents;
        this.clock = clock;
    }

    /** A session of a role a service assumed: the account it is registered under and the caller it makes calls as. */
    public record Session(String accountId, RequestScopes.OnBehalf caller) {
    }

    /**
     * Opens a session named {@code sessionName} of {@code roleArn} for {@code service}, registered under
     * {@code accountId}; empty when IAM holds no such role, so the service's calls run as they did without one.
     * The {@code AssumeRole} that opens it is not recorded.
     */
    public Optional<Session> open(String service, String roleArn, String accountId, String sessionName) {
        return open(service, roleArn, accountId, sessionName, null, null, null);
    }

    /**
     * As {@link #open}, for a service whose {@code AssumeRole} of the role CloudTrail records: the session is
     * recorded as opened by that call in {@code region}, in the role's account
     * ({@link StsCloudTrailEvents#recordServiceAssumeRole}).
     */
    public Optional<Session> assume(String service, String roleArn, String accountId, String sessionName,
                                    String region) {
        return assume(service, roleArn, accountId, sessionName, region, RECORDED_DURATION_SECONDS);
    }

    /**
     * As {@link #assume}, for a service whose {@code AssumeRole} asks for {@code durationSeconds}, recorded with it,
     * such as the 900-second sessions EventBridge Pipes' poller probes a source with.
     */
    public Optional<Session> assume(String service, String roleArn, String accountId, String sessionName,
                                    String region, int durationSeconds) {
        return open(service, roleArn, accountId, sessionName, region, durationSeconds, null);
    }

    /**
     * As {@link #assume}, for a service whose {@code AssumeRole} names no duration, recorded without
     * {@code durationSeconds}, and which makes its calls with the session as {@code client}, a client of the
     * endpoint it calls ({@link RequestScopes.OnBehalf#serviceRoleSessionAsClient}), as 2026 records of EventBridge
     * Scheduler's {@code AssumeRole} and of the {@code SendMessage} it makes with the session write them.
     */
    public Optional<Session> assumeAsClient(String service, String roleArn, String accountId, String sessionName,
                                            String region, RequestScopes.OnBehalf.Client client) {
        return open(service, roleArn, accountId, sessionName, region, null, client);
    }

    /**
     * As {@link #assume}, for a service whose {@code AssumeRole} asks for no duration, so that its record names
     * none and the session lasts STS's default hour, as 2026 records of the AssumeRole SNS makes to write a topic's
     * delivery status logs show it.
     */
    public Optional<Session> assumeForDefaultDuration(String service, String roleArn, String accountId,
                                                      String sessionName, String region) {
        return open(service, roleArn, accountId, sessionName, region, null, null);
    }

    private Optional<Session> open(String service, String roleArn, String accountId, String sessionName,
                                   String recordedRegion, Integer recordedDurationSeconds,
                                   RequestScopes.OnBehalf.Client client) {
        if (roleArn == null || accountId == null || accountId.isBlank() || !AwsArnUtils.isArnFor(roleArn, "iam")) {
            return Optional.empty();
        }
        AwsArnUtils.Arn parsed = AwsArnUtils.parse(roleArn);
        if (!parsed.resource().startsWith("role/")) {
            return Optional.empty();
        }
        String roleName = parsed.resource().substring(parsed.resource().lastIndexOf('/') + 1);
        Optional<IamRole> role = iamService.findRole(AwsArnUtils.accountOrDefault(roleArn, accountId), roleName);
        if (role.isEmpty() || role.get().getRoleId() == null) {
            return Optional.empty();
        }
        SessionCreds credentials = mint();
        Instant issuedAt = clock.instant();
        iamService.registerServiceRoleSession(accountId, credentials.accessKeyId(), credentials.secretAccessKey(),
                credentials.sessionToken(), roleArn, sessionName, role.get().getRoleId() + ":" + sessionName,
                issuedAt);
        if (recordedRegion != null && stsCloudTrailEvents != null) {
            stsCloudTrailEvents.recordServiceAssumeRole(service, roleArn, role.get().getRoleId(), sessionName,
                    credentials, issuedAt, recordedDurationSeconds, recordedRegion);
        }
        RequestScopes.OnBehalf caller = client == null
                ? RequestScopes.OnBehalf.serviceRoleSession(credentials.accessKeyId(), credentials.sessionToken(),
                        service)
                : RequestScopes.OnBehalf.serviceRoleSessionAsClient(credentials.accessKeyId(),
                        credentials.sessionToken(), service, client);
        return Optional.of(new Session(accountId, caller));
    }

    /** Ends {@code session}: its credentials no longer sign anything. */
    public void close(Session session) {
        iamService.unregisterSession(session.accountId(), session.caller().accessKeyId());
    }

    /** {@code length} random lower-case hexadecimal digits, as some services name their sessions. */
    public static String hexName(int length) {
        return random(HEX, length);
    }

    /** {@code length} random letters of either case, as some services name their sessions. */
    public static String letterName(int length) {
        return random(LETTERS, length);
    }

    /** New temporary credentials: an {@code ASIA} key, its secret and its token. */
    public static SessionCreds mint() {
        return new SessionCreds(
                "ASIA" + random(UPPER_ALPHANUMERIC, 16),
                random(SECRET_CHARACTERS, 40),
                random(SECRET_CHARACTERS, 200));
    }

    private static String random(String characters, int length) {
        StringBuilder value = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            value.append(characters.charAt(SECURE_RANDOM.nextInt(characters.length())));
        }
        return value.toString();
    }
}
