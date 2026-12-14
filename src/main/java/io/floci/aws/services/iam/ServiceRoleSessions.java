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

    private final IamService iamService;
    private final Clock clock;

    @Inject
    public ServiceRoleSessions(IamService iamService) {
        this(iamService, Clock.systemUTC());
    }

    ServiceRoleSessions(IamService iamService, Clock clock) {
        this.iamService = iamService;
        this.clock = clock;
    }

    /** A session of a role a service assumed: the account it is registered under and the caller it makes calls as. */
    public record Session(String accountId, RequestScopes.OnBehalf caller) {
    }

    /**
     * Opens a session named {@code sessionName} of {@code roleArn} for {@code service}, registered under
     * {@code accountId}; empty when IAM holds no such role, so the service's calls run as they did without one.
     */
    public Optional<Session> open(String service, String roleArn, String accountId, String sessionName) {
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
        return Optional.of(new Session(accountId, RequestScopes.OnBehalf.serviceRoleSession(
                credentials.accessKeyId(), credentials.sessionToken(), service)));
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
