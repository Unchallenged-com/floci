package io.floci.aws.services.redshift;

import io.floci.aws.core.common.AccountResolver;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.services.iam.IamService;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;

import java.util.Optional;

/**
 * Derives the Redshift Data API DbUser name for GetClusterCredentialsWithIAM from
 * the caller's IAM identity: an IAM user becomes "IAM:<name>", an assumed role
 * becomes "IAMR:<role>". When the caller cannot be resolved (for example a bare
 * test key with no registered identity) the call still succeeds with a fixed
 * fallback so local and CI flows are not blocked.
 */
@ApplicationScoped
public class RedshiftIamDbUserResolver {

    private static final Logger LOG = Logger.getLogger(RedshiftIamDbUserResolver.class);
    private static final String FALLBACK_DB_USER = "IAMR:floci";

    private final IamService iamService;
    private final AccountResolver accountResolver;

    @Inject
    public RedshiftIamDbUserResolver(IamService iamService, AccountResolver accountResolver) {
        this.iamService = iamService;
        this.accountResolver = accountResolver;
    }

    public String resolveDbUser(String authorizationHeader) {
        String accessKeyId = accountResolver.extractAccessKeyId(authorizationHeader);
        return resolveDbUserForAccessKey(accessKeyId);
    }

    public String resolveDbUserForAccessKey(String accessKeyId) {
        Optional<String> arn = iamService.resolveCallerArn(accessKeyId);
        if (arn.isEmpty()) {
            LOG.warnv("GetClusterCredentialsWithIAM caller could not be resolved; using {0}", FALLBACK_DB_USER);
            return FALLBACK_DB_USER;
        }
        return dbUserFor(arn.get());
    }

    /**
     * The DbUser of the IAM identity {@code principalArn} names: an IAM user, a role session, or a role that an AWS
     * service assumes on the customer's behalf, such as the role of an EventBridge rule's Redshift target.
     */
    public static String dbUserFor(String principalArn) {
        String resource = AwsArnUtils.parse(principalArn).resource();
        if (resource.startsWith("assumed-role/")) {
            String[] parts = resource.split("/");
            return parts.length >= 2 ? "IAMR:" + parts[1] : FALLBACK_DB_USER;
        }
        if (resource.startsWith("user/") || resource.startsWith("role/")) {
            // Drop any IAM path prefix (user/team/alice -> alice), matching how AWS names the DbUser.
            return (resource.startsWith("user/") ? "IAM:" : "IAMR:") + resource.substring(resource.lastIndexOf('/') + 1);
        }
        LOG.warnv("GetClusterCredentialsWithIAM caller ARN {0} is not a user or role; using {1}",
                principalArn, FALLBACK_DB_USER);
        return FALLBACK_DB_USER;
    }
}
