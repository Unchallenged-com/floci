package io.floci.aws.services.sns;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.AwsArnShapes;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.services.iam.AssumeRolePolicyEvaluator;
import io.floci.aws.services.iam.IamService;
import io.floci.aws.services.iam.model.IamRole;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.util.Optional;

/**
 * Whether SNS may assume a subscription's role: SNS assumes it for the topic the subscription belongs to, so the
 * role's trust policy is read with the topic as {@code aws:SourceArn} and the topic's owner as
 * {@code aws:SourceAccount}, whichever account owns the subscription.
 *
 * <p>Only decided with IAM enforcement on, and only for a role IAM holds.
 */
@ApplicationScoped
public class SnsSubscriptionRoleTrust {

    private static final String SNS = ServicePrincipals.of("sns");

    private final EmulatorConfig config;
    private final IamService iamService;
    private final AssumeRolePolicyEvaluator trustEvaluator;

    @Inject
    public SnsSubscriptionRoleTrust(EmulatorConfig config, IamService iamService,
                                    AssumeRolePolicyEvaluator trustEvaluator) {
        this.config = config;
        this.iamService = iamService;
        this.trustEvaluator = trustEvaluator;
    }

    /** True when the role exists and its trust policy does not let SNS assume it for {@code topicArn}. */
    public boolean refuses(String roleArn, String topicArn) {
        if (!config.services().iam().enforcementEnabled()) {
            return false;
        }
        AwsArnUtils.Arn role = AwsArnUtils.parse(roleArn);
        Optional<IamRole> found = AwsArnShapes.roleName(role)
                .flatMap(name -> iamService.findRole(role.accountId(), name))
                .filter(candidate -> IamService.roleArnMatches(roleArn, candidate));
        return found.isPresent()
                && !trustEvaluator.allowsService(found.get(), SNS, topicArn, AwsArnUtils.parse(topicArn).accountId());
    }
}
