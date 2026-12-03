package io.floci.aws.services.eventbridge;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.RequestScopes;
import io.floci.aws.core.common.ServiceCallAuthorizer;
import io.floci.aws.services.eventbridge.model.EventBus;
import io.floci.aws.services.iam.IamPolicyEvaluator.Decision;
import io.floci.aws.services.kms.KmsService;
import io.floci.aws.services.kms.model.KmsKey;
import io.floci.aws.services.sns.SnsService;
import io.floci.aws.services.sqs.SqsService;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Decides whether EventBridge, as {@code events.amazonaws.com}, may use the customer managed KMS key that protects an
 * event bus, or the SQS queue or SNS topic it sends an event to as itself. Only with IAM enforcement on; with it off,
 * every key is used, as before.
 *
 * <p>The key has to exist in the resource's account and Region, be enabled, and have a key policy that allows
 * EventBridge {@code kms:GenerateDataKey} and {@code kms:Decrypt}: "the policies on that KMS key must give EventBridge
 * permission to use it on your behalf" (EventBridge User Guide, "Authorizing EventBridge to use a customer managed
 * key"), and "If your Amazon SQS queue is encrypted, you must create a customer-managed KMS key and include the
 * following permission section in your KMS key policy", the same for an encrypted SNS topic (EventBridge User Guide,
 * "Troubleshooting Amazon EventBridge"). An AWS managed key's policy, which AWS writes and nobody can change, names no
 * service principal, so it refuses EventBridge too.
 */
@ApplicationScoped
public class EventBridgeKeyAuthorizer {

    private static final Logger LOG = Logger.getLogger(EventBridgeKeyAuthorizer.class);

    private static final List<String> KEY_ACTIONS = List.of("kms:GenerateDataKey", "kms:Decrypt");
    private static final String BUS_ENCRYPTION_CONTEXT = "kms:EncryptionContext:aws:events:event-bus:arn";
    private static final String KMS_MASTER_KEY_ID = "KmsMasterKeyId";

    private final EmulatorConfig config;
    private final ServiceCallAuthorizer serviceCallAuthorizer;
    private final KmsService kmsService;
    private final SqsService sqsService;
    private final SnsService snsService;

    @Inject
    public EventBridgeKeyAuthorizer(EmulatorConfig config, ServiceCallAuthorizer serviceCallAuthorizer,
                                    KmsService kmsService, SqsService sqsService, SnsService snsService) {
        this.config = config;
        this.serviceCallAuthorizer = serviceCallAuthorizer;
        this.kmsService = kmsService;
        this.sqsService = sqsService;
        this.snsService = snsService;
    }

    /**
     * Whether EventBridge may encrypt and decrypt a custom or partner event on {@code bus}. The key policy is judged
     * with the bus as {@code aws:SourceArn} and as the {@code kms:EncryptionContext:aws:events:event-bus:arn}
     * EventBridge passes: "The context includes a single key–value pair, which contains the event bus ARN"
     * (EventBridge User Guide, "Encrypting EventBridge event buses with AWS KMS keys").
     */
    public boolean mayProtectEventsOn(EventBus bus) {
        if (!enforcing() || isBlank(bus.getKmsKeyIdentifier()) || !AwsArnUtils.isArn(bus.getArn())) {
            return true;
        }
        AwsArnUtils.Arn busArn = AwsArnUtils.parse(bus.getArn());
        Refusal refusal = refusal(bus.getKmsKeyIdentifier(), busArn.accountId(), busArn.region(), bus.getArn(),
                Map.of(BUS_ENCRYPTION_CONTEXT, List.of(bus.getArn())));
        if (refusal != null) {
            LOG.warnv("EventBridge cannot use KMS key {0} of event bus {1} ({2}): the event is not delivered",
                    bus.getKmsKeyIdentifier(), bus.getArn(), refusal);
        }
        return refusal == null;
    }

    /**
     * Refuses, as SQS answers {@code SendMessage}, an event EventBridge sends to {@code queueArn} for {@code sourceArn}
     * when the queue's KMS key does not let it. A queue without {@code KmsMasterKeyId}, unencrypted or encrypted with
     * SQS's own keys, needs no key permission.
     */
    public void authorizeQueue(String queueArn, String sourceArn) {
        if (!enforcing() || !AwsArnUtils.isArnFor(queueArn, "sqs")) {
            return;
        }
        AwsArnUtils.Arn arn = AwsArnUtils.parse(queueArn);
        String keyId = RequestScopes.callAs(arn.accountId(), arn.region(), () -> sqsService.getQueueAttributes(
                AwsArnUtils.arnToQueueUrl(queueArn, config.baseUrl()), List.of(KMS_MASTER_KEY_ID), arn.region())
                .get(KMS_MASTER_KEY_ID));
        Refusal refusal = refusal(keyId, arn.accountId(), arn.region(), sourceArn, Map.of());
        if (refusal != null) {
            throw new AwsException(refusal.sqsCode, refusal.sqsMessage, 400);
        }
    }

    /** As {@link #authorizeQueue}, for an SNS topic, as SNS answers {@code Publish}. */
    public void authorizeTopic(String topicArn, String sourceArn) {
        if (!enforcing() || !AwsArnUtils.isArnFor(topicArn, "sns")) {
            return;
        }
        AwsArnUtils.Arn arn = AwsArnUtils.parse(topicArn);
        String keyId = RequestScopes.callAs(arn.accountId(), arn.region(), () ->
                snsService.getTopicAttributes(topicArn, arn.region()).get(KMS_MASTER_KEY_ID));
        Refusal refusal = refusal(keyId, arn.accountId(), arn.region(), sourceArn, Map.of());
        if (refusal != null) {
            throw new AwsException(refusal.snsCode, refusal.snsMessage, 400);
        }
    }

    /** Why EventBridge may not use the key {@code keyId} names in the account and Region, or null when it may. */
    private Refusal refusal(String keyId, String accountId, String region, String sourceArn,
                            Map<String, List<String>> requestKeys) {
        if (isBlank(keyId)) {
            return null;
        }
        Optional<KmsKey> key = RequestScopes.callAs(accountId, region, () ->
                kmsService.findKeyArnOfAccount(keyId, accountId, region)
                        .map(keyArn -> kmsService.describeKey(keyArn, region)));
        if (key.isEmpty()) {
            return Refusal.NOT_FOUND;
        }
        String state = key.get().getKeyState();
        if ("Disabled".equals(state)) {
            return Refusal.DISABLED;
        }
        if (!"Enabled".equals(state)) {
            return Refusal.INVALID_STATE;
        }
        String sourceAccount = AwsArnUtils.isArn(sourceArn) ? AwsArnUtils.parse(sourceArn).accountId() : null;
        for (String action : KEY_ACTIONS) {
            if (serviceCallAuthorizer.authorize("events", action, key.get().getArn(), sourceArn, sourceAccount,
                    requestKeys) != Decision.ALLOW) {
                return Refusal.ACCESS_DENIED;
            }
        }
        return null;
    }

    private boolean enforcing() {
        return config.services().iam().enforcementEnabled();
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    /**
     * The errors SQS's {@code SendMessage} and SNS's {@code Publish} answer for a key their caller cannot use, with the
     * messages their API references give them, {@code KmsDisabled}'s included.
     */
    private enum Refusal {
        NOT_FOUND("KmsNotFound", "The request was rejected because the specified entity or resource could not be found.",
                "KMSNotFound", "The request was rejected because the specified entity or resource can't be found."),
        DISABLED("KmsDisabled", "The request was denied due to request throttling.",
                "KMSDisabled", "The request was rejected because the specified Amazon Web Services KMS key isn't enabled."),
        INVALID_STATE("KmsInvalidState",
                "The request was rejected because the state of the specified resource is not valid for this request.",
                "KMSInvalidState",
                "The request was rejected because the state of the specified resource isn't valid for this request."),
        ACCESS_DENIED("KmsAccessDenied", "The caller doesn't have the required KMS access.",
                "KMSAccessDenied", "The ciphertext references a key that doesn't exist or that you don't have access to.");

        private final String sqsCode;
        private final String sqsMessage;
        private final String snsCode;
        private final String snsMessage;

        Refusal(String sqsCode, String sqsMessage, String snsCode, String snsMessage) {
            this.sqsCode = sqsCode;
            this.sqsMessage = sqsMessage;
            this.snsCode = snsCode;
            this.snsMessage = snsMessage;
        }
    }
}
