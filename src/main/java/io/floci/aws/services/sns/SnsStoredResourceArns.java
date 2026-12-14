package io.floci.aws.services.sns;

import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.common.StoredResourceArns;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * IAM's lookups of what SNS holds on a topic, for the {@code sns} namespace: its tags, and the KMS key it is encrypted
 * with, which a publish asks KMS to use as the caller, with the errors SNS answers when KMS refuses it.
 */
@ApplicationScoped
public class SnsStoredResourceArns implements StoredResourceArns {

    private static final String NAMESPACE = "sns";
    private static final String KMS_MASTER_KEY_ID = "KmsMasterKeyId";

    private final SnsService sns;
    private final RegionResolver regionResolver;

    @Inject
    public SnsStoredResourceArns(SnsService sns, RegionResolver regionResolver) {
        this.sns = sns;
        this.regionResolver = regionResolver;
    }

    @Override
    public String namespace() {
        return NAMESPACE;
    }

    /** A request names a topic by its ARN, or creates one by its name: nothing to find. */
    @Override
    public Optional<String> find(String type, List<String> names, String region) {
        return Optional.empty();
    }

    /**
     * The {@code KmsMasterKeyId} of the topic whose ARN is {@code arn}, read in the topic's account: the key a publish
     * uses. None for a topic without one.
     */
    @Override
    public Optional<String> recorded(String arn, String member) {
        if (!KMS_MASTER_KEY_ID.equals(member) || !AwsArnUtils.isArnFor(arn, NAMESPACE)) {
            return Optional.empty();
        }
        String account = AwsArnUtils.parse(arn).accountId();
        return account.isBlank() ? Optional.empty() : sns.topicKmsKeyInAccount(account, arn);
    }

    /**
     * The errors the SNS API reference lists for {@code Publish} and {@code PublishBatch} when KMS refuses the topic's
     * key, with the descriptions it gives them (https://docs.aws.amazon.com/sns/latest/api/API_Publish.html), all 400.
     */
    @Override
    public Optional<AwsException> forwardedRefusal(String action, ForwardRefusal refusal) {
        if (!action.startsWith("kms:")) {
            return Optional.empty();
        }
        return Optional.of(switch (refusal) {
            case NOT_HELD -> new AwsException("KMSNotFound",
                    "The request was rejected because the specified entity or resource can't be found.", 400);
            case DISABLED -> new AwsException("KMSDisabled",
                    "The request was rejected because the specified AWS KMS key isn't enabled.", 400);
            case INVALID_STATE -> new AwsException("KMSInvalidState",
                    "The request was rejected because the state of the specified resource isn't valid for this request.",
                    400);
            case ACCESS_DENIED -> new AwsException("KMSAccessDenied",
                    "The ciphertext references a key that doesn't exist or that you don't have access to.", 400);
        });
    }

    /**
     * The tags of the topic whose ARN is {@code arn}, in the request's account, where the tag handlers read: an ARN of
     * another account names none. The topic is read in place under the whole ARN, in the ARN's Region. A tag without a
     * value reads as an empty one. Tag calls give the topic a new map, so the read is of one whole set.
     */
    @Override
    public Map<String, String> storedTags(String arn) {
        if (!AwsArnUtils.isArnFor(arn, NAMESPACE)) {
            return Map.of();
        }
        String account = regionResolver.getAccountId();
        if (!AwsArnUtils.parse(arn).accountId().equals(account)) {
            return Map.of();
        }
        return StoredResourceArns.withEmptyValues(sns.topicTagsInAccount(account, arn));
    }
}
