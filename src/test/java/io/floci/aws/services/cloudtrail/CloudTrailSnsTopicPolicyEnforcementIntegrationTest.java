package io.floci.aws.services.cloudtrail;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudtrail.CloudTrailClient;
import software.amazon.awssdk.services.cloudtrail.model.CreateTrailResponse;
import software.amazon.awssdk.services.cloudtrail.model.InsufficientSnsTopicPolicyException;
import software.amazon.awssdk.services.cloudtrail.model.TrailNotFoundException;
import software.amazon.awssdk.services.sns.SnsClient;

import java.net.URI;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Under IAM enforcement, CreateTrail and UpdateTrail refuse a topic CloudTrail could not publish to with
 * {@code InsufficientSnsTopicPolicyException}, "thrown when the policy on the Amazon SNS topic is not sufficient"
 * (CloudTrail API Reference, CreateTrail), whose message names both causes:
 * {@code SNS Topic does not exist or the topic policy is incorrect!}. The topic's policy has to let
 * {@code cloudtrail.amazonaws.com} publish, as the CloudTrail User Guide's "Amazon SNS topic policy for CloudTrail"
 * gives it, here under the {@code aws:SourceArn} condition the guide recommends. A refused call leaves no trail, or the
 * trail as it was. Each test runs in its own account.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class CloudTrailSnsTopicPolicyEnforcementIntegrationTest {

    private static final String REFUSAL = "SNS Topic does not exist or the topic policy is incorrect!";

    @TestHTTPResource("/")
    URI endpoint;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void createTrailNamingATopicThatDoesNotExistIsRefused() {
        String account = newAccount();
        String name = trailName();
        try (CloudTrailClient cloudTrail = cloudTrail(account)) {
            InsufficientSnsTopicPolicyException refused = assertThrows(InsufficientSnsTopicPolicyException.class,
                    () -> cloudTrail.createTrail(r -> r.name(name).s3BucketName("logs-" + name)
                            .snsTopicName("missing-" + name)));

            assertEquals(REFUSAL, refused.awsErrorDetails().errorMessage());
            assertEquals(400, refused.statusCode());
            assertThrows(TrailNotFoundException.class, () -> cloudTrail.getTrail(r -> r.name(name)));
        }
    }

    @Test
    void createTrailNamingATopicWithItsDefaultPolicyIsRefused() {
        String account = newAccount();
        String name = trailName();
        createTopic(account, "default-" + name);
        try (CloudTrailClient cloudTrail = cloudTrail(account)) {
            InsufficientSnsTopicPolicyException refused = assertThrows(InsufficientSnsTopicPolicyException.class,
                    () -> cloudTrail.createTrail(r -> r.name(name).s3BucketName("logs-" + name)
                            .snsTopicName("default-" + name)));

            assertEquals(REFUSAL, refused.awsErrorDetails().errorMessage());
            assertThrows(TrailNotFoundException.class, () -> cloudTrail.getTrail(r -> r.name(name)));
        }
    }

    @Test
    void createTrailNamingATopicThatLetsCloudTrailPublishForTheTrailStoresItsArn() {
        String account = newAccount();
        String name = trailName();
        String topicArn = createTopic(account, "granted-" + name);
        setTopicPolicy(account, topicArn, cloudTrailGrant(topicArn, trailArn(account, name)));
        try (CloudTrailClient cloudTrail = cloudTrail(account)) {
            CreateTrailResponse created = cloudTrail.createTrail(r -> r.name(name).s3BucketName("logs-" + name)
                    .snsTopicName("granted-" + name));
            cleanup.register(() -> deleteTrail(account, name));

            assertEquals(topicArn, created.snsTopicARN());
            assertEquals(topicArn, cloudTrail.getTrail(r -> r.name(name)).trail().snsTopicARN());
        }
    }

    @Test
    void createTrailNamingATopicThatLetsCloudTrailPublishForAnotherTrailIsRefused() {
        String account = newAccount();
        String name = trailName();
        String topicArn = createTopic(account, "other-" + name);
        setTopicPolicy(account, topicArn, cloudTrailGrant(topicArn, trailArn(account, "other-" + name)));
        try (CloudTrailClient cloudTrail = cloudTrail(account)) {
            assertThrows(InsufficientSnsTopicPolicyException.class,
                    () -> cloudTrail.createTrail(r -> r.name(name).s3BucketName("logs-" + name)
                            .snsTopicName(topicArn)));
        }
    }

    @Test
    void updateTrailNamingATopicThatRefusesCloudTrailLeavesTheTrailAsItWas() {
        String account = newAccount();
        String name = trailName();
        createTopic(account, "default-" + name);
        try (CloudTrailClient cloudTrail = cloudTrail(account)) {
            cloudTrail.createTrail(r -> r.name(name).s3BucketName("logs-" + name));
            cleanup.register(() -> deleteTrail(account, name));

            InsufficientSnsTopicPolicyException refused = assertThrows(InsufficientSnsTopicPolicyException.class,
                    () -> cloudTrail.updateTrail(r -> r.name(name).s3BucketName("other-" + name)
                            .snsTopicName("default-" + name)));

            assertEquals(REFUSAL, refused.awsErrorDetails().errorMessage());
            assertNull(cloudTrail.getTrail(r -> r.name(name)).trail().snsTopicARN());
            assertEquals("logs-" + name, cloudTrail.getTrail(r -> r.name(name)).trail().s3BucketName());
        }
    }

    private static String cloudTrailGrant(String topicArn, String trailArn) {
        return """
                {"Version":"2012-10-17","Statement":[{
                  "Sid":"AWSCloudTrailSNSPolicy20131101","Effect":"Allow",
                  "Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"SNS:Publish","Resource":"%s",
                  "Condition":{"StringEquals":{"aws:SourceArn":"%s"}}}]}""".formatted(topicArn, trailArn);
    }

    private static String trailArn(String account, String name) {
        return "arn:aws:cloudtrail:us-east-1:" + account + ":trail/" + name;
    }

    private String createTopic(String account, String name) {
        try (SnsClient sns = sns(account)) {
            String topicArn = sns.createTopic(r -> r.name(name)).topicArn();
            cleanup.register(() -> {
                try (SnsClient owner = sns(account)) {
                    owner.deleteTopic(r -> r.topicArn(topicArn));
                }
            });
            return topicArn;
        }
    }

    private void setTopicPolicy(String account, String topicArn, String policy) {
        try (SnsClient sns = sns(account)) {
            sns.setTopicAttributes(r -> r.topicArn(topicArn).attributeName("Policy").attributeValue(policy));
        }
    }

    private void deleteTrail(String account, String name) {
        try (CloudTrailClient cloudTrail = cloudTrail(account)) {
            cloudTrail.deleteTrail(r -> r.name(name));
        }
    }

    private CloudTrailClient cloudTrail(String account) {
        return AwsTestClients.create(CloudTrailClient.builder(), account, Region.US_EAST_1, endpoint);
    }

    private SnsClient sns(String account) {
        return AwsTestClients.create(SnsClient.builder(), account, Region.US_EAST_1, endpoint);
    }

    private static String trailName() {
        return "sns-policy-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private static String newAccount() {
        return String.valueOf(ThreadLocalRandom.current().nextLong(100_000_000_000L, 1_000_000_000_000L));
    }
}
