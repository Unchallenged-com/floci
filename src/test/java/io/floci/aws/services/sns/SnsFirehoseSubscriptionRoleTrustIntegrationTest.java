package io.floci.aws.services.sns;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.IamEnforcementProfile;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.iam.IamClient;
import software.amazon.awssdk.services.sns.SnsClient;
import software.amazon.awssdk.services.sns.model.SnsException;

import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * SNS assumes a Firehose subscription's role to write to the stream, so under IAM enforcement it refuses a role whose
 * trust policy does not let SNS assume it, for the topic the subscription belongs to and in its owner's account.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class SnsFirehoseSubscriptionRoleTrustIntegrationTest {

    private static final String TOPIC_OWNER = "730000000031";
    private static final String SUBSCRIBER = "730000000032";

    @Test
    void aFirehoseSubscriptionRoleThatDoesNotTrustSnsIsRefusedOnSubscribe() {
        try (SnsClient sns = AwsTestClients.create(SnsClient.builder(), SUBSCRIBER, Region.US_EAST_1);
             IamClient iam = AwsTestClients.create(IamClient.builder(), SUBSCRIBER, Region.US_EAST_1)) {
            String suffix = UUID.randomUUID().toString().substring(0, 8);
            String topicArn = sns.createTopic(r -> r.name("xfh-trust-" + suffix)).topicArn();
            String stream = "arn:aws:firehose:us-east-1:" + SUBSCRIBER + ":deliverystream/xfh-trust-" + suffix;
            String lambdaRole = role(iam, "xfh-lambda-" + suffix, trust("lambda.amazonaws.com", ""));
            String snsRole = role(iam, "xfh-sns-" + suffix, trust("sns.amazonaws.com", ""));

            SnsException refused = assertThrows(SnsException.class, () -> sns.subscribe(r -> r.topicArn(topicArn)
                    .protocol("firehose").endpoint(stream).attributes(Map.of("SubscriptionRoleArn", lambdaRole))));

            assertEquals(400, refused.statusCode());
            assertEquals("InvalidParameter", refused.awsErrorDetails().errorCode());
            assertEquals("Invalid parameter: Attributes Reason: SubscriptionRoleArn: " + lambdaRole
                    + " is not a valid role to be assumed by SNS", refused.awsErrorDetails().errorMessage());
            sns.subscribe(r -> r.topicArn(topicArn).protocol("firehose").endpoint(stream)
                    .attributes(Map.of("SubscriptionRoleArn", snsRole)));
        }
    }

    @Test
    void aRoleSetOnASubscriptionToAnotherAccountsTopicMustTrustSnsForTheTopicsOwner() {
        try (SnsClient ownerSns = AwsTestClients.create(SnsClient.builder(), TOPIC_OWNER, Region.US_EAST_1);
             SnsClient sns = AwsTestClients.create(SnsClient.builder(), SUBSCRIBER, Region.US_EAST_1);
             IamClient iam = AwsTestClients.create(IamClient.builder(), SUBSCRIBER, Region.US_EAST_1)) {
            String suffix = UUID.randomUUID().toString().substring(0, 8);
            String topicArn = ownerSns.createTopic(r -> r.name("xfh-source-" + suffix)).topicArn();
            ownerSns.setTopicAttributes(r -> r.topicArn(topicArn).attributeName("Policy").attributeValue(
                    "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":"
                            + "\"arn:aws:iam::" + SUBSCRIBER + ":root\"},\"Action\":\"sns:Subscribe\",\"Resource\":\""
                            + topicArn + "\"}]}"));
            String stream = "arn:aws:firehose:us-east-1:" + SUBSCRIBER + ":deliverystream/xfh-source-" + suffix;
            String plainRole = role(iam, "xfh-plain-" + suffix, trust("sns.amazonaws.com", ""));
            String subscriberSourced = role(iam, "xfh-source-b-" + suffix,
                    trust("sns.amazonaws.com", source(SUBSCRIBER, topicArn)));
            String ownerSourced = role(iam, "xfh-source-a-" + suffix,
                    trust("sns.amazonaws.com", source(TOPIC_OWNER, topicArn)));
            String subscriptionArn = sns.subscribe(r -> r.topicArn(topicArn).protocol("firehose").endpoint(stream)
                    .attributes(Map.of("SubscriptionRoleArn", plainRole))).subscriptionArn();

            // SNS assumes the role for the topic, in its owner's account, whoever owns the subscription.
            SnsException refused = assertThrows(SnsException.class, () -> sns.setSubscriptionAttributes(
                    r -> r.subscriptionArn(subscriptionArn).attributeName("SubscriptionRoleArn")
                            .attributeValue(subscriberSourced)));

            assertEquals(400, refused.statusCode());
            assertEquals("InvalidParameter", refused.awsErrorDetails().errorCode());
            assertEquals("Invalid parameter: SubscriptionRoleArn: " + subscriberSourced
                    + " is not a valid role to be assumed by SNS", refused.awsErrorDetails().errorMessage());
            sns.setSubscriptionAttributes(r -> r.subscriptionArn(subscriptionArn).attributeName("SubscriptionRoleArn")
                    .attributeValue(ownerSourced));
            assertEquals(ownerSourced, sns.getSubscriptionAttributes(r -> r.subscriptionArn(subscriptionArn))
                    .attributes().get("SubscriptionRoleArn"));
        }
    }

    private static String trust(String service, String condition) {
        return "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\""
                + service + "\"},\"Action\":\"sts:AssumeRole\"" + condition + "}]}";
    }

    private static String source(String account, String topicArn) {
        return ",\"Condition\":{\"StringEquals\":{\"aws:SourceAccount\":\"" + account + "\"},"
                + "\"ArnEquals\":{\"aws:SourceArn\":\"" + topicArn + "\"}}";
    }

    private static String role(IamClient iam, String name, String trustPolicy) {
        return iam.createRole(r -> r.roleName(name).assumeRolePolicyDocument(trustPolicy)).role().arn();
    }
}
