package io.floci.aws.services.cloudtrail;

import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudtrail.CloudTrailClient;
import software.amazon.awssdk.services.cloudtrail.model.CreateTrailResponse;
import software.amazon.awssdk.services.cloudtrail.model.Trail;
import software.amazon.awssdk.services.cloudtrail.model.UpdateTrailResponse;

import java.net.URI;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * {@code SnsTopicName} is "the name or ARN of the Amazon SNS topic defined for notification of log file delivery",
 * and a trail reports the topic as {@code SnsTopicARN}, "the ARN of the Amazon SNS topic that CloudTrail uses to send
 * notifications when log files are delivered" (CloudTrail API Reference, CreateTrail). A name is the topic of that name
 * in the trail's Region and account. Without IAM enforcement the topic is not checked: none of these topics exists.
 * Each test runs in its own account.
 */
@QuarkusTest
class CloudTrailSnsTopicIntegrationTest {

    @TestHTTPResource("/")
    URI endpoint;

    @Test
    @SuppressWarnings("deprecation")
    void createTrailNamingATopicByNameReportsTheTopicsArn() {
        String account = newAccount();
        String name = trailName();
        String topicArn = "arn:aws:sns:us-east-1:" + account + ":alerts";
        try (CloudTrailClient cloudTrail = cloudTrail(account, Region.US_EAST_1)) {
            CreateTrailResponse created = cloudTrail.createTrail(r -> r.name(name).s3BucketName("logs-" + name)
                    .snsTopicName("alerts"));

            assertEquals(topicArn, created.snsTopicARN());
            assertEquals("alerts", created.snsTopicName());
            assertEquals(topicArn, cloudTrail.getTrail(r -> r.name(name)).trail().snsTopicARN());
            Trail described = cloudTrail.describeTrails(r -> r.trailNameList(name)).trailList().getFirst();
            assertEquals(topicArn, described.snsTopicARN());
        }
    }

    @Test
    @SuppressWarnings("deprecation")
    void getTrailAndDescribeTrailsReportTheTopicsNameBesideItsArn() {
        String account = newAccount();
        String named = trailName();
        String byArn = trailName();
        String sharedTopicArn = "arn:aws:sns:us-east-1:" + newAccount() + ":shared-alerts";
        try (CloudTrailClient cloudTrail = cloudTrail(account, Region.US_EAST_1)) {
            cloudTrail.createTrail(r -> r.name(named).s3BucketName("logs-" + named).snsTopicName("alerts"));
            cloudTrail.createTrail(r -> r.name(byArn).s3BucketName("logs-" + byArn).snsTopicName(sharedTopicArn));

            assertEquals("alerts", cloudTrail.getTrail(r -> r.name(named)).trail().snsTopicName());
            assertEquals("shared-alerts", cloudTrail.getTrail(r -> r.name(byArn)).trail().snsTopicName());
            Trail described = cloudTrail.describeTrails(r -> r.trailNameList(named)).trailList().getFirst();
            assertEquals("arn:aws:sns:us-east-1:" + account + ":alerts", described.snsTopicARN());
            assertEquals("alerts", described.snsTopicName());
        }
    }

    @Test
    void updateTrailNamingATopicByNameReportsTheArnInTheTrailsRegion() {
        String account = newAccount();
        String name = trailName();
        try (CloudTrailClient cloudTrail = cloudTrail(account, Region.EU_WEST_1)) {
            cloudTrail.createTrail(r -> r.name(name).s3BucketName("logs-" + name));

            UpdateTrailResponse updated = cloudTrail.updateTrail(r -> r.name(name).snsTopicName("alerts"));

            String topicArn = "arn:aws:sns:eu-west-1:" + account + ":alerts";
            assertEquals(topicArn, updated.snsTopicARN());
            assertEquals(topicArn, cloudTrail.getTrail(r -> r.name(name)).trail().snsTopicARN());
        }
    }

    @Test
    void aTopicNamedByArnIsKeptAsGiven() {
        String account = newAccount();
        String name = trailName();
        String topicArn = "arn:aws:sns:us-east-1:" + newAccount() + ":shared-alerts";
        try (CloudTrailClient cloudTrail = cloudTrail(account, Region.US_EAST_1)) {
            CreateTrailResponse created = cloudTrail.createTrail(r -> r.name(name).s3BucketName("logs-" + name)
                    .snsTopicName(topicArn));

            assertEquals(topicArn, created.snsTopicARN());
            assertEquals(topicArn, cloudTrail.getTrail(r -> r.name(name)).trail().snsTopicARN());
        }
    }

    private CloudTrailClient cloudTrail(String account, Region region) {
        return AwsTestClients.create(CloudTrailClient.builder(), account, region, endpoint);
    }

    private static String trailName() {
        return "sns-trail-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private static String newAccount() {
        return String.valueOf(ThreadLocalRandom.current().nextLong(100_000_000_000L, 1_000_000_000_000L));
    }
}
