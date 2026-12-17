package io.floci.aws.services.sns;

import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudwatchlogs.CloudWatchLogsClient;
import software.amazon.awssdk.services.cloudwatchlogs.model.ResourceNotFoundException;
import software.amazon.awssdk.services.iam.IamClient;
import software.amazon.awssdk.services.sns.SnsClient;
import software.amazon.awssdk.services.sns.model.InvalidParameterException;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.QueueAttributeName;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Under IAM enforcement, SNS writes a topic's delivery status logs as its feedback role: a role that trusts SNS and
 * may create the log group and stream and put events gets the record, and a role that may not write, or that no
 * longer trusts SNS, gets none, while the delivery itself goes on. SetTopicAttributes refuses a role that does not
 * trust SNS.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class SnsDeliveryStatusLogsRoleIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String SNS_TRUST = """
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
              "Principal":{"Service":"sns.amazonaws.com"},"Action":"sts:AssumeRole"}]}""";
    private static final String OTHER_TRUST = """
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
              "Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}""";
    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();

    private static IamClient iam;
    private static SnsClient sns;
    private static SqsClient sqs;
    private static CloudWatchLogsClient logs;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @BeforeEach
    void openClients() {
        if (iam != null) {
            return;
        }
        iam = AwsTestClients.create(IamClient.builder(), ACCOUNT, Region.AWS_GLOBAL);
        sns = AwsTestClients.create(SnsClient.builder(), ACCOUNT, Region.US_EAST_1);
        sqs = AwsTestClients.create(SqsClient.builder(), ACCOUNT, Region.US_EAST_1);
        logs = AwsTestClients.create(CloudWatchLogsClient.builder(), ACCOUNT, Region.US_EAST_1);
    }

    @AfterAll
    static void closeClients() {
        iam.close();
        sns.close();
        sqs.close();
        logs.close();
    }

    @Test
    void aRoleThatMayWriteTheTopicsLogsGetsTheRecord() {
        String name = "status-role-allowed-" + suffix();
        String queueUrl = deliverTo(name, role(name, SNS_TRUST, "Allow"));

        sns.publish(request -> request.topicArn(topicArn(name)).message("logged"));

        assertEquals(1, sqs.receiveMessage(request -> request.queueUrl(queueUrl)).messages().size());
        assertEquals(1, logs.filterLogEvents(request -> request.logGroupName(group(name))).events().size());
    }

    @Test
    void aRoleThatMayNotWriteTheTopicsLogsWritesNothing() {
        String name = "status-role-denied-" + suffix();
        String queueUrl = deliverTo(name, role(name, SNS_TRUST, "Deny"));

        sns.publish(request -> request.topicArn(topicArn(name)).message("not logged"));

        assertEquals(1, sqs.receiveMessage(request -> request.queueUrl(queueUrl)).messages().size());
        assertFalse(logGroupExists(group(name)));
    }

    /**
     * SNS assumes a feedback role whose policy refuses the writes before it tries them, as 2026 records show: the
     * publication logged nothing, and CloudTrail recorded SNS's AssumeRole of the role.
     */
    @Test
    void aRoleThatMayNotWriteTheTopicsLogsIsStillAssumed() throws Exception {
        String name = "status-role-assumed-" + suffix();
        String roleArn = role(name, SNS_TRUST, "Deny");
        deliverTo(name, roleArn);

        sns.publish(request -> request.topicArn(topicArn(name)).message("not logged"));

        assertEquals(1, assumptionsOf(roleArn));
    }

    @Test
    void aRoleThatNoLongerTrustsSnsWritesNothing() {
        String name = "status-role-untrusted-" + suffix();
        String queueUrl = deliverTo(name, role(name, SNS_TRUST, "Allow"));
        iam.updateAssumeRolePolicy(request -> request.roleName(name).policyDocument(OTHER_TRUST));

        sns.publish(request -> request.topicArn(topicArn(name)).message("not logged"));

        assertEquals(1, sqs.receiveMessage(request -> request.queueUrl(queueUrl)).messages().size());
        assertFalse(logGroupExists(group(name)));
    }

    @Test
    void aRoleThatDoesNotTrustSnsIsRefused() {
        String name = "status-role-refused-" + suffix();
        String roleArn = role(name, OTHER_TRUST, "Allow");
        String topicArn = sns.createTopic(request -> request.name(name)).topicArn();

        InvalidParameterException refused = assertThrows(InvalidParameterException.class,
                () -> sns.setTopicAttributes(request -> request.topicArn(topicArn)
                        .attributeName("SQSSuccessFeedbackRoleArn").attributeValue(roleArn)));

        assertEquals("Invalid parameter: SQSSuccessFeedbackRoleArn: " + roleArn
                + " is not a valid role to allow SNS to write to Cloudwatch Logs",
                refused.awsErrorDetails().errorMessage());
        assertFalse(sns.getTopicAttributes(request -> request.topicArn(topicArn)).attributes()
                .containsKey("SQSSuccessFeedbackRoleArn"));
    }

    /** A topic with an SQS subscription whose successful deliveries are logged as {@code roleArn}. */
    private static String deliverTo(String name, String roleArn) {
        String topicArn = sns.createTopic(request -> request.name(name)).topicArn();
        String queueUrl = sqs.createQueue(request -> request.queueName(name)).queueUrl();
        String queueArn = sqs.getQueueAttributes(request -> request.queueUrl(queueUrl)
                .attributeNames(QueueAttributeName.QUEUE_ARN)).attributes().get(QueueAttributeName.QUEUE_ARN);
        sqs.setQueueAttributes(request -> request.queueUrl(queueUrl).attributes(Map.of(QueueAttributeName.POLICY, """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                  "Principal":{"Service":"sns.amazonaws.com"},"Action":"sqs:SendMessage","Resource":"%s",
                  "Condition":{"ArnEquals":{"aws:SourceArn":"%s"}}}]}""".formatted(queueArn, topicArn))));
        sns.subscribe(request -> request.topicArn(topicArn).protocol("sqs").endpoint(queueArn)
                .returnSubscriptionArn(true));
        sns.setTopicAttributes(request -> request.topicArn(topicArn).attributeName("SQSSuccessFeedbackRoleArn")
                .attributeValue(roleArn));
        return queueUrl;
    }

    /** A role with the policy the Developer Guide asks for on the topic's log groups, allowed or denied. */
    private static String role(String name, String trust, String effect) {
        String roleArn = iam.createRole(request -> request.roleName(name).assumeRolePolicyDocument(trust))
                .role().arn();
        iam.putRolePolicy(request -> request.roleName(name).policyName("feedback").policyDocument("""
                {"Version":"2012-10-17","Statement":[{"Effect":"%s",
                  "Action":["logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"],
                  "Resource":"arn:aws:logs:us-east-1:%s:log-group:sns/us-east-1/%s/%s*"}]}"""
                .formatted(effect, ACCOUNT, ACCOUNT, name)));
        return roleArn;
    }

    /** How many {@code AssumeRole} records SNS's sessions of {@code roleArn} left in the account's event history. */
    private static long assumptionsOf(String roleArn) throws Exception {
        List<String> history = CloudTrailRequests.invokeCloudTrail(auth(ACCOUNT, "cloudtrail"), "LookupEvents",
                        "{\"LookupAttributes\":[{\"AttributeKey\":\"EventName\",\"AttributeValue\":\"AssumeRole\"}]}")
                .then().statusCode(200).extract().jsonPath().getList("Events.CloudTrailEvent", String.class);
        long count = 0;
        for (String event : history) {
            JsonNode record = MAPPER.readTree(event);
            if (roleArn.equals(record.at("/requestParameters/roleArn").asString())
                    && "sns.amazonaws.com".equals(record.at("/userIdentity/invokedBy").asString())) {
                count++;
            }
        }
        return count;
    }

    private static String topicArn(String name) {
        return "arn:aws:sns:us-east-1:" + ACCOUNT + ":" + name;
    }

    private static String group(String name) {
        return "sns/us-east-1/" + ACCOUNT + "/" + name;
    }

    private static boolean logGroupExists(String logGroupName) {
        try {
            logs.filterLogEvents(request -> request.logGroupName(logGroupName));
            return true;
        } catch (ResourceNotFoundException e) {
            return false;
        }
    }

    private static String suffix() {
        return UUID.randomUUID().toString().substring(0, 8);
    }
}
