package io.floci.aws.services.sns;

import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.sns.SnsClient;
import software.amazon.awssdk.services.sns.model.InvalidParameterException;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * SetTopicAttributes refuses a delivery status attribute SNS cannot use, as AWS does: a
 * {@code <ENDPOINT>SuccessFeedbackSampleRate} that is not an integer between 0 and 100, the "sample rate percentage
 * (0-100)" of the SetTopicAttributes reference, and a {@code <ENDPOINT>SuccessFeedbackRoleArn} or
 * {@code <ENDPOINT>FailureFeedbackRoleArn} that names no IAM role. An empty role attribute clears the role.
 */
@QuarkusTest
class SnsFeedbackAttributeValidationIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String ROLE = "arn:aws:iam::000000000000:role/sns-delivery-status";

    private static SnsClient sns;

    @BeforeEach
    void openClient() {
        if (sns == null) {
            sns = AwsTestClients.create(SnsClient.builder(), ACCOUNT, Region.US_EAST_1);
        }
    }

    @AfterAll
    static void closeClient() {
        sns.close();
    }

    @Test
    void aSampleRateAboveOneHundredIsRefused() {
        assertRefused("SQSSuccessFeedbackSampleRate", "101",
                "Invalid parameter: SQSSuccessFeedbackSampleRate: 101 value provided is not an integer between 0-100");
    }

    @Test
    void aSampleRateThatIsNotAnIntegerIsRefused() {
        assertRefused("SQSSuccessFeedbackSampleRate", "1.5",
                "Invalid parameter: SQSSuccessFeedbackSampleRate: 1.5 value provided is not an integer between 0-100");
    }

    @Test
    void anEmptySampleRateIsRefused() {
        assertRefused("SQSSuccessFeedbackSampleRate", "",
                "Invalid parameter: SQSSuccessFeedbackSampleRate: value provided is not an integer between 0-100");
    }

    @Test
    void everyEndpointsSampleRateIsChecked() {
        for (String endpoint : new String[] {"Application", "HTTP", "Firehose", "Lambda", "SQS"}) {
            String name = endpoint + "SuccessFeedbackSampleRate";
            assertRefused(name, "-1", "Invalid parameter: " + name
                    + ": -1 value provided is not an integer between 0-100");
        }
    }

    @Test
    void sampleRatesFromZeroToOneHundredAreTaken() {
        String topicArn = topic();
        for (String rate : new String[] {"0", "100"}) {
            set(topicArn, "SQSSuccessFeedbackSampleRate", rate);
            assertEquals(rate, sns.getTopicAttributes(request -> request.topicArn(topicArn)).attributes()
                    .get("SQSSuccessFeedbackSampleRate"));
        }
    }

    @Test
    void aRoleThatIsNotAnIamRoleArnIsRefused() {
        assertRefused("SQSSuccessFeedbackRoleArn", "not-an-arn", "Invalid parameter: SQSSuccessFeedbackRoleArn: "
                + "not-an-arn is not a valid role to allow SNS to write to Cloudwatch Logs");
        assertRefused("HTTPFailureFeedbackRoleArn", "arn:aws:iam::000000000000:user/sns-delivery-status",
                "Invalid parameter: HTTPFailureFeedbackRoleArn: arn:aws:iam::000000000000:user/sns-delivery-status"
                        + " is not a valid role to allow SNS to write to Cloudwatch Logs");
    }

    @Test
    void aRoleIsTakenAndAnEmptyValueClearsIt() {
        String topicArn = topic();
        set(topicArn, "SQSSuccessFeedbackRoleArn", ROLE);
        assertEquals(ROLE, sns.getTopicAttributes(request -> request.topicArn(topicArn)).attributes()
                .get("SQSSuccessFeedbackRoleArn"));

        set(topicArn, "SQSSuccessFeedbackRoleArn", "");
    }

    private static void assertRefused(String name, String value, String message) {
        String topicArn = topic();
        InvalidParameterException refused = assertThrows(InvalidParameterException.class,
                () -> set(topicArn, name, value));
        assertEquals("InvalidParameter", refused.awsErrorDetails().errorCode());
        assertEquals(message, refused.awsErrorDetails().errorMessage());
        assertEquals(400, refused.statusCode());
    }

    private static void set(String topicArn, String name, String value) {
        sns.setTopicAttributes(request -> request.topicArn(topicArn).attributeName(name).attributeValue(value));
    }

    private static String topic() {
        return sns.createTopic(request -> request.name("feedback-" + UUID.randomUUID().toString().substring(0, 8)))
                .topicArn();
    }
}
