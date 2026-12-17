package io.floci.aws.services.sns;

import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudwatchlogs.CloudWatchLogsClient;
import software.amazon.awssdk.services.cloudwatchlogs.model.FilteredLogEvent;
import software.amazon.awssdk.services.cloudwatchlogs.model.ResourceNotFoundException;
import software.amazon.awssdk.services.sns.SnsClient;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.Message;
import software.amazon.awssdk.services.sqs.model.QueueAttributeName;
import tools.jackson.databind.JsonNode;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A topic's delivery status logs, as the Amazon SNS Developer Guide describes them: with a
 * {@code <protocol>SuccessFeedbackRoleArn}, a sampled share of the deliveries an SQS queue, a Lambda function or a
 * Firehose stream took is logged to {@code sns/<region>/<account>/<topic>}, and with a
 * {@code <protocol>FailureFeedbackRoleArn} every failed delivery to {@code sns/<region>/<account>/<topic>/Failure}.
 * The records have the fields SNS writes for these protocols.
 */
@QuarkusTest
class SnsDeliveryStatusLogsIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String ROLE = "arn:aws:iam::000000000000:role/sns-delivery-status";
    private static final String FIREHOSE_JSON = "application/x-amz-json-1.1";

    private static SnsClient sns;
    private static SqsClient sqs;
    private static CloudWatchLogsClient logs;

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @BeforeEach
    void openClients() {
        if (sns != null) {
            return;
        }
        sns = AwsTestClients.create(SnsClient.builder(), ACCOUNT, Region.US_EAST_1);
        sqs = AwsTestClients.create(SqsClient.builder(), ACCOUNT, Region.US_EAST_1);
        logs = AwsTestClients.create(CloudWatchLogsClient.builder(), ACCOUNT, Region.US_EAST_1);
    }

    @AfterAll
    static void closeClients() {
        sns.close();
        sqs.close();
        logs.close();
    }

    @Test
    void anSqsDeliveryIsLoggedToTheTopicsLogGroupWithTheQueuesAnswer() {
        String name = "status-sqs-" + suffix();
        String topicArn = topic(name);
        String queueUrl = sqs.createQueue(request -> request.queueName(name)).queueUrl();
        String queueArn = queueArn(queueUrl);
        subscribe(topicArn, "sqs", queueArn);
        setAttribute(topicArn, "SQSSuccessFeedbackRoleArn", ROLE);
        String message = "{\"order\":\"o-1\"}";

        String messageId = sns.publish(request -> request.topicArn(topicArn).message(message)).messageId();

        List<FilteredLogEvent> events = events("sns/us-east-1/" + ACCOUNT + "/" + name);
        assertEquals(1, events.size());
        assertTrue(isUuid(events.getFirst().logStreamName()), events.getFirst().logStreamName());
        JsonNode record = json(events.getFirst().message());
        assertEquals(List.of("notification", "delivery", "status"), fieldNames(record));
        assertEquals(List.of("messageMD5Sum", "messageId", "topicArn", "timestamp"),
                fieldNames(record.path("notification")));
        assertEquals(md5(message), record.at("/notification/messageMD5Sum").asString());
        assertEquals(messageId, record.at("/notification/messageId").asString());
        assertEquals(topicArn, record.at("/notification/topicArn").asString());
        assertTrue(record.at("/notification/timestamp").asString()
                .matches("\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2}\\.\\d{3}"), record.toString());
        assertEquals(List.of("deliveryId", "destination", "providerResponse", "dwellTimeMs", "statusCode"),
                fieldNames(record.path("delivery")));
        assertTrue(isUuid(record.at("/delivery/deliveryId").asString()), record.toString());
        assertEquals(queueArn, record.at("/delivery/destination").asString());
        JsonNode response = json(record.at("/delivery/providerResponse").asString());
        assertEquals(List.of("sqsRequestId", "sqsMessageId"), fieldNames(response));
        Message received = sqs.receiveMessage(request -> request.queueUrl(queueUrl)).messages().getFirst();
        assertEquals(received.messageId(), response.path("sqsMessageId").asString());
        assertTrue(record.at("/delivery/dwellTimeMs").isIntegralNumber(), record.toString());
        assertTrue(record.at("/delivery/dwellTimeMs").asLong() >= 0, record.toString());
        assertEquals(200, record.at("/delivery/statusCode").asInt());
        assertEquals("SUCCESS", record.path("status").asString());
        assertFalse(logGroupExists("sns/us-east-1/" + ACCOUNT + "/" + name + "/Failure"));
    }

    @Test
    void aSubscriptionsRedrivePolicyIsInTheRecord() {
        String name = "status-redrive-" + suffix();
        String topicArn = topic(name);
        String queueArn = queueArn(sqs.createQueue(request -> request.queueName(name)).queueUrl());
        String deadLetterArn = queueArn(sqs.createQueue(request -> request.queueName(name + "-dlq")).queueUrl());
        String subscriptionArn = subscribe(topicArn, "sqs", queueArn);
        String redrivePolicy = "{\"deadLetterTargetArn\":\"" + deadLetterArn + "\"}";
        sns.setSubscriptionAttributes(request -> request.subscriptionArn(subscriptionArn)
                .attributeName("RedrivePolicy").attributeValue(redrivePolicy));
        setAttribute(topicArn, "SQSSuccessFeedbackRoleArn", ROLE);

        sns.publish(request -> request.topicArn(topicArn).message("redrive"));

        JsonNode record = json(events("sns/us-east-1/" + ACCOUNT + "/" + name).getFirst().message());
        assertEquals(List.of("deliveryId", "redrivePolicy", "destination", "providerResponse", "dwellTimeMs",
                "statusCode"), fieldNames(record.path("delivery")));
        assertEquals(redrivePolicy, record.at("/delivery/redrivePolicy").asString());
    }

    @Test
    void aSampleRateOfZeroLogsNoSuccessfulDelivery() {
        String name = "status-zero-" + suffix();
        String topicArn = topic(name);
        subscribe(topicArn, "sqs", queueArn(sqs.createQueue(request -> request.queueName(name)).queueUrl()));
        setAttribute(topicArn, "SQSSuccessFeedbackRoleArn", ROLE);
        setAttribute(topicArn, "SQSSuccessFeedbackSampleRate", "0");

        sns.publish(request -> request.topicArn(topicArn).message("not sampled"));

        assertFalse(logGroupExists("sns/us-east-1/" + ACCOUNT + "/" + name));
    }

    @Test
    void aTopicWithoutFeedbackRolesLogsNothing() {
        String name = "status-none-" + suffix();
        String topicArn = topic(name);
        subscribe(topicArn, "sqs", queueArn(sqs.createQueue(request -> request.queueName(name)).queueUrl()));
        subscribe(topicArn, "sqs", "arn:aws:sqs:us-east-1:000000000000:" + name + "-missing");

        sns.publish(request -> request.topicArn(topicArn).message("unlogged"));

        assertFalse(logGroupExists("sns/us-east-1/" + ACCOUNT + "/" + name));
        assertFalse(logGroupExists("sns/us-east-1/" + ACCOUNT + "/" + name + "/Failure"));
    }

    @Test
    void aFailedSqsDeliveryIsLoggedToTheFailureLogGroup() {
        String name = "status-sqs-failed-" + suffix();
        String topicArn = topic(name);
        String missingQueue = "arn:aws:sqs:us-east-1:000000000000:" + name + "-missing";
        subscribe(topicArn, "sqs", missingQueue);
        setAttribute(topicArn, "SQSSuccessFeedbackRoleArn", ROLE);
        setAttribute(topicArn, "SQSFailureFeedbackRoleArn", ROLE);

        String messageId = sns.publish(request -> request.topicArn(topicArn).message("lost")).messageId();

        assertFalse(logGroupExists("sns/us-east-1/" + ACCOUNT + "/" + name));
        List<FilteredLogEvent> events = events("sns/us-east-1/" + ACCOUNT + "/" + name + "/Failure");
        assertEquals(1, events.size());
        JsonNode record = json(events.getFirst().message());
        assertEquals(messageId, record.at("/notification/messageId").asString());
        assertEquals(missingQueue, record.at("/delivery/destination").asString());
        JsonNode response = json(record.at("/delivery/providerResponse").asString());
        assertEquals(List.of("ErrorCode", "ErrorMessage", "sqsRequestId"), fieldNames(response));
        assertEquals("AWS.SimpleQueueService.NonExistentQueue", response.path("ErrorCode").asString());
        assertEquals("Unrecoverable", response.path("sqsRequestId").asString());
        assertEquals(400, record.at("/delivery/statusCode").asInt());
        assertEquals("FAILURE", record.path("status").asString());
    }

    @Test
    void aFailedLambdaDeliveryIsLoggedToTheFailureLogGroup() {
        String name = "status-lambda-failed-" + suffix();
        String topicArn = topic(name);
        String missingFunction = "arn:aws:lambda:us-east-1:000000000000:function:" + name;
        subscribe(topicArn, "lambda", missingFunction);
        setAttribute(topicArn, "LambdaFailureFeedbackRoleArn", ROLE);

        sns.publish(request -> request.topicArn(topicArn).message("lost"));

        JsonNode record = json(events("sns/us-east-1/" + ACCOUNT + "/" + name + "/Failure").getFirst().message());
        assertEquals(missingFunction, record.at("/delivery/destination").asString());
        JsonNode response = json(record.at("/delivery/providerResponse").asString());
        assertEquals(List.of("ErrorCode", "ErrorMessage", "lambdaRequestId"), fieldNames(response));
        assertEquals("ResourceNotFoundException", response.path("ErrorCode").asString());
        assertEquals("Unrecoverable", response.path("lambdaRequestId").asString());
        assertEquals(404, record.at("/delivery/statusCode").asInt());
        assertEquals("FAILURE", record.path("status").asString());
    }

    @Test
    void aFailedDeliveryWithoutAFailureRoleIsNotLogged() {
        String name = "status-no-failure-role-" + suffix();
        String topicArn = topic(name);
        subscribe(topicArn, "sqs", "arn:aws:sqs:us-east-1:000000000000:" + name + "-missing");
        setAttribute(topicArn, "SQSSuccessFeedbackRoleArn", ROLE);

        sns.publish(request -> request.topicArn(topicArn).message("lost"));

        assertFalse(logGroupExists("sns/us-east-1/" + ACCOUNT + "/" + name + "/Failure"));
    }

    @Test
    void aFirehoseDeliveryIsLoggedWithTheStreamsRequestId() {
        String name = "status-firehose-" + suffix();
        given().when().put("/" + name).then().statusCode(200);
        given().contentType(FIREHOSE_JSON)
                .header("X-Amz-Target", "Firehose_20150804.CreateDeliveryStream")
                .body("""
                        {"DeliveryStreamName":"%s","ExtendedS3DestinationConfiguration":{
                          "RoleARN":"arn:aws:iam::000000000000:role/firehose-role","BucketARN":"arn:aws:s3:::%s"}}
                        """.formatted(name, name))
                .when().post("/").then().statusCode(200);
        String streamArn = "arn:aws:firehose:us-east-1:000000000000:deliverystream/" + name;
        String topicArn = topic(name);
        sns.subscribe(request -> request.topicArn(topicArn).protocol("firehose").endpoint(streamArn)
                .attributes(Map.of("SubscriptionRoleArn", "arn:aws:iam::000000000000:role/firehose-role"))
                .returnSubscriptionArn(true));
        setAttribute(topicArn, "FirehoseSuccessFeedbackRoleArn", ROLE);

        sns.publish(request -> request.topicArn(topicArn).message("streamed"));

        JsonNode record = json(events("sns/us-east-1/" + ACCOUNT + "/" + name).getFirst().message());
        assertEquals(streamArn, record.at("/delivery/destination").asString());
        JsonNode response = json(record.at("/delivery/providerResponse").asString());
        assertEquals(List.of("firehoseRequestId"), fieldNames(response));
        assertTrue(isUuid(response.path("firehoseRequestId").asString()), response.toString());
        assertEquals(200, record.at("/delivery/statusCode").asInt());
        assertEquals("SUCCESS", record.path("status").asString());
    }

    @Test
    void everyDeliveryOfATopicGoesToOneLogStream() {
        String name = "status-stream-" + suffix();
        String topicArn = topic(name);
        subscribe(topicArn, "sqs", queueArn(sqs.createQueue(request -> request.queueName(name)).queueUrl()));
        subscribe(topicArn, "sqs", queueArn(sqs.createQueue(request -> request.queueName(name + "-2")).queueUrl()));
        setAttribute(topicArn, "SQSSuccessFeedbackRoleArn", ROLE);

        sns.publish(request -> request.topicArn(topicArn).message("first"));
        sns.publish(request -> request.topicArn(topicArn).message("second"));

        List<FilteredLogEvent> events = events("sns/us-east-1/" + ACCOUNT + "/" + name);
        assertEquals(4, events.size());
        assertEquals(1, events.stream().map(FilteredLogEvent::logStreamName).distinct().count());
    }

    private static String topic(String name) {
        return sns.createTopic(request -> request.name(name)).topicArn();
    }

    private static String subscribe(String topicArn, String protocol, String endpoint) {
        return sns.subscribe(request -> request.topicArn(topicArn).protocol(protocol).endpoint(endpoint)
                .returnSubscriptionArn(true)).subscriptionArn();
    }

    private static void setAttribute(String topicArn, String name, String value) {
        sns.setTopicAttributes(request -> request.topicArn(topicArn).attributeName(name).attributeValue(value));
    }

    private static String queueArn(String queueUrl) {
        return sqs.getQueueAttributes(request -> request.queueUrl(queueUrl)
                        .attributeNames(QueueAttributeName.QUEUE_ARN))
                .attributes().get(QueueAttributeName.QUEUE_ARN);
    }

    private static List<FilteredLogEvent> events(String logGroupName) {
        return logs.filterLogEvents(request -> request.logGroupName(logGroupName)).events();
    }

    private static boolean logGroupExists(String logGroupName) {
        try {
            logs.filterLogEvents(request -> request.logGroupName(logGroupName));
            return true;
        } catch (ResourceNotFoundException e) {
            return false;
        }
    }

    private static JsonNode json(String text) {
        return JacksonConfig.jsonMapper().readTree(text);
    }

    private static List<String> fieldNames(JsonNode node) {
        List<String> names = new ArrayList<>();
        node.propertyNames().iterator().forEachRemaining(names::add);
        return names;
    }

    private static boolean isUuid(String value) {
        try {
            return UUID.fromString(value).toString().equals(value);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static String md5(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("MD5")
                    .digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String suffix() {
        return UUID.randomUUID().toString().substring(0, 8);
    }
}
