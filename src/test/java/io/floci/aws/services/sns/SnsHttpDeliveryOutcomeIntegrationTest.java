package io.floci.aws.services.sns;

import com.sun.net.httpserver.HttpServer;
import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.services.cloudwatch.metrics.EndedMinuteTicks;
import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudwatch.CloudWatchClient;
import software.amazon.awssdk.services.cloudwatch.model.Datapoint;
import software.amazon.awssdk.services.cloudwatch.model.Statistic;
import software.amazon.awssdk.services.cloudwatchlogs.CloudWatchLogsClient;
import software.amazon.awssdk.services.cloudwatchlogs.model.ResourceNotFoundException;
import software.amazon.awssdk.services.sns.SnsClient;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.QueueAttributeName;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What an {@code http}/{@code https} delivery attempt counts as, and how the topic's delivery status logs record it.
 * As on AWS, SNS retries only a {@code 5xx} or {@code 429} answer: any other answer, such as {@code 400} or
 * {@code 302}, ends the delivery, counts in the topic's {@code NumberOfNotificationsDelivered}, is not dead-lettered
 * and is logged as a {@code SUCCESS}; each retried answer is logged as a {@code FAILURE}. The
 * {@code SubscriptionConfirmation} is a delivery too, retried, counted and logged the same way.
 *
 * <p>The endpoint at {@code /status/<code>} answers notifications with that status code and the confirmation with
 * {@code 200}; {@code /confirm503} answers the confirmation with {@code 503}.
 */
@QuarkusTest
class SnsHttpDeliveryOutcomeIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String NO_RETRY = "{\"healthyRetryPolicy\":{\"numRetries\":0}}";
    private static final String ONE_RETRY =
            "{\"healthyRetryPolicy\":{\"numRetries\":1,\"numNoDelayRetries\":1}}";
    private static final String ROLE = "arn:aws:iam::000000000000:role/sns-delivery-status";

    private static HttpServer endpoint;
    private static final Map<String, Queue<JsonNode>> received = new ConcurrentHashMap<>();

    private static SnsClient sns;
    private static SqsClient sqs;
    private static CloudWatchClient cloudWatch;
    private static CloudWatchLogsClient logs;

    @Inject
    SnsMetrics metrics;

    @BeforeAll
    static void startEndpoint() throws IOException {
        endpoint = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        endpoint.createContext("/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            JsonNode message = JacksonConfig.jsonMapper()
                    .readTree(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            boolean confirmation = "SubscriptionConfirmation".equals(message.path("Type").asString());
            int status;
            if (path.equals("/confirm503")) {
                status = confirmation ? 503 : 200;
            } else {
                status = confirmation ? 200 : Integer.parseInt(path.substring("/status/".length()));
            }
            if (status == 302) {
                exchange.getResponseHeaders().add("Location", "/status/200");
            }
            received.computeIfAbsent(path, key -> new ConcurrentLinkedQueue<>()).add(message);
            exchange.sendResponseHeaders(status, -1);
            exchange.close();
        });
        endpoint.start();
    }

    @AfterAll
    static void stopEndpoint() {
        endpoint.stop(0);
        sns.close();
        sqs.close();
        cloudWatch.close();
        logs.close();
    }

    @BeforeEach
    void openClients() {
        if (sns != null) {
            return;
        }
        sns = AwsTestClients.create(SnsClient.builder(), ACCOUNT, Region.US_EAST_1);
        sqs = AwsTestClients.create(SqsClient.builder(), ACCOUNT, Region.US_EAST_1);
        cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT, Region.US_EAST_1);
        logs = AwsTestClients.create(CloudWatchLogsClient.builder(), ACCOUNT, Region.US_EAST_1);
    }

    @Test
    void aClientErrorAnswerCountsAsDeliveredAndIsNotDeadLettered() throws Exception {
        assertEndsTheDelivery(400);
    }

    @Test
    void aRedirectAnswerCountsAsDeliveredAndIsNotDeadLettered() throws Exception {
        assertEndsTheDelivery(302);
    }

    @Test
    void aServerErrorAnswerCountsAsFailedAndIsDeadLettered() throws Exception {
        String name = "http-outcome-503-" + suffix();
        String deadLetterUrl = sqs.createQueue(request -> request.queueName(name + "-dlq")).queueUrl();
        String topicArn = topic(name);
        confirmedSubscription(topicArn, "/status/503", deadLetterUrl);

        sns.publish(request -> request.topicArn(topicArn).message("unavailable"));

        awaitCounts(name, 2);
        assertEquals(1.0, sum("NumberOfNotificationsDelivered", name), "the confirmation");
        assertEquals(1.0, sum("NumberOfNotificationsFailed", name));
        assertEquals(1, sqs.receiveMessage(request -> request.queueUrl(deadLetterUrl).waitTimeSeconds(5))
                .messages().size());
    }

    @Test
    void aSubscriptionConfirmationCountsInTheTopicsMetrics() throws Exception {
        String name = "http-outcome-confirm-" + suffix();
        String topicArn = topic(name);
        subscribe(topicArn, "/status/200", null);
        subscribe(topicArn, "/confirm503", null);

        awaitCounts(name, 2);
        assertEquals(1.0, sum("NumberOfNotificationsDelivered", name));
        assertEquals(1.0, sum("NumberOfNotificationsFailed", name));
    }

    @Test
    void anAnswerSnsDoesNotRetryIsLoggedAsASuccessWithItsReasonPhrase() throws Exception {
        String name = "http-status-success-" + suffix();
        String topicArn = loggedTopic(name);
        String deadLetterUrl = sqs.createQueue(request -> request.queueName(name + "-dlq")).queueUrl();
        JsonNode confirmation = confirmedSubscription(topicArn, "/status/400", deadLetterUrl);
        confirmedSubscription(topicArn, "/status/302", null);
        String message = "answered";

        String messageId = sns.publish(request -> request.topicArn(topicArn).message(message)).messageId();

        List<JsonNode> records = awaitRecords("sns/us-east-1/" + ACCOUNT + "/" + name, 4);
        JsonNode badRequest = record(records, messageId, "/status/400");
        assertEquals(List.of("messageMD5Sum", "messageId", "topicArn", "timestamp"),
                fieldNames(badRequest.path("notification")));
        assertEquals(md5(message), badRequest.at("/notification/messageMD5Sum").asString());
        assertEquals(List.of("deliveryId", "redrivePolicy", "destination", "providerResponse", "dwellTimeMs",
                "statusCode"), fieldNames(badRequest.path("delivery")));
        assertEquals("{\"deadLetterTargetArn\":\"" + queueArn(deadLetterUrl) + "\"}",
                badRequest.at("/delivery/redrivePolicy").asString());
        assertEquals(url("/status/400"), badRequest.at("/delivery/destination").asString());
        assertEquals("Bad Request", badRequest.at("/delivery/providerResponse").asString());
        assertEquals(400, badRequest.at("/delivery/statusCode").asInt());
        assertEquals("SUCCESS", badRequest.path("status").asString());
        JsonNode found = record(records, messageId, "/status/302");
        assertEquals("Found", found.at("/delivery/providerResponse").asString());
        assertEquals(302, found.at("/delivery/statusCode").asInt());
        assertEquals("SUCCESS", found.path("status").asString());

        JsonNode confirmed = record(records, confirmation.path("MessageId").asString(), "/status/400");
        assertEquals(List.of("messageId", "topicArn", "timestamp"), fieldNames(confirmed.path("notification")));
        assertEquals(confirmation.path("Timestamp").asString().replace('T', ' ').replace("Z", ""),
                confirmed.at("/notification/timestamp").asString());
        assertEquals(List.of("deliveryId", "destination", "providerResponse", "dwellTimeMs", "statusCode"),
                fieldNames(confirmed.path("delivery")));
        assertEquals("OK", confirmed.at("/delivery/providerResponse").asString());
        assertEquals(200, confirmed.at("/delivery/statusCode").asInt());
        assertEquals("SUCCESS", confirmed.path("status").asString());
    }

    @Test
    void eachRetriedAnswerIsLoggedAsAFailureNumberingTheRetry() throws Exception {
        String name = "http-status-failure-" + suffix();
        String topicArn = loggedTopic(name);
        confirmedSubscription(topicArn, "/status/503", null, ONE_RETRY);

        String messageId = sns.publish(request -> request.topicArn(topicArn).message("unavailable")).messageId();

        List<JsonNode> records = awaitRecords("sns/us-east-1/" + ACCOUNT + "/" + name + "/Failure", 2);
        for (JsonNode record : records) {
            assertEquals(messageId, record.at("/notification/messageId").asString());
            assertEquals("Service Unavailable", record.at("/delivery/providerResponse").asString());
            assertEquals(503, record.at("/delivery/statusCode").asInt());
            assertEquals("FAILURE", record.path("status").asString());
        }
        JsonNode first = records.stream().filter(record -> record.at("/delivery/attempts").isMissingNode())
                .findFirst().orElseThrow();
        assertEquals(List.of("deliveryId", "destination", "providerResponse", "dwellTimeMs", "statusCode"),
                fieldNames(first.path("delivery")));
        JsonNode retry = records.stream().filter(record -> !record.at("/delivery/attempts").isMissingNode())
                .findFirst().orElseThrow();
        assertEquals(List.of("deliveryId", "destination", "providerResponse", "dwellTimeMs", "attempts",
                "statusCode"), fieldNames(retry.path("delivery")));
        assertEquals(1, retry.at("/delivery/attempts").asInt());
    }

    @Test
    void aConfirmationAnsweredWithAServerErrorIsLoggedAsAFailure() throws Exception {
        String name = "http-status-confirm-" + suffix();
        String topicArn = loggedTopic(name);
        int before = received("/confirm503");

        subscribe(topicArn, "/confirm503", null);

        awaitReceived("/confirm503", before + 1);
        JsonNode record = awaitRecords("sns/us-east-1/" + ACCOUNT + "/" + name + "/Failure", 1).getFirst();
        assertEquals(List.of("messageId", "topicArn", "timestamp"), fieldNames(record.path("notification")));
        assertEquals(url("/confirm503"), record.at("/delivery/destination").asString());
        assertEquals("Service Unavailable", record.at("/delivery/providerResponse").asString());
        assertEquals(503, record.at("/delivery/statusCode").asInt());
        assertEquals("FAILURE", record.path("status").asString());
    }

    @Test
    void eachAttemptOfARetriedConfirmationIsLoggedAndCounted() throws Exception {
        String name = "http-status-confirm-retry-" + suffix();
        String topicArn = loggedTopic(name);
        int before = received("/confirm503");

        subscribe(topicArn, "/confirm503", null, ONE_RETRY);

        awaitReceived("/confirm503", before + 2);
        List<JsonNode> confirmations = received.get("/confirm503").stream()
                .filter(message -> topicArn.equals(message.path("TopicArn").asString()))
                .toList();
        assertEquals(2, confirmations.size(), "the first attempt and its one retry");
        String messageId = confirmations.getFirst().path("MessageId").asString();
        assertEquals(messageId, confirmations.getLast().path("MessageId").asString());
        List<JsonNode> records = awaitRecords("sns/us-east-1/" + ACCOUNT + "/" + name + "/Failure", 2);
        for (JsonNode record : records) {
            assertEquals(messageId, record.at("/notification/messageId").asString());
            assertEquals(503, record.at("/delivery/statusCode").asInt());
            assertEquals("FAILURE", record.path("status").asString());
        }
        assertTrue(records.stream().anyMatch(record -> record.at("/delivery/attempts").isMissingNode()));
        assertTrue(records.stream().anyMatch(record -> record.at("/delivery/attempts").asInt() == 1));
        awaitCounts(name, 2);
        assertEquals(2.0, sum("NumberOfNotificationsFailed", name), "every failed attempt counts");
    }

    private void assertEndsTheDelivery(int status) throws Exception {
        String name = "http-outcome-" + status + "-" + suffix();
        String deadLetterUrl = sqs.createQueue(request -> request.queueName(name + "-dlq")).queueUrl();
        String topicArn = topic(name);
        String path = "/status/" + status;
        confirmedSubscription(topicArn, path, deadLetterUrl);
        int before = received(path);

        sns.publish(request -> request.topicArn(topicArn).message("answered " + status));

        awaitReceived(path, before + 1);
        awaitCounts(name, 2);
        assertEquals(2.0, sum("NumberOfNotificationsDelivered", name), "the confirmation and the notification");
        assertEquals(0.0, sum("NumberOfNotificationsFailed", name));
        assertEquals(before + 1, received(path), "not retried");
        assertTrue(sqs.receiveMessage(request -> request.queueUrl(deadLetterUrl).waitTimeSeconds(1))
                .messages().isEmpty(), "not dead-lettered");
    }

    private static String topic(String name) {
        return sns.createTopic(request -> request.name(name)).topicArn();
    }

    private static String loggedTopic(String name) {
        return sns.createTopic(request -> request.name(name).attributes(Map.of(
                "HTTPSuccessFeedbackRoleArn", ROLE, "HTTPFailureFeedbackRoleArn", ROLE))).topicArn();
    }

    /** Waits for the log group to hold {@code count} records and returns them. */
    private static List<JsonNode> awaitRecords(String logGroupName, int count) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        List<JsonNode> records = List.of();
        while (System.nanoTime() < deadline) {
            try {
                records = logs.filterLogEvents(request -> request.logGroupName(logGroupName)).events().stream()
                        .map(event -> JacksonConfig.jsonMapper().readTree(event.message()))
                        .toList();
            } catch (ResourceNotFoundException e) {
                records = List.of();
            }
            if (records.size() >= count) {
                return records;
            }
            Thread.sleep(50);
        }
        throw new AssertionError("expected " + count + " records in " + logGroupName + ", got " + records);
    }

    private static JsonNode record(List<JsonNode> records, String messageId, String path) {
        return records.stream()
                .filter(record -> messageId.equals(record.at("/notification/messageId").asString()))
                .filter(record -> url(path).equals(record.at("/delivery/destination").asString()))
                .findFirst().orElseThrow(() -> new AssertionError("no record of " + messageId + " to " + path
                        + " in " + records));
    }

    private static List<String> fieldNames(JsonNode node) {
        List<String> names = new ArrayList<>();
        node.propertyNames().iterator().forEachRemaining(names::add);
        return names;
    }

    private static String md5(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("MD5")
                    .digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void subscribe(String topicArn, String path, String deadLetterUrl) {
        subscribe(topicArn, path, deadLetterUrl, NO_RETRY);
    }

    private static void subscribe(String topicArn, String path, String deadLetterUrl, String deliveryPolicy) {
        Map<String, String> attributes = deadLetterUrl == null
                ? Map.of("DeliveryPolicy", deliveryPolicy)
                : Map.of("DeliveryPolicy", deliveryPolicy, "RedrivePolicy",
                        "{\"deadLetterTargetArn\":\"" + queueArn(deadLetterUrl) + "\"}");
        sns.subscribe(request -> request.topicArn(topicArn).protocol("http").endpoint(url(path))
                .attributes(attributes));
    }

    /** Subscribes the path and confirms the subscription with the token its confirmation carried. */
    private static JsonNode confirmedSubscription(String topicArn, String path, String deadLetterUrl)
            throws InterruptedException {
        return confirmedSubscription(topicArn, path, deadLetterUrl, NO_RETRY);
    }

    /** Returns the confirmation the endpoint received. */
    private static JsonNode confirmedSubscription(String topicArn, String path, String deadLetterUrl,
                                                  String deliveryPolicy) throws InterruptedException {
        int before = received(path);
        subscribe(topicArn, path, deadLetterUrl, deliveryPolicy);
        awaitReceived(path, before + 1);
        JsonNode confirmation = received.get(path).stream()
                .filter(message -> topicArn.equals(message.path("TopicArn").asString()))
                .filter(message -> "SubscriptionConfirmation".equals(message.path("Type").asString()))
                .findFirst().orElseThrow();
        sns.confirmSubscription(request -> request.topicArn(topicArn)
                .token(confirmation.path("Token").asString()));
        return confirmation;
    }

    private static String url(String path) {
        return "http://127.0.0.1:" + endpoint.getAddress().getPort() + path;
    }

    private static String queueArn(String queueUrl) {
        return sqs.getQueueAttributes(request -> request.queueUrl(queueUrl)
                        .attributeNames(QueueAttributeName.QUEUE_ARN))
                .attributes().get(QueueAttributeName.QUEUE_ARN);
    }

    private static int received(String path) {
        Queue<JsonNode> messages = received.get(path);
        return messages == null ? 0 : messages.size();
    }

    private static void awaitReceived(String path, int count) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (received(path) < count) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("expected " + count + " requests at " + path + ", got " + received(path));
            }
            Thread.sleep(20);
        }
    }

    /**
     * Publishes the ended minute until the topic's delivered and failed counts add up to {@code count}. Each tick
     * ends a later minute than the one before, so the sums reach a day ahead.
     */
    private void awaitCounts(String topicName, int count) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (true) {
            metrics.publish(EndedMinuteTicks.next());
            double total = sum("NumberOfNotificationsDelivered", topicName)
                    + sum("NumberOfNotificationsFailed", topicName);
            if (total >= count) {
                return;
            }
            if (System.nanoTime() > deadline) {
                throw new AssertionError("expected " + count + " counted deliveries on " + topicName + ", got "
                        + total);
            }
            Thread.sleep(200);
        }
    }

    private static double sum(String metricName, String topicName) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.MINUTES);
        return cloudWatch.getMetricStatistics(request -> request
                        .namespace("AWS/SNS")
                        .metricName(metricName)
                        .dimensions(dimension -> dimension.name("TopicName").value(topicName))
                        .startTime(now.minus(1, ChronoUnit.HOURS))
                        .endTime(now.plus(1, ChronoUnit.DAYS))
                        .period(3600)
                        .statistics(Statistic.SUM))
                .datapoints().stream()
                .mapToDouble(Datapoint::sum)
                .sum();
    }

    private static String suffix() {
        return UUID.randomUUID().toString().substring(0, 8);
    }
}
