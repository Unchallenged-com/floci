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
import software.amazon.awssdk.services.sns.SnsClient;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.QueueAttributeName;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.Queue;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What an {@code http}/{@code https} delivery attempt counts as. As on AWS, SNS retries only a {@code 5xx} or
 * {@code 429} answer: any other answer, such as {@code 400} or {@code 302}, ends the delivery, counts in the
 * topic's {@code NumberOfNotificationsDelivered} and is not dead-lettered. The {@code SubscriptionConfirmation} is
 * a delivery too, counted the same way.
 *
 * <p>The endpoint at {@code /status/<code>} answers notifications with that status code and the confirmation with
 * {@code 200}; {@code /confirm503} answers the confirmation with {@code 503}.
 */
@QuarkusTest
class SnsHttpDeliveryOutcomeIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String NO_RETRY = "{\"healthyRetryPolicy\":{\"numRetries\":0}}";

    private static HttpServer endpoint;
    private static final Map<String, Queue<JsonNode>> received = new ConcurrentHashMap<>();

    private static SnsClient sns;
    private static SqsClient sqs;
    private static CloudWatchClient cloudWatch;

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
    }

    @BeforeEach
    void openClients() {
        if (sns != null) {
            return;
        }
        sns = AwsTestClients.create(SnsClient.builder(), ACCOUNT, Region.US_EAST_1);
        sqs = AwsTestClients.create(SqsClient.builder(), ACCOUNT, Region.US_EAST_1);
        cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT, Region.US_EAST_1);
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

    private static void subscribe(String topicArn, String path, String deadLetterUrl) {
        Map<String, String> attributes = deadLetterUrl == null
                ? Map.of("DeliveryPolicy", NO_RETRY)
                : Map.of("DeliveryPolicy", NO_RETRY, "RedrivePolicy",
                        "{\"deadLetterTargetArn\":\"" + queueArn(deadLetterUrl) + "\"}");
        sns.subscribe(request -> request.topicArn(topicArn).protocol("http").endpoint(url(path))
                .attributes(attributes));
    }

    /** Subscribes the path and confirms the subscription with the token its confirmation carried. */
    private static void confirmedSubscription(String topicArn, String path, String deadLetterUrl)
            throws InterruptedException {
        int before = received(path);
        subscribe(topicArn, path, deadLetterUrl);
        awaitReceived(path, before + 1);
        JsonNode confirmation = received.get(path).stream()
                .filter(message -> topicArn.equals(message.path("TopicArn").asString()))
                .filter(message -> "SubscriptionConfirmation".equals(message.path("Type").asString()))
                .findFirst().orElseThrow();
        sns.confirmSubscription(request -> request.topicArn(topicArn)
                .token(confirmation.path("Token").asString()));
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
