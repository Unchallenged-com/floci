package io.floci.aws.services.iot;

import io.floci.aws.services.sqs.SqsService;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.SqsTestQueue;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.http.ContentType;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.BillingMode;
import software.amazon.awssdk.services.dynamodb.model.KeyType;
import software.amazon.awssdk.services.dynamodb.model.SSEType;
import software.amazon.awssdk.services.dynamodb.model.ScalarAttributeType;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.ServerSideEncryption;
import software.amazon.awssdk.services.sns.SnsClient;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.QueueAttributeName;
import tools.jackson.databind.JsonNode;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.awaitility.Awaitility.await;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;

/**
 * With IAM enforcement on, a topic rule action's role needs what the same request made directly needs of a customer
 * managed KMS key its target is encrypted with, as each action's page of the AWS IoT developer guide says: the s3
 * action's PutObject the key the bucket's default encryption writes under, the dynamoDBv2 action's PutItem the key
 * the table is encrypted with, the sqs action's SendMessage the queue's key and the sns action's Publish the topic's.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class IotTopicRuleKmsIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final Region REGION = Region.US_EAST_1;
    private static final Duration WAIT = Duration.ofSeconds(10);

    @TestHTTPResource("/")
    URI baseUri;

    @Inject
    SqsService sqsService;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    private final List<String> rules = new ArrayList<>();
    private SqsTestQueue errors;
    private String errorRole;
    private KmsClient kms;
    private S3Client s3;
    private DynamoDbClient dynamoDb;
    private SqsClient sqs;
    private SnsClient sns;
    private String keyArn;

    @BeforeEach
    void setUp() {
        errors = SqsTestQueue.create(sqsService, ACCOUNT, REGION.id(), "iot-kms-errors-");
        errorRole = role(allow("sqs:SendMessage", errors.arn()));
        kms = AwsTestClients.create(KmsClient.builder(), ACCOUNT, REGION);
        s3 = AwsTestClients.create(S3Client.builder().forcePathStyle(true), ACCOUNT, REGION);
        dynamoDb = AwsTestClients.create(DynamoDbClient.builder(), ACCOUNT, REGION);
        sqs = AwsTestClients.create(SqsClient.builder(), ACCOUNT, REGION);
        sns = AwsTestClients.create(SnsClient.builder(), ACCOUNT, REGION);
        keyArn = kms.createKey(r -> r.description("iot rule action")).keyMetadata().arn();
    }

    @AfterEach
    void tearDown() {
        rules.forEach(rule -> signed("iot").delete("/rules/" + rule));
        errors.delete();
        kms.close();
        s3.close();
        dynamoDb.close();
        sqs.close();
        sns.close();
    }

    @Test
    void s3ActionRoleWithoutTheBucketKeyFailsTheAction() throws Exception {
        String bucket = encryptedBucket();
        String role = role(allow("s3:PutObject", "arn:aws:s3:::" + bucket + "/*"));
        String rule = rule(s3Action(role, bucket));

        publish(rule, "{\"reading\":1}");

        JsonNode failure = errors.awaitJson(WAIT).path("failures").get(0);
        assertThat(failure.path("failedAction").asString(), equalTo("S3Action"));
        assertThat(failure.path("errorMessage").asString(), containsString("kms:GenerateDataKey"));
        assertThat(s3.listObjectsV2(r -> r.bucket(bucket)).contents(), empty());
    }

    @Test
    void s3ActionRoleAllowedTheBucketKeyWritesTheObject() throws Exception {
        String bucket = encryptedBucket();
        String role = role(allow("s3:PutObject", "arn:aws:s3:::" + bucket + "/*",
                "kms:GenerateDataKey", keyArn));
        String rule = rule(s3Action(role, bucket));

        publish(rule, "{\"reading\":2}");

        await().atMost(WAIT).until(() -> !s3.listObjectsV2(r -> r.bucket(bucket)).contents().isEmpty());
        assertThat(errors.receive(), empty());
    }

    @Test
    void dynamoDbActionRoleWithoutTheTableKeyFailsTheAction() throws Exception {
        String table = encryptedTable();
        String role = role(allow("dynamodb:PutItem", tableArn(table)));
        String rule = rule(dynamoDbAction(role, table));

        publish(rule, "{\"id\":\"a\"}");

        JsonNode failure = errors.awaitJson(WAIT).path("failures").get(0);
        assertThat(failure.path("failedAction").asString(), equalTo("DynamoDBv2Action"));
        assertThat(failure.path("errorMessage").asString(), containsString("kms:Decrypt"));
        assertThat(dynamoDb.scan(r -> r.tableName(table)).items(), empty());
    }

    @Test
    void dynamoDbActionRoleAllowedTheTableKeyWritesTheItem() throws Exception {
        String table = encryptedTable();
        String role = role(allow("dynamodb:PutItem", tableArn(table), "kms:Decrypt", keyArn));
        String rule = rule(dynamoDbAction(role, table));

        publish(rule, "{\"id\":\"b\"}");

        await().atMost(WAIT).until(() -> dynamoDb.getItem(r -> r.tableName(table)
                .key(Map.of("id", AttributeValue.fromS("b")))).hasItem());
        assertThat(errors.receive(), empty());
    }

    @Test
    void sqsActionRoleWithoutTheQueueKeyFailsTheAction() throws Exception {
        String url = encryptedQueue();
        String role = role(allow("sqs:SendMessage", queueArn(url)));
        String rule = rule(sqsAction(role, url));

        publish(rule, "{\"reading\":3}");

        JsonNode failure = errors.awaitJson(WAIT).path("failures").get(0);
        assertThat(failure.path("failedAction").asString(), equalTo("SqsAction"));
        assertThat(failure.path("errorMessage").asString(), containsString(keyArn));
        assertThat(sqs.receiveMessage(r -> r.queueUrl(url)).messages(), empty());
    }

    @Test
    void sqsActionRoleAllowedTheQueueKeySendsTheMessage() throws Exception {
        String url = encryptedQueue();
        String role = role(allow("sqs:SendMessage", queueArn(url), "kms:GenerateDataKey", keyArn,
                "kms:Decrypt", keyArn));
        String rule = rule(sqsAction(role, url));

        publish(rule, "{\"reading\":4}");

        await().atMost(WAIT).until(() -> !sqs.receiveMessage(r -> r.queueUrl(url)).messages().isEmpty());
        assertThat(errors.receive(), empty());
    }

    @Test
    void snsActionRoleWithoutTheTopicKeyFailsTheAction() throws Exception {
        String topic = encryptedTopic();
        SqsTestQueue subscriber = subscriber(topic);
        String role = role(allow("sns:Publish", topic));
        String rule = rule(snsAction(role, topic));

        publish(rule, "{\"reading\":5}");

        JsonNode failure = errors.awaitJson(WAIT).path("failures").get(0);
        assertThat(failure.path("failedAction").asString(), equalTo("SnsAction"));
        assertThat(failure.path("errorMessage").asString(), containsString(keyArn));
        assertThat(subscriber.receive(), empty());
    }

    @Test
    void snsActionRoleAllowedTheTopicKeyPublishes() throws Exception {
        String topic = encryptedTopic();
        SqsTestQueue subscriber = subscriber(topic);
        String role = role(allow("sns:Publish", topic, "kms:GenerateDataKey", keyArn, "kms:Decrypt", keyArn));
        String rule = rule(snsAction(role, topic));

        publish(rule, "{\"reading\":6}");

        assertThat(subscriber.awaitJson(WAIT).path("Message").asString(), containsString("reading"));
        assertThat(errors.receive(), empty());
    }

    private String encryptedQueue() {
        String url = sqs.createQueue(r -> r.queueName("iot-kms-" + UUID.randomUUID().toString().substring(0, 8))
                .attributes(Map.of(QueueAttributeName.KMS_MASTER_KEY_ID, keyArn))).queueUrl();
        cleanup.register(() -> sqs.deleteQueue(r -> r.queueUrl(url)));
        return url;
    }

    private String queueArn(String url) {
        return sqs.getQueueAttributes(r -> r.queueUrl(url).attributeNames(QueueAttributeName.QUEUE_ARN))
                .attributes().get(QueueAttributeName.QUEUE_ARN);
    }

    private String encryptedTopic() {
        String topic = sns.createTopic(r -> r.name("iot-kms-" + UUID.randomUUID().toString().substring(0, 8))
                .attributes(Map.of("KmsMasterKeyId", keyArn))).topicArn();
        cleanup.register(() -> sns.deleteTopic(r -> r.topicArn(topic)));
        return topic;
    }

    /** A queue subscribed to {@code topic} with raw delivery off, whose policy lets SNS send to it. */
    private SqsTestQueue subscriber(String topic) {
        SqsTestQueue queue = SqsTestQueue.create(sqsService, ACCOUNT, REGION.id(), "iot-kms-subscriber-");
        cleanup.register(queue::delete);
        String arn = queue.arn();
        queue.setPolicy("{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":"
                + "{\"Service\":\"sns.amazonaws.com\"},\"Action\":\"sqs:SendMessage\",\"Resource\":\"" + arn
                + "\",\"Condition\":{\"ArnEquals\":{\"aws:SourceArn\":\"" + topic + "\"}}}]}");
        sns.subscribe(r -> r.topicArn(topic).protocol("sqs").endpoint(arn));
        return queue;
    }

    private String encryptedBucket() {
        String bucket = "iot-kms-" + UUID.randomUUID().toString().substring(0, 8);
        s3.createBucket(r -> r.bucket(bucket));
        s3.putBucketEncryption(r -> r.bucket(bucket).serverSideEncryptionConfiguration(c -> c.rules(rule -> rule
                .applyServerSideEncryptionByDefault(d -> d.sseAlgorithm(ServerSideEncryption.AWS_KMS)
                        .kmsMasterKeyID(keyArn)))));
        cleanup.register(() -> {
            s3.listObjectsV2(r -> r.bucket(bucket)).contents()
                    .forEach(object -> s3.deleteObject(r -> r.bucket(bucket).key(object.key())));
            s3.deleteBucket(r -> r.bucket(bucket));
        });
        return bucket;
    }

    private String encryptedTable() {
        String table = "iot-kms-" + UUID.randomUUID().toString().substring(0, 8);
        dynamoDb.createTable(r -> r.tableName(table).billingMode(BillingMode.PAY_PER_REQUEST)
                .attributeDefinitions(a -> a.attributeName("id").attributeType(ScalarAttributeType.S))
                .keySchema(k -> k.attributeName("id").keyType(KeyType.HASH))
                .sseSpecification(sse -> sse.enabled(true).sseType(SSEType.KMS).kmsMasterKeyId(keyArn)));
        cleanup.register(() -> dynamoDb.deleteTable(r -> r.tableName(table)));
        return table;
    }

    private static String tableArn(String table) {
        return "arn:aws:dynamodb:" + REGION.id() + ":" + ACCOUNT + ":table/" + table;
    }

    private static String s3Action(String role, String bucket) {
        return "{\"s3\":{\"roleArn\":\"" + role + "\",\"bucketName\":\"" + bucket + "\",\"key\":\"reading\"}}";
    }

    private static String sqsAction(String role, String url) {
        return "{\"sqs\":{\"roleArn\":\"" + role + "\",\"queueUrl\":\"" + url + "\"}}";
    }

    private static String snsAction(String role, String topic) {
        return "{\"sns\":{\"roleArn\":\"" + role + "\",\"targetArn\":\"" + topic + "\"}}";
    }

    private static String dynamoDbAction(String role, String table) {
        return "{\"dynamoDBv2\":{\"roleArn\":\"" + role + "\",\"putItem\":{\"tableName\":\"" + table + "\"}}}";
    }

    /** A rule on its own topic with {@code action} and an error action sending to the errors queue. */
    private String rule(String action) {
        String name = "iot_kms_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        String payload = "{\"topicRulePayload\":{\"sql\":\"SELECT * FROM 'iot/kms/" + name + "'\","
                + "\"actions\":[" + action + "],\"errorAction\":{\"sqs\":{\"roleArn\":\"" + errorRole
                + "\",\"queueUrl\":\"" + errors.url() + "\"}}}}";
        signed("iot").contentType(ContentType.JSON).body(payload).post("/rules/" + name).then().statusCode(200);
        rules.add(name);
        return name;
    }

    private void publish(String rule, String payload) {
        signed("iotdata").body(payload).post("/topics/iot/kms/" + rule).then().statusCode(200);
    }

    /** A role IoT may assume, with {@code policy}. */
    private String role(String policy) {
        String trust = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":"
                + "{\"Service\":\"iot.amazonaws.com\"},\"Action\":\"sts:AssumeRole\"}]}";
        return EnforcementFixtures.createRole(cleanup, baseUri.getPort(), ACCOUNT, "/",
                "iot-kms-" + UUID.randomUUID().toString().substring(0, 8), trust, policy);
    }

    /** A policy allowing each action of {@code actionsAndResources} on the resource after it. */
    private static String allow(String... actionsAndResources) {
        List<String> statements = new ArrayList<>();
        for (int i = 0; i + 1 < actionsAndResources.length; i += 2) {
            statements.add(EnforcementFixtures.statement("Allow", actionsAndResources[i], actionsAndResources[i + 1]));
        }
        return "{\"Version\":\"2012-10-17\",\"Statement\":[" + String.join(",", statements) + "]}";
    }

    private static RequestSpecification signed(String service) {
        return given().header("Authorization", EnforcementFixtures.auth(ACCOUNT, REGION.id(), service));
    }
}
