package io.floci.aws.services.kinesis;

import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.http.Protocol;
import software.amazon.awssdk.http.nio.netty.NettyNioAsyncHttpClient;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kinesis.KinesisAsyncClient;
import software.amazon.awssdk.services.kinesis.KinesisClient;
import software.amazon.awssdk.services.kinesis.model.KinesisException;
import software.amazon.awssdk.services.kinesis.model.PutRecordsRequestEntry;
import software.amazon.awssdk.services.kinesis.model.ResourceNotFoundException;
import software.amazon.awssdk.services.kinesis.model.ShardIteratorType;
import software.amazon.awssdk.services.kinesis.model.SubscribeToShardResponseHandler;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Kinesis Data Streams' data calls ({@code GetRecords}, {@code GetShardIterator}, {@code PutRecord},
 * {@code PutRecords}, {@code SubscribeToShard}) reach a trail's log files as CloudTrail data events when an
 * advanced event selector selects their stream or consumer, as records captured in 2026 write them, and made with
 * the AWS SDK for Java, which sends them in CBOR.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class KinesisCloudTrailDataEventsIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String STREAMS = """
            [{"Name":"streams","FieldSelectors":[
              {"Field":"eventCategory","Equals":["Data"]},
              {"Field":"resources.type","Equals":["AWS::Kinesis::Stream"]}]}]""";
    private static final String CONSUMERS = """
            [{"Name":"consumers","FieldSelectors":[
              {"Field":"eventCategory","Equals":["Data"]},
              {"Field":"resources.type","Equals":["AWS::Kinesis::StreamConsumer"]}]}]""";

    @TestHTTPResource("/")
    static URI baseUri;

    @Inject
    CloudTrailLogWriter writer;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    private String account;
    private KinesisClient kinesis;

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @BeforeEach
    void createClient() {
        account = "6616" + String.format("%08d", (int) (Math.random() * 100_000_000));
        kinesis = AwsTestClients.create(KinesisClient.builder(), account, Region.US_EAST_1, baseUri);
    }

    @AfterEach
    void closeClient() {
        kinesis.close();
    }

    @Test
    void streamCallsAreRecordedAsTheirRecordsWriteThem() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-kds-logs-" + suffix;
        String stream = "ct-kds-" + suffix;
        String streamArn = createStream(stream);
        startTrail("ct-kds-" + suffix, logs, STREAMS);
        String shard = kinesis.listShards(request -> request.streamARN(streamArn)).shards().getFirst().shardId();

        kinesis.putRecord(request -> request.streamARN(streamArn).data(data("secret")).partitionKey("key-1")
                .explicitHashKey("0"));
        kinesis.putRecords(request -> request.streamName(stream).records(PutRecordsRequestEntry.builder()
                .data(data("batch")).partitionKey("key-2").build()));
        String iterator = kinesis.getShardIterator(request -> request.streamARN(streamArn).shardId(shard)
                .shardIteratorType(ShardIteratorType.TRIM_HORIZON)).shardIterator();
        kinesis.getRecords(request -> request.streamARN(streamArn).shardIterator(iterator).limit(10));
        KinesisException dryRun = assertThrows(KinesisException.class, () -> kinesis.getShardIterator(request ->
                request.streamName(stream).shardId(shard).shardIteratorType(ShardIteratorType.TRIM_HORIZON)
                        .dryRun(true)));
        ResourceNotFoundException missing = assertThrows(ResourceNotFoundException.class, () -> kinesis.putRecord(
                request -> request.streamName(stream + "-missing").data(data("lost")).partitionKey("key-3")));

        List<JsonNode> records = kinesisRecords(logs);
        String byArn = """
                [{"accountId":"%s","type":"AWS::Kinesis::Stream","ARN":"%s"}]""".formatted(account, streamArn);
        // A stream named by its name is named as the records name it, then by the ARN it resolves to.
        String byName = """
                [{"type":"AWS::Kinesis::Stream","ARN":"arn:aws:kinesis:%s:%s:stream/null"},\
                {"accountId":"%s","type":"AWS::Kinesis::Stream","ARN":"%s"}]"""
                .formatted(REGION, stream, account, streamArn);

        // As records of 2026: the record's data and keys left out, the stream as an ARN, read-only.
        JsonNode put = only(records, "PutRecord", false);
        assertThat(put.path("eventCategory").asString(), equalTo("Data"));
        assertThat(put.path("managementEvent").asBoolean(), equalTo(false));
        assertThat(put.path("readOnly").asBoolean(), equalTo(true));
        assertThat(put.has("apiVersion"), equalTo(false));
        assertThat(put.path("requestParameters").toString(), equalTo("{\"streamARN\":\"" + streamArn + "\"}"));
        assertThat(put.path("responseElements").isNull(), equalTo(true));
        assertThat(put.path("resources").toString(), equalTo(byArn));

        JsonNode putRecords = only(records, "PutRecords", false);
        assertThat(putRecords.path("readOnly").asBoolean(), equalTo(true));
        assertThat(putRecords.path("requestParameters").toString(),
                equalTo("{\"streamARN\":\"" + streamArn + "\"}"));
        assertThat(putRecords.path("resources").toString(), equalTo(byName));

        JsonNode shardIterator = only(records, "GetShardIterator", false);
        assertThat(shardIterator.path("readOnly").asBoolean(), equalTo(true));
        assertThat(shardIterator.path("requestParameters").toString(), equalTo("""
                {"shardId":"%s","shardIteratorType":"TRIM_HORIZON","streamARN":"%s"}""".formatted(shard, streamArn)));
        assertThat(shardIterator.path("responseElements").isNull(), equalTo(true));
        assertThat(shardIterator.path("resources").toString(), equalTo(byArn));

        JsonNode read = only(records, "GetRecords", false);
        assertThat(read.path("requestParameters").toString(), equalTo("""
                {"shardIterator":"%s","limit":10,"streamARN":"%s"}""".formatted(iterator, streamArn)));
        assertThat(read.path("responseElements").isNull(), equalTo(true));
        assertThat(read.path("resources").toString(), equalTo(byArn));

        JsonNode dryRunRecord = only(records, "GetShardIterator", true);
        assertThat(dryRunRecord.path("errorCode").asString(), equalTo("DryRunOperationException"));
        assertThat(dryRunRecord.path("errorMessage").asString(), equalTo(dryRun.awsErrorDetails().errorMessage()));
        assertThat(dryRunRecord.path("requestParameters").toString(), equalTo("""
                {"streamName":"%s","shardId":"%s","shardIteratorType":"TRIM_HORIZON","dryRun":true}"""
                .formatted(stream, shard)));
        assertThat(dryRunRecord.path("resources").toString(), equalTo(byName));

        // A stream that is not there resolves to no ARN: records of 2026 write "null" for its account and name.
        JsonNode lost = only(records, "PutRecord", true);
        assertThat(lost.path("errorCode").asString(), equalTo("ResourceNotFoundException"));
        assertThat(lost.path("errorMessage").asString(), equalTo(missing.awsErrorDetails().errorMessage()));
        assertThat(lost.path("requestParameters").toString(),
                equalTo("{\"streamARN\":\"arn:aws:kinesis:" + REGION + ":null:stream/null\"}"));
        assertThat(lost.path("resources").toString(), equalTo("""
                [{"type":"AWS::Kinesis::Stream","ARN":"arn:aws:kinesis:%s:%s-missing:stream/null"},\
                {"type":"AWS::Kinesis::Stream","ARN":"arn:aws:kinesis:%s:null:stream/null"}]"""
                .formatted(REGION, stream, REGION)));

        // The selector selects data events alone, and "The CloudTrail Event history doesn't record data events".
        assertThat(named(records, "ListShards"), hasSize(0));
        assertThat(CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), "LookupEvents", """
                {"LookupAttributes":[{"AttributeKey":"EventName","AttributeValue":"PutRecord"}]}""")
                .then().statusCode(200).extract().jsonPath().getList("Events"), hasSize(0));
    }

    @Test
    void aReadByItsIteratorAloneNamesTheIteratorsStream() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-kdi-logs-" + suffix;
        String stream = "ct-kdi-" + suffix;
        String streamArn = createStream(stream);
        startTrail("ct-kdi-" + suffix, logs, STREAMS);
        String shard = kinesis.listShards(request -> request.streamName(stream)).shards().getFirst().shardId();
        String iterator = kinesis.getShardIterator(request -> request.streamName(stream).shardId(shard)
                .shardIteratorType(ShardIteratorType.TRIM_HORIZON)).shardIterator();

        kinesis.getRecords(request -> request.shardIterator(iterator));

        JsonNode read = only(kinesisRecords(logs), "GetRecords", false);
        assertThat(read.path("requestParameters").toString(), equalTo("{\"shardIterator\":\"" + iterator + "\"}"));
        assertThat(read.path("resources").toString(), equalTo("""
                [{"type":"AWS::Kinesis::Stream","ARN":"arn:aws:kinesis:%s:%s:stream/null"},\
                {"accountId":"%s","type":"AWS::Kinesis::Stream","ARN":"%s"}]"""
                .formatted(REGION, stream, account, streamArn)));
    }

    @Test
    void aSubscriptionNamesItsConsumer() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-kdc-logs-" + suffix;
        String stream = "ct-kdc-" + suffix;
        String streamArn = createStream(stream);
        String shard = kinesis.listShards(request -> request.streamARN(streamArn)).shards().getFirst().shardId();
        String consumerArn = kinesis.registerStreamConsumer(request -> request.streamARN(streamArn)
                .consumerName("reader")).consumer().consumerARN();
        startTrail("ct-kdc-" + suffix, logs, CONSUMERS);

        // SubscribeToShard is an event stream, which only the SDK's asynchronous client reads.
        try (KinesisAsyncClient async = KinesisAsyncClient.builder().endpointOverride(baseUri)
                .region(Region.US_EAST_1)
                .credentialsProvider(StaticCredentialsProvider.create(AwsBasicCredentials.create(account, "test")))
                .httpClientBuilder(NettyNioAsyncHttpClient.builder().protocol(Protocol.HTTP1_1))
                .build()) {
            async.subscribeToShard(request -> request.consumerARN(consumerArn).shardId(shard)
                    .startingPosition(position -> position.type(ShardIteratorType.TRIM_HORIZON)),
                    SubscribeToShardResponseHandler.builder().subscriber(event -> { }).build())
                    .get(30, TimeUnit.SECONDS);
        }

        List<JsonNode> records = kinesisRecords(logs);
        JsonNode subscribed = only(records, "SubscribeToShard", false);
        assertThat(subscribed.path("readOnly").asBoolean(), equalTo(true));
        assertThat(subscribed.path("requestParameters").toString(), equalTo("""
                {"consumerARN":"%s","shardId":"%s","startingPosition":{"type":"TRIM_HORIZON"}}"""
                .formatted(consumerArn, shard)));
        assertThat(subscribed.path("responseElements").isNull(), equalTo(true));
        assertThat(subscribed.path("resources").toString(), equalTo("""
                [{"accountId":"%s","type":"AWS::Kinesis::StreamConsumer","ARN":"%s"}]"""
                .formatted(account, consumerArn)));
    }

    @Test
    void aDataCallIamEnforcementRefusesIsRecordedWithoutItsParametersButWithWhatItNames() throws IOException {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-kdr-logs-" + suffix;
        String stream = "ct-kdr-" + suffix;
        String streamArn = createStream(stream);
        String shard = kinesis.listShards(request -> request.streamName(stream)).shards().getFirst().shardId();
        String iterator = kinesis.getShardIterator(request -> request.streamName(stream).shardId(shard)
                .shardIteratorType(ShardIteratorType.TRIM_HORIZON)).shardIterator();
        startTrail("ct-kdr-" + suffix, logs, STREAMS);
        UserCredentials user = EnforcementFixtures.createUser(cleanup, baseUri.getPort(), auth(account, "iam"),
                "ct-kdr-user-" + suffix);

        KinesisException byArn;
        KinesisException byName;
        KinesisException read;
        try (KinesisClient refused = AwsTestClients.create(KinesisClient.builder(), user.accessKeyId(),
                user.secretAccessKey(), Region.US_EAST_1, baseUri)) {
            byArn = assertThrows(KinesisException.class, () -> refused.putRecord(request -> request
                    .streamARN(streamArn).data(data("denied")).partitionKey("key")));
            byName = assertThrows(KinesisException.class, () -> refused.putRecord(request -> request
                    .streamName(stream).data(data("denied")).partitionKey("key")));
            read = assertThrows(KinesisException.class, () -> refused.getRecords(request -> request
                    .shardIterator(iterator).limit(1)));
        }

        // As records of 2026 of refused PutRecord and GetRecords calls: AccessDenied and the refusal's message,
        // no members, and only what the request names, a read by its iterator the iterator's stream by its name.
        List<JsonNode> records = named(kinesisRecords(logs), "PutRecord");
        assertThat(records, hasSize(2));
        JsonNode putByArn = records.stream().filter(record -> record.path("resources").path(0).has("accountId"))
                .findFirst().orElseThrow();
        assertThat(putByArn.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(putByArn.path("errorMessage").asString(), equalTo(byArn.awsErrorDetails().errorMessage()));
        assertThat(putByArn.path("readOnly").asBoolean(), equalTo(true));
        assertThat(putByArn.path("requestParameters").isNull(), equalTo(true));
        assertThat(putByArn.path("responseElements").isNull(), equalTo(true));
        assertThat(putByArn.path("userIdentity").path("accessKeyId").asString(), equalTo(user.accessKeyId()));
        assertThat(putByArn.path("resources").toString(), equalTo("""
                [{"accountId":"%s","type":"AWS::Kinesis::Stream","ARN":"%s"}]""".formatted(account, streamArn)));
        JsonNode putByName = records.stream().filter(record -> record != putByArn).findFirst().orElseThrow();
        assertThat(putByName.path("errorMessage").asString(), equalTo(byName.awsErrorDetails().errorMessage()));
        assertThat(putByName.path("resources").toString(), equalTo("""
                [{"type":"AWS::Kinesis::Stream","ARN":"arn:aws:kinesis:%s:%s:stream/null"}]"""
                .formatted(REGION, stream)));
        JsonNode refusedRead = only(kinesisRecords(logs), "GetRecords", true);
        assertThat(refusedRead.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refusedRead.path("errorMessage").asString(), equalTo(read.awsErrorDetails().errorMessage()));
        assertThat(refusedRead.path("requestParameters").isNull(), equalTo(true));
        assertThat(refusedRead.path("resources").toString(), equalTo("""
                [{"type":"AWS::Kinesis::Stream","ARN":"arn:aws:kinesis:%s:%s:stream/null"}]"""
                .formatted(REGION, stream)));
    }

    private static SdkBytes data(String text) {
        return SdkBytes.fromString(text, StandardCharsets.UTF_8);
    }

    /** A stream of one shard, deleted after the test, by its ARN. */
    private String createStream(String stream) {
        kinesis.createStream(request -> request.streamName(stream).shardCount(1));
        cleanup.register(() -> kinesis.deleteStream(request -> request.streamName(stream)
                .enforceConsumerDeletion(true)));
        return kinesis.describeStreamSummary(request -> request.streamName(stream)).streamDescriptionSummary()
                .streamARN();
    }

    private void startTrail(String trail, String bucket, String advancedSelectors) {
        given().port(baseUri.getPort()).header("Authorization", auth(account, "s3"))
                .when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth(account, "s3"), bucket));
        cloudTrail("CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + bucket + "\"}");
        cleanup.register(() -> cloudTrail("DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        cloudTrail("PutEventSelectors", "{\"TrailName\":\"" + trail + "\",\"AdvancedEventSelectors\":"
                + advancedSelectors + "}");
        cloudTrail("StartLogging", "{\"Name\":\"" + trail + "\"}");
    }

    private void cloudTrail(String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), action, body).then().statusCode(200);
    }

    /** The Kinesis records of the test's account, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> kinesisRecords(String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> "kinesis.amazonaws.com".equals(record.path("eventSource").asString()))
                .toList();
    }

    private static List<JsonNode> named(List<JsonNode> records, String eventName) {
        return records.stream().filter(record -> eventName.equals(record.path("eventName").asString())).toList();
    }

    private static JsonNode only(List<JsonNode> records, String eventName, boolean failed) {
        List<JsonNode> found = named(records, eventName).stream()
                .filter(record -> record.has("errorCode") == failed)
                .toList();
        assertThat(eventName + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}
