package io.floci.aws.services.iam;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.awscore.client.builder.AwsClientBuilder;
import software.amazon.awssdk.awscore.client.builder.AwsSyncClientBuilder;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.firehose.FirehoseClient;
import software.amazon.awssdk.services.firehose.model.KeyType;
import software.amazon.awssdk.services.kinesis.KinesisClient;
import software.amazon.awssdk.services.kinesis.model.ShardIteratorType;
import software.amazon.awssdk.services.kms.KmsClient;

import java.net.URI;
import java.util.List;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.floci.aws.testing.EnforcementFixtures.policyOf;
import static io.floci.aws.testing.EnforcementFixtures.statement;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A write to or a read from a Kinesis data stream or a Firehose stream encrypted under a customer managed key has its
 * service use the key as the caller, so the caller needs the AWS KMS actions each service's guide names on the key:
 * kms:GenerateDataKey to put records into a data stream and kms:Decrypt to get them, kms:GenerateDataKey and
 * kms:Decrypt to put records into a Firehose stream. A refusal is answered with the KMS access error the operation's
 * API gives. A stream encrypted under no customer managed key needs nothing of KMS.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class DataKeyUseEnforcementIntegrationTest {

    private static final String ACCOUNT_ID = "000000000000";
    private static final String REGION = "us-east-1";

    @TestHTTPResource("/")
    static URI baseUri;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void puttingRecordsIntoAStreamUnderACustomerManagedKeyNeedsGenerateDataKey() {
        String key = streamKey();
        String stream = stream(key);
        String streamArn = streamArn(stream);
        String put = statement("Allow", List.of("kinesis:PutRecord", "kinesis:PutRecords"), streamArn);
        try (KinesisClient refused = client(KinesisClient.builder(), user(put));
             KinesisClient allowed = client(KinesisClient.builder(), user(put + ","
                     + statement("Allow", "kms:GenerateDataKey", key)))) {
            assertKmsDenied("KMSAccessDeniedException", "kms:GenerateDataKey", key,
                    () -> refused.putRecord(r -> r.streamName(stream).partitionKey("p").data(data())));
            assertKmsDenied("KMSAccessDeniedException", "kms:GenerateDataKey", key,
                    () -> refused.putRecords(r -> r.streamName(stream)
                            .records(e -> e.partitionKey("p").data(data()))));
            allowed.putRecord(r -> r.streamName(stream).partitionKey("p").data(data()));
            allowed.putRecords(r -> r.streamName(stream).records(e -> e.partitionKey("p").data(data())));
        }
    }

    /** Kinesis Data Streams sends the stream's ARN as the encryption context, under aws:kinesis:arn. */
    @Test
    void theEncryptionContextNamesTheStream() {
        String key = streamKey();
        String stream = stream(key);
        String put = statement("Allow", "kinesis:PutRecord", streamArn(stream));
        try (KinesisClient matching = client(KinesisClient.builder(), user(put + ","
                     + inContext(key, streamArn(stream))));
             KinesisClient other = client(KinesisClient.builder(), user(put + ","
                     + inContext(key, streamArn(stream + "-other"))))) {
            matching.putRecord(r -> r.streamName(stream).partitionKey("p").data(data()));
            assertKmsDenied("KMSAccessDeniedException", "kms:GenerateDataKey", key,
                    () -> other.putRecord(r -> r.streamName(stream).partitionKey("p").data(data())));
        }
    }

    /** The key's use comes through the endpoint of the stream's service in its Region. */
    @Test
    void keyUseAllowedOnlyThroughKinesisAllowsThePut() {
        String key = streamKey();
        String stream = stream(key);
        String put = statement("Allow", "kinesis:PutRecord", streamArn(stream));
        try (KinesisClient through = client(KinesisClient.builder(), user(put + "," + via(key, "kinesis")));
             KinesisClient elsewhere = client(KinesisClient.builder(), user(put + "," + via(key, "firehose")))) {
            through.putRecord(r -> r.streamName(stream).partitionKey("p").data(data()));
            assertKmsDenied("KMSAccessDeniedException", "kms:GenerateDataKey", key,
                    () -> elsewhere.putRecord(r -> r.streamName(stream).partitionKey("p").data(data())));
        }
    }

    /**
     * KMS refuses a disabled key whatever the policies say, and the stream's service answers with its own error for
     * it: botocore gives PutRecord KMSDisabledException.
     */
    @Test
    void aDisabledStreamKeyRefusesThePutWhateverThePolicies() {
        String key = streamKey();
        String stream = stream(key);
        String put = statement("Allow", "kinesis:PutRecord", streamArn(stream));
        try (KmsClient kms = client(KmsClient.builder(), ACCOUNT_ID);
             KinesisClient allowed = client(KinesisClient.builder(), user(put + ","
                     + statement("Allow", "kms:GenerateDataKey", key)))) {
            kms.disableKey(r -> r.keyId(key));
            assertKmsDenied("KMSDisabledException", "is disabled", key,
                    () -> allowed.putRecord(r -> r.streamName(stream).partitionKey("p").data(data())));
            kms.enableKey(r -> r.keyId(key));
            allowed.putRecord(r -> r.streamName(stream).partitionKey("p").data(data()));
        }
    }

    /**
     * Firehose answers every refusal of AWS KMS with InvalidKMSResourceException, which botocore says it throws "when
     * the KMS service throws one of the following exception types: AccessDeniedException, InvalidStateException,
     * DisabledException, or NotFoundException".
     */
    @Test
    void aDisabledFirehoseKeyRefusesThePutAsAnInvalidKmsResource() {
        String key = key();
        String stream = deliveryStream(key);
        String put = statement("Allow", "firehose:PutRecord",
                "arn:aws:firehose:us-east-1:000000000000:deliverystream/" + stream);
        try (KmsClient kms = client(KmsClient.builder(), ACCOUNT_ID);
             FirehoseClient allowed = client(FirehoseClient.builder(), user(put + ","
                     + statement("Allow", List.of("kms:GenerateDataKey", "kms:Decrypt"), key)))) {
            kms.disableKey(r -> r.keyId(key));
            assertKmsDenied("InvalidKMSResourceException", "is disabled", key,
                    () -> allowed.putRecord(r -> r.deliveryStreamName(stream).record(x -> x.data(data()))));
        }
    }

    @Test
    void aStreamNotEncryptedNeedsNothingOfKms() {
        String stream = EnforcementFixtures.uniqueName("data-key");
        try (KinesisClient admin = client(KinesisClient.builder(), ACCOUNT_ID);
             KinesisClient putting = client(KinesisClient.builder(), user(statement("Allow", "kinesis:PutRecord",
                     streamArn(stream))))) {
            admin.createStream(r -> r.streamName(stream).shardCount(1));
            putting.putRecord(r -> r.streamName(stream).partitionKey("p").data(data()));
        }
    }

    /** A consumer needs kms:Decrypt to get records, and nothing of KMS to describe the stream. */
    @Test
    void gettingRecordsFromAStreamUnderACustomerManagedKeyNeedsDecrypt() {
        String key = streamKey();
        String stream = stream(key);
        String streamArn = streamArn(stream);
        String read = statement("Allow", List.of("kinesis:GetShardIterator", "kinesis:GetRecords",
                "kinesis:DescribeStream"), streamArn);
        try (KinesisClient refused = client(KinesisClient.builder(), user(read));
             KinesisClient allowed = client(KinesisClient.builder(), user(read + ","
                     + statement("Allow", "kms:Decrypt", key)))) {
            refused.describeStream(r -> r.streamName(stream));
            String iterator = refused.getShardIterator(r -> r.streamName(stream).shardId("shardId-000000000000")
                    .shardIteratorType(ShardIteratorType.TRIM_HORIZON)).shardIterator();
            assertKmsDenied("KMSAccessDeniedException", "kms:Decrypt", key,
                    () -> refused.getRecords(r -> r.shardIterator(iterator).streamARN(streamArn)));
            allowed.getRecords(r -> r.shardIterator(iterator).streamARN(streamArn));
        }
    }

    @Test
    void puttingRecordsIntoAFirehoseStreamUnderACustomerManagedKeyNeedsGenerateDataKeyAndDecrypt() {
        String key = key();
        String stream = deliveryStream(key);
        String streamArn = "arn:aws:firehose:us-east-1:000000000000:deliverystream/" + stream;
        String put = statement("Allow", List.of("firehose:PutRecord", "firehose:PutRecordBatch"), streamArn);
        try (FirehoseClient refused = client(FirehoseClient.builder(), user(put));
             FirehoseClient allowed = client(FirehoseClient.builder(), user(put + ","
                     + statement("Allow", List.of("kms:GenerateDataKey", "kms:Decrypt"), key)))) {
            assertKmsDenied("InvalidKMSResourceException", "kms:GenerateDataKey", key,
                    () -> refused.putRecord(r -> r.deliveryStreamName(stream).record(x -> x.data(data()))));
            assertKmsDenied("InvalidKMSResourceException", "kms:GenerateDataKey", key,
                    () -> refused.putRecordBatch(r -> r.deliveryStreamName(stream)
                            .records(x -> x.data(data()))));
            allowed.putRecord(r -> r.deliveryStreamName(stream).record(x -> x.data(data())));
        }
    }

    /** A stream whose encryption is stopped keeps naming its key, and writes under none. */
    @Test
    void aFirehoseStreamWhoseEncryptionIsStoppedNeedsNothingOfKms() {
        String key = key();
        String stream = deliveryStream(key);
        try (FirehoseClient admin = client(FirehoseClient.builder(), ACCOUNT_ID);
             FirehoseClient putting = client(FirehoseClient.builder(), user(statement("Allow", "firehose:PutRecord",
                     "arn:aws:firehose:us-east-1:000000000000:deliverystream/" + stream)))) {
            admin.stopDeliveryStreamEncryption(r -> r.deliveryStreamName(stream));
            putting.putRecord(r -> r.deliveryStreamName(stream).record(x -> x.data(data())));
        }
    }

    private static void assertKmsDenied(String code, String action, String key, Runnable call) {
        AwsServiceException denied = assertThrows(AwsServiceException.class, call::run);
        assertEquals(400, denied.statusCode());
        assertEquals(code, denied.awsErrorDetails().errorCode());
        String message = denied.awsErrorDetails().errorMessage();
        assertTrue(message.contains(action) && message.contains(key), message);
    }

    private static SdkBytes data() {
        return SdkBytes.fromUtf8String("record");
    }

    /** {@code actions} of the guide's on {@code key}, allowed only through the endpoint of {@code service}. */
    private static String via(String key, String service) {
        return "{\"Effect\":\"Allow\",\"Action\":[\"kms:GenerateDataKey\",\"kms:Decrypt\"],\"Resource\":\"" + key
                + "\",\"Condition\":{\"StringEquals\":{\"kms:ViaService\":\"" + service + "." + REGION
                + ".amazonaws.com\"}}}";
    }

    private static String inContext(String key, String streamArn) {
        return "{\"Effect\":\"Allow\",\"Action\":\"kms:GenerateDataKey\",\"Resource\":\"" + key
                + "\",\"Condition\":{\"StringEquals\":{\"kms:EncryptionContext:aws:kinesis:arn\":\"" + streamArn
                + "\"}}}";
    }

    private static String streamArn(String stream) {
        return "arn:aws:kinesis:us-east-1:000000000000:stream/" + stream;
    }

    private String key() {
        return EnforcementFixtures.createKmsKeyNamed(baseUri.getPort(), auth(ACCOUNT_ID, "kms"),
                "alias/" + EnforcementFixtures.uniqueName("data-key"));
    }

    /**
     * A key the account may also start a stream's encryption with: Floci decides kinesis:StartStreamEncryption on the
     * key by the key's policy, as it decides an action of AWS KMS, so the policy names it beside the default statement.
     */
    private String streamKey() {
        String policy = policyOf("{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::" + ACCOUNT_ID
                + ":root\"},\"Action\":[\"kms:*\",\"kinesis:StartStreamEncryption\"],\"Resource\":\"*\"}");
        try (KmsClient kms = client(KmsClient.builder(), ACCOUNT_ID)) {
            return kms.createKey(r -> r.policy(policy)).keyMetadata().arn();
        }
    }

    private String stream(String key) {
        String stream = EnforcementFixtures.uniqueName("data-key");
        try (KinesisClient admin = client(KinesisClient.builder(), ACCOUNT_ID)) {
            admin.createStream(r -> r.streamName(stream).shardCount(1));
            admin.startStreamEncryption(r -> r.streamName(stream).encryptionType("KMS").keyId(key));
        }
        return stream;
    }

    private String deliveryStream(String key) {
        String stream = EnforcementFixtures.uniqueName("data-key");
        try (FirehoseClient admin = client(FirehoseClient.builder(), ACCOUNT_ID)) {
            admin.createDeliveryStream(r -> r.deliveryStreamName(stream)
                    .deliveryStreamEncryptionConfigurationInput(e -> e.keyType(KeyType.CUSTOMER_MANAGED_CMK)
                            .keyARN(key)));
        }
        return stream;
    }

    private UserCredentials user(String statements) {
        String userName = EnforcementFixtures.uniqueName("data-key");
        UserCredentials user = EnforcementFixtures.createUser(cleanup, baseUri.getPort(), auth(ACCOUNT_ID, "iam"),
                userName);
        EnforcementFixtures.putUserPolicy(baseUri.getPort(), auth(ACCOUNT_ID, "iam"), userName, "only",
                policyOf(statements));
        return user;
    }

    private static <B extends AwsClientBuilder<B, C> & AwsSyncClientBuilder<B, C>, C> C client(B builder,
                                                                                         UserCredentials user) {
        return AwsTestClients.create(builder, user.accessKeyId(), user.secretAccessKey(), Region.US_EAST_1, baseUri);
    }

    private static <B extends AwsClientBuilder<B, C> & AwsSyncClientBuilder<B, C>, C> C client(B builder,
                                                                                         String account) {
        return AwsTestClients.create(builder, account, Region.US_EAST_1, baseUri);
    }
}
