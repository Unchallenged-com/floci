package io.floci.aws.services.sns;

import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.sns.SnsClient;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.QueueAttributeName;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;

/**
 * SNS writes a topic's delivery status logs as a session of the feedback role it assumes, and CloudTrail records
 * both, as 2026 records of a topic's delivery status logging write them: the {@code AssumeRole} SNS makes in its own
 * name ({@code "type": "AWSService"}, {@code invokedBy} {@code sns.amazonaws.com}, which is also the
 * {@code sourceIPAddress} and {@code userAgent}) for a session named {@code AWS-SNS}, with the role and the session
 * name alone as {@code requestParameters}, and the {@code CreateLogGroup} and {@code CreateLogStream} the session
 * makes, as {@code assumed-role/<role>/AWS-SNS} invoked by SNS.
 */
@QuarkusTest
class SnsDeliveryStatusLogsCloudTrailIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String SNS = "sns.amazonaws.com";
    private static final String SESSION = "AWS-SNS";
    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();

    @TestHTTPResource("/")
    static URI baseUri;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void eachLogWriteIsRecordedAsTheAssumeRoleOfTheFeedbackRoleAndItsSessionsCallsInvokedBySns() throws Exception {
        String account = account();
        String name = "status-trail-" + UUID.randomUUID().toString().substring(0, 8);
        String roleArn = role(account, name);
        String group = "sns/" + REGION + "/" + account + "/" + name;
        try (SnsClient sns = AwsTestClients.create(SnsClient.builder(), account, Region.US_EAST_1);
             SqsClient sqs = AwsTestClients.create(SqsClient.builder(), account, Region.US_EAST_1)) {
            String topicArn = sns.createTopic(request -> request.name(name)).topicArn();
            String queueUrl = sqs.createQueue(request -> request.queueName(name)).queueUrl();
            String queueArn = sqs.getQueueAttributes(request -> request.queueUrl(queueUrl)
                    .attributeNames(QueueAttributeName.QUEUE_ARN)).attributes().get(QueueAttributeName.QUEUE_ARN);
            sns.subscribe(request -> request.topicArn(topicArn).protocol("sqs").endpoint(queueArn));
            sns.setTopicAttributes(request -> request.topicArn(topicArn).attributeName("SQSSuccessFeedbackRoleArn")
                    .attributeValue(roleArn));

            sns.publish(request -> request.topicArn(topicArn).message("first"));
            sns.publish(request -> request.topicArn(topicArn).message("second"));
        }

        List<JsonNode> assumptions = records(account, "AssumeRole", 2);
        for (JsonNode record : assumptions) {
            assertThat(record.toString(), record.path("eventVersion").asString(), equalTo("1.11"));
            assertThat(record.path("userIdentity"),
                    equalTo(MAPPER.readTree("{\"type\":\"AWSService\",\"invokedBy\":\"" + SNS + "\"}")));
            assertThat(record.path("eventSource").asString(), equalTo("sts.amazonaws.com"));
            assertThat(record.path("awsRegion").asString(), equalTo(REGION));
            assertThat(record.path("sourceIPAddress").asString(), equalTo(SNS));
            assertThat(record.path("userAgent").asString(), equalTo(SNS));
            assertThat(record.path("requestParameters"), equalTo(MAPPER.readTree(
                    "{\"roleArn\":\"" + roleArn + "\",\"roleSessionName\":\"" + SESSION + "\"}")));
            JsonNode response = record.path("responseElements");
            JsonNode credentials = response.path("credentials");
            assertThat(credentials.path("accessKeyId").asString(), matchesPattern("ASIA[A-Z0-9]{16}"));
            assertThat(credentials.has("secretAccessKey"), equalTo(false));
            long lifetime = Duration.between(Instant.parse(record.path("eventTime").asString()),
                    Instant.parse(credentials.path("expiration").asString())).toSeconds();
            assertThat(lifetime >= 3599 && lifetime <= 3601, equalTo(true));
            assertThat(response.path("assumedRoleUser").path("arn").asString(),
                    equalTo("arn:aws:sts::" + account + ":assumed-role/" + name + "/" + SESSION));
            assertThat(response.path("assumedRoleUser").path("assumedRoleId").asString(),
                    matchesPattern("AROA[A-Z0-9]+:" + SESSION));
            assertThat(record.path("resources"), equalTo(MAPPER.readTree("[{\"accountId\":\"" + account
                    + "\",\"type\":\"AWS::IAM::Role\",\"ARN\":\"" + roleArn + "\"}]")));
            assertThat(record.path("additionalEventData").path("ExtendedRequestId").isString(), equalTo(true));
            assertThat(record.path("readOnly").asBoolean(false), equalTo(true));
            assertThat(record.path("eventType").asString(), equalTo("AwsApiCall"));
            assertThat(record.path("managementEvent").asBoolean(), equalTo(true));
            assertThat(record.path("eventCategory").asString(), equalTo("Management"));
            assertThat(record.path("recipientAccountId").asString(), equalTo(account));
            assertThat(record.path("sharedEventID").asString(), matchesPattern("[0-9a-f-]{36}"));
            assertThat(record.has("errorCode"), equalTo(false));
        }
        String firstKey = assumptions.get(0).at("/responseElements/credentials/accessKeyId").asString();
        assertThat(assumptions.get(1).at("/responseElements/credentials/accessKeyId").asString(),
                not(equalTo(firstKey)));

        JsonNode createGroup = records(account, "CreateLogGroup", 1).getFirst();
        assertSessionCall(createGroup, account, name, roleArn, firstKey);
        assertThat(createGroup.path("requestParameters"),
                equalTo(MAPPER.readTree("{\"logGroupName\":\"" + group + "\"}")));
        JsonNode createStream = records(account, "CreateLogStream", 1).getFirst();
        assertSessionCall(createStream, account, name, roleArn, firstKey);
        assertThat(createStream.at("/requestParameters/logGroupName").asString(), equalTo(group));
        assertThat(createStream.at("/requestParameters/logStreamName").asString(),
                matchesPattern("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"));
        assertThat(createStream.path("requestParameters").size(), equalTo(2));
    }

    /** Checks that {@code record} is a call of the feedback role's {@code AWS-SNS} session made with {@code key}. */
    private static void assertSessionCall(JsonNode record, String account, String role, String roleArn, String key) {
        JsonNode identity = record.path("userIdentity");
        assertThat(record.toString(), identity.path("type").asString(), equalTo("AssumedRole"));
        assertThat(identity.path("arn").asString(),
                equalTo("arn:aws:sts::" + account + ":assumed-role/" + role + "/" + SESSION));
        assertThat(identity.path("accountId").asString(), equalTo(account));
        assertThat(identity.path("accessKeyId").asString(), equalTo(key));
        JsonNode issuer = identity.path("sessionContext").path("sessionIssuer");
        assertThat(issuer.path("type").asString(), equalTo("Role"));
        assertThat(issuer.path("principalId").asString(), startsWith("AROA"));
        assertThat(issuer.path("arn").asString(), equalTo(roleArn));
        assertThat(issuer.path("accountId").asString(), equalTo(account));
        assertThat(issuer.path("userName").asString(), equalTo(role));
        assertThat(identity.path("principalId").asString(),
                equalTo(issuer.path("principalId").asString() + ":" + SESSION));
        assertThat(identity.at("/sessionContext/attributes/mfaAuthenticated").asString(), equalTo("false"));
        assertThat(identity.path("invokedBy").asString(), equalTo(SNS));
        assertThat(record.path("eventSource").asString(), equalTo("logs.amazonaws.com"));
        assertThat(record.path("sourceIPAddress").asString(), equalTo(SNS));
        assertThat(record.path("userAgent").asString(), equalTo(SNS));
        assertThat(record.path("responseElements").isNull(), equalTo(true));
        assertThat(record.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(record.path("apiVersion").asString(), equalTo("20140328"));
        assertThat(record.path("eventType").asString(), equalTo("AwsApiCall"));
        assertThat(record.path("managementEvent").asBoolean(), equalTo(true));
        assertThat(record.path("eventCategory").asString(), equalTo("Management"));
        assertThat(record.path("recipientAccountId").asString(), equalTo(account));
        assertThat(record.has("tlsDetails"), equalTo(false));
        assertThat(record.has("errorCode"), equalTo(false));
    }

    /** The {@code count} records of {@code eventName} in {@code account}'s event history, oldest first. */
    private static List<JsonNode> records(String account, String eventName, int count) throws Exception {
        List<String> history = CloudTrailRequests.invokeCloudTrail(auth(account, REGION, "cloudtrail"),
                "LookupEvents", "{\"LookupAttributes\":[{\"AttributeKey\":\"EventName\","
                        + "\"AttributeValue\":\"" + eventName + "\"}]}")
                .then().statusCode(200).extract().jsonPath().getList("Events.CloudTrailEvent", String.class);
        assertThat(history, hasSize(count));
        List<JsonNode> records = new ArrayList<>();
        for (String event : history) {
            records.addFirst(MAPPER.readTree(event));
        }
        return records;
    }

    /** An account of its own, so that each test reads only its own records. */
    private static String account() {
        return "6615" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    /** A role of {@code account} that SNS may assume, with the policy the Developer Guide gives a feedback role. */
    private String role(String account, String name) {
        return EnforcementFixtures.createRole(cleanup, baseUri.getPort(), account, "/", name, """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                  "Principal":{"Service":"sns.amazonaws.com"},"Action":"sts:AssumeRole"}]}""", """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                  "Action":["logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"],
                  "Resource":"*"}]}""");
    }
}
