package io.floci.aws.core.common;

import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.QueryRequests;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.path.xml.XmlPath;
import io.restassured.response.Response;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.Ec2Requests.ec2;
import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;

/**
 * A response's body names the request ID its headers carry, the one its CloudTrail record carries, wherever the
 * protocol puts one: "requestID: The value that identifies the request. The service being called generates this
 * value." (CloudTrail record contents). An SDK reads it from the body first, so a body naming another ID would point
 * its caller to a record that does not exist.
 */
@QuarkusTest
class ResponseRequestIdIntegrationTest {

    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();
    private static final String ACCOUNT = "661100002175";
    private static final String REGION = "us-east-1";
    private static final String S3_REQUEST_ID = "[0-9ABCDEFGHJKMNPQRSTVWXYZ]{16}";

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void anEc2AnswerAndErrorNameTheResponsesRequestId() {
        Response regions = ec2("DescribeRegions", ACCOUNT, REGION).post("/");
        regions.then().statusCode(200);
        assertThat(regions.xmlPath().getString("DescribeRegionsResponse.requestId"), equalTo(requestId(regions)));

        Response missing = ec2("DescribeInstances", ACCOUNT, REGION)
                .formParam("InstanceId.1", "i-0000000000000000f").post("/");
        missing.then().statusCode(400);
        assertThat(missing.xmlPath().getString("Response.RequestID"), equalTo(requestId(missing)));
    }

    @Test
    void anInstanceConnectAnswerNamesTheResponsesRequestId() {
        String instanceId = ec2("RunInstances", ACCOUNT, REGION)
                .formParam("ImageId", "ami-0abcdef1234567890")
                .formParam("InstanceType", "t3.micro")
                .formParam("MinCount", "1").formParam("MaxCount", "1")
                .post("/").then().statusCode(200)
                .extract().path("RunInstancesResponse.instancesSet.item.instanceId");
        cleanup.register(() -> ec2("TerminateInstances", ACCOUNT, REGION).formParam("InstanceId.1", instanceId)
                .post("/").then().statusCode(200));
        // Mock mode settles a launch on the first DescribeInstances; the key needs a running instance.
        ec2("DescribeInstances", ACCOUNT, REGION).formParam("InstanceId.1", instanceId).post("/").then()
                .statusCode(200);

        Response sent = given().header("Authorization", auth(ACCOUNT, REGION, "ec2-instance-connect"))
                .header("X-Amz-Target", "AWSEC2InstanceConnectService.SendSSHPublicKey")
                .contentType("application/x-amz-json-1.1")
                .body("{\"InstanceId\":\"" + instanceId + "\",\"InstanceOSUser\":\"ec2-user\",\"SSHPublicKey\":\""
                        + "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\"}")
                .post("/");
        sent.then().statusCode(200);
        assertThat(sent.jsonPath().getString("RequestId"), equalTo(requestId(sent)));
    }

    @Test
    void aRedshiftAnswerNamesTheResponsesRequestId() {
        Response clusters = QueryRequests.request(ACCOUNT, "redshift", "DescribeClusters")
                .formParam("Version", "2012-12-01").post("/");
        clusters.then().statusCode(200);
        assertThat(clusters.xmlPath().getString("DescribeClustersResponse.ResponseMetadata.RequestId"),
                equalTo(requestId(clusters)));
    }

    @Test
    void route53AndCloudFrontErrorsNameTheResponsesRequestId() {
        Response zone = given().header("Authorization", auth(ACCOUNT, REGION, "route53"))
                .get("/2013-04-01/hostedzone/Z0000000000000000000");
        zone.then().statusCode(404);
        assertThat(zone.xmlPath().getString("ErrorResponse.RequestId"), equalTo(requestId(zone)));

        Response distribution = given().header("Authorization", auth(ACCOUNT, REGION, "cloudfront"))
                .get("/2020-05-31/distribution/E000000000000");
        distribution.then().statusCode(404);
        assertThat(distribution.xmlPath().getString("ErrorResponse.RequestId"), equalTo(requestId(distribution)));
    }

    /**
     * A Query error carries its request ID beside {@code Error}, not in a {@code ResponseMetadata}: "This element
     * contains an Error element and a RequestId element" (the SQS Developer Guide's Query error response), where
     * botocore's QueryParser reads it.
     */
    @Test
    void aQueryErrorNamesTheRequestIdBesideTheError() {
        List<Response> errors = List.of(
                QueryRequests.request(ACCOUNT, "iam", "GetUser").formParam("Version", "2010-05-08")
                        .formParam("UserName", "missing-" + UUID.randomUUID()).post("/"),
                QueryRequests.request(ACCOUNT, "cloudformation", "DescribeStacks").formParam("Version", "2010-05-15")
                        .formParam("StackName", "missing-stack").post("/"),
                QueryRequests.request(ACCOUNT, "elasticloadbalancing", "DescribeLoadBalancers")
                        .formParam("Version", "2015-12-01").formParam("Names.member.1", "missing-lb").post("/"),
                QueryRequests.request(ACCOUNT, "elasticloadbalancing", "DescribeLoadBalancers")
                        .formParam("Version", "2012-06-01").formParam("LoadBalancerNames.member.1", "missing-lb")
                        .post("/"),
                QueryRequests.request(ACCOUNT, "autoscaling", "DeleteAutoScalingGroup")
                        .formParam("Version", "2011-01-01").formParam("AutoScalingGroupName", "missing-group")
                        .post("/"));
        for (Response error : errors) {
            assertThat(error.asString(), error.statusCode(), greaterThanOrEqualTo(400));
            XmlPath body = error.xmlPath();
            assertThat(error.asString(), body.getString("ErrorResponse.RequestId"), equalTo(requestId(error)));
            assertThat(error.asString(), not(containsString("ResponseMetadata")));
        }
    }

    /**
     * An S3 event notification names the request that caused it as its response headers did:
     * {@code responseElements} holds "x-amz-request-id" (S3 User Guide, event message structure).
     */
    @Test
    void anS3EventNotificationNamesTheRequestThatCausedIt() {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String queue = "rid-events-" + suffix;
        String bucket = "rid-events-" + suffix;
        String queueUrl = sqs("CreateQueue", "QueueName", queue).then().statusCode(200).extract().xmlPath()
                .getString("CreateQueueResponse.CreateQueueResult.QueueUrl");
        cleanup.register(() -> sqs("DeleteQueue", "QueueUrl", queueUrl));
        given().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> {
            given().delete("/" + bucket + "/created.txt");
            given().delete("/" + bucket);
        });
        given().contentType("application/xml").queryParam("notification", "")
                .body("""
                    <NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
                        <QueueConfiguration>
                            <Queue>arn:aws:sqs:us-east-1:000000000000:%s</Queue>
                            <Event>s3:ObjectCreated:*</Event>
                        </QueueConfiguration>
                    </NotificationConfiguration>
                    """.formatted(queue))
                .put("/" + bucket).then().statusCode(200);
        receive(queueUrl);

        Response put = given().body("x").put("/" + bucket + "/created.txt");
        put.then().statusCode(200);

        String putId = put.header("x-amz-request-id");
        assertThat(putId, matchesPattern(S3_REQUEST_ID));
        JsonNode record = MAPPER.readTree(receive(queueUrl)).path("Records").get(0);
        assertThat(record.path("responseElements").path("x-amz-request-id").asString(), equalTo(putId));
    }

    private static Response sqs(String action, String name, String value) {
        return given().contentType("application/x-www-form-urlencoded")
                .formParam("Action", action).formParam(name, value).post("/");
    }

    /** Receives, deletes and returns the next message's body. */
    private static String receive(String queueUrl) {
        XmlPath message = given().contentType("application/x-www-form-urlencoded")
                .formParam("Action", "ReceiveMessage").formParam("QueueUrl", queueUrl)
                .formParam("MaxNumberOfMessages", "1").formParam("WaitTimeSeconds", "5")
                .post("/").then().statusCode(200).extract().xmlPath();
        String prefix = "ReceiveMessageResponse.ReceiveMessageResult.Message.";
        given().contentType("application/x-www-form-urlencoded")
                .formParam("Action", "DeleteMessage").formParam("QueueUrl", queueUrl)
                .formParam("ReceiptHandle", message.getString(prefix + "ReceiptHandle"))
                .post("/").then().statusCode(200);
        return message.getString(prefix + "Body");
    }

    private static String requestId(Response response) {
        String id = response.header("x-amzn-RequestId");
        assertThat(response.header("x-amz-request-id"), equalTo(id));
        return id;
    }
}
