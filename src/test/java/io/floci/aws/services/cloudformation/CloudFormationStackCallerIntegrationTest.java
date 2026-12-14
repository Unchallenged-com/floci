package io.floci.aws.services.cloudformation;

import io.floci.aws.testing.CfnRequests;
import io.floci.aws.testing.CfnStackWaits;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.PartitionCleanup;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.path.xml.XmlPath;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.net.URI;
import java.util.Map;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;

/**
 * What the services a stack provisions see of the stack operation's caller. CloudFormation makes a stack's calls
 * with a forward access session: "By default, CloudFormation uses a temporary session that it generates from your
 * user credentials for stack operations" (CloudFormation service role guide), and "the service that receives a
 * subsequent FAS request also checks the permissions of the same IAM principal" (IAM forward access sessions).
 * A message a service sends on its own, such as the test event S3 sends to a notification queue, is the service's,
 * not the caller's: "You must grant the Amazon S3 principal the necessary permissions to call the relevant API to
 * publish messages to [...] an SQS queue" (S3 event notification permissions).
 */
@QuarkusTest
class CloudFormationStackCallerIntegrationTest {

    private static final String REGION = "us-east-1";

    @TestHTTPResource("/")
    static URI baseUri;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    /**
     * A put of a cluster policy that would deny its caller both {@code dsql:PutClusterPolicy} and
     * {@code dsql:DeleteClusterPolicy} is refused ("It doesn't deny you both [...]", DSQL resource-based policies
     * guide), but an update that keeps the policy does not put it (measured, eu-west-1, 2026-10-20: the policy keeps
     * its version), so a caller the kept policy denies still updates the rest of the cluster.
     */
    @Test
    void anUpdateByACallerTheKeptPolicyDeniesLeavesThePolicyAsItIs() {
        String account = account();
        String userName = "dsql-updater-" + suffix();
        UserCredentials updater = EnforcementFixtures.createUser(cleanup, baseUri.getPort(), auth(account, "iam"),
                userName);
        String stack = "dsql-caller-" + suffix();
        String policy = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Deny\",\"Principal\":{\"AWS\":"
                + "\"arn:aws:iam::" + account + ":user/" + userName + "\"},\"Action\":[\"dsql:PutClusterPolicy\","
                + "\"dsql:DeleteClusterPolicy\"],\"Resource\":\"*\"}]}";
        String owner = auth(account, REGION, "cloudformation");

        CfnRequests.deploy("CreateStack", stack, clusterTemplate(policy, "1"), owner, "CREATE_COMPLETE");
        cleanup.register(() -> CfnStackWaits.deleteStack(stack, owner));
        XmlPath created = CfnRequests.describe(stack, owner);
        String identifier = CfnRequests.output(created, "Ref");
        String version = CfnRequests.output(created, "PolicyVersion");

        given().header("Authorization", auth(updater.accessKeyId(), REGION, "dsql"))
                .contentType("application/json")
                .body(Map.of("policy", policy))
                .when().post("/cluster/" + identifier + "/policy")
                .then().statusCode(400)
                .body("message", startsWith("The new policy would result in the calling principal being unable"));

        String caller = auth(updater.accessKeyId(), REGION, "cloudformation");
        CfnRequests.deploy("UpdateStack", stack, clusterTemplate(policy, "2"), caller, "UPDATE_COMPLETE");

        assertThat(CfnRequests.output(CfnRequests.describe(stack, owner), "PolicyVersion"), equalTo(version));
        given().header("Authorization", auth(account, REGION, "dsql"))
                .when().get("/cluster/" + identifier)
                .then().statusCode(200).body("tags", equalTo(Map.of("a", "2")));
    }

    /** The test event S3 sends when a stack's bucket gets its notification configuration is not the caller's. */
    @Test
    void theTestEventS3SendsForAStackIsNotSentAsTheStackCaller() {
        String account = account();
        String userName = "s3-notifier-" + suffix();
        UserCredentials caller = EnforcementFixtures.createUser(cleanup, baseUri.getPort(), auth(account, "iam"),
                userName);
        String userId = given().contentType("application/x-www-form-urlencoded")
                .header("Authorization", auth(account, "iam"))
                .formParam("Action", "GetUser").formParam("UserName", userName)
                .when().post("/").then().statusCode(200)
                .extract().xmlPath().getString("GetUserResponse.GetUserResult.User.UserId");
        String name = "cfn-caller-" + suffix();
        String authorization = auth(caller.accessKeyId(), REGION, "cloudformation");

        CfnRequests.deploy("CreateStack", name, """
                {"Resources": {
                   "Queue": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": "%1$s"}},
                   "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "%1$s",
                     "NotificationConfiguration": {"QueueConfigurations": [
                       {"Event": "s3:ObjectCreated:*", "Queue": {"Fn::GetAtt": ["Queue", "Arn"]}}]}}}},
                 "Outputs": {"QueueUrl": {"Value": {"Ref": "Queue"}}}}
                """.formatted(name), authorization, "CREATE_COMPLETE");
        cleanup.register(() -> CfnStackWaits.deleteStack(name, auth(account, REGION, "cloudformation")));
        String queueUrl = CfnRequests.output(CfnRequests.describe(name, authorization), "QueueUrl");

        XmlPath received = given().contentType("application/x-www-form-urlencoded")
                .header("Authorization", auth(account, REGION, "sqs"))
                .formParam("Action", "ReceiveMessage")
                .formParam("QueueUrl", queueUrl)
                .formParam("MaxNumberOfMessages", "1")
                .formParam("AttributeName.1", "SenderId")
                .when().post("/").then().statusCode(200)
                .extract().xmlPath();

        assertThat(received.getString("ReceiveMessageResponse.ReceiveMessageResult.Message.Body"),
                containsString("s3:TestEvent"));
        String senderId = received.getString("ReceiveMessageResponse.ReceiveMessageResult.Message.Attribute.Value");
        assertThat(senderId, not(equalTo(userId)));
    }

    private static String clusterTemplate(String policy, String tag) {
        return """
                {"Resources": {"Cluster": {"Type": "AWS::DSQL::Cluster", "Properties": {
                   "DeletionProtectionEnabled": false, "Tags": [{"Key": "a", "Value": "%s"}], "PolicyDocument": "%s"}}},
                 "Outputs": {"Ref": {"Value": {"Ref": "Cluster"}},
                             "PolicyVersion": {"Value": {"Fn::GetAtt": ["Cluster", "PolicyVersion"]}}}}
                """.formatted(tag, policy.replace("\"", "\\\""));
    }

    private static String account() {
        return "4417" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private static String suffix() {
        return UUID.randomUUID().toString().substring(0, 8);
    }
}
