package io.floci.aws.services.iam;

import io.floci.aws.services.sqs.SqsService;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.OrganizationsRequests;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.floci.aws.testing.S3IamEnforcementProfile;
import io.floci.aws.testing.SqsTestQueue;
import io.floci.aws.testutil.S3RequestSigner;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.ExtractableResponse;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.net.URI;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;

/**
 * What a privileged session may do, under IAM enforcement. The session is the member account's
 * root user, which no identity policy grants or denies, so the whole of the bound is the task
 * policy the request named: "you must define TaskPolicyArn to scope the session to the privileged
 * action to be performed during the session".
 *
 * <p>{@code IAMAuditRootUserCredentials} is the one used here. It denies every action it does not
 * name and then denies the ones it does on any resource but {@code arn:aws:iam::*:root}, so one
 * policy shows both halves of the scope: the audit reads it allows on the root user, and
 * everything else refused.
 */
@QuarkusTest
@TestProfile(S3IamEnforcementProfile.class)
class StsAssumeRootEnforcementIntegrationTest {

    private static final String MANAGEMENT = "777777777771";
    private static final String UNLOCKING_MANAGEMENT = "777777777772";
    private static final String TASK_POLICY = "arn:aws:iam::aws:policy/root-task/IAMAuditRootUserCredentials";
    private static final String UNLOCK_BUCKET_POLICY = "arn:aws:iam::aws:policy/root-task/S3UnlockBucketPolicy";
    private static final String QUEUE_UNLOCKING_MANAGEMENT = "777777777773";
    private static final String UNLOCK_QUEUE_POLICY = "arn:aws:iam::aws:policy/root-task/SQSUnlockQueuePolicy";

    @TestHTTPResource("/")
    static URI baseUri;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Inject
    SqsService sqsService;

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void aPrivilegedSessionMayAuditTheRootUserAndNothingElse() {
        String member = memberAccountWithRootSessions(MANAGEMENT);
        ExtractableResponse<Response> session =
                privilegedSession(member, callerWithAssumeRoot(MANAGEMENT), TASK_POLICY);
        String accessKeyId = session.path("AssumeRootResponse.AssumeRootResult.Credentials.AccessKeyId");
        String sessionToken = session.path("AssumeRootResponse.AssumeRootResult.Credentials.SessionToken");

        // Allowed: the policy's first statement denies every action it does not name, and the
        // account summary is one it names, on no particular resource.
        privileged(accessKeyId, sessionToken, "GetAccountSummary")
                .when().post("/").then().statusCode(200);

        // Denied on any resource but the root user, which is the policy's second statement. The
        // audit reads it allows with no UserName name that root user here, since a root caller's
        // self-resource is its root ARN, but Floci keeps no user record for the root user, so
        // those calls answer NoSuchEntity rather than the credentials report AWS gives.
        privileged(accessKeyId, sessionToken, "GetUser")
                .formParam("UserName", "someone-else")
                .when().post("/").then().statusCode(403)
                .body("ErrorResponse.Error.Code", equalTo("AccessDenied"));
        // And denied outright for an action the policy does not name, which is its first.
        privileged(accessKeyId, sessionToken, "CreateUser")
                .formParam("UserName", "made-by-a-privileged-session")
                .when().post("/").then().statusCode(403)
                .body("ErrorResponse.Error.Code", equalTo("AccessDenied"));
    }

    /**
     * The task the IAM User Guide gives {@code S3UnlockBucketPolicy}: "read, edit, and delete a misconfigured bucket
     * policy that denies all principals from accessing the Amazon S3 bucket". The session is the bucket owner's root,
     * which the S3 API reference lets manage the policy "even if their bucket policy explicitly denies the root
     * principal's access"; the task policy still refuses it anything else.
     */
    @Test
    void aPrivilegedSessionDeletesABucketPolicyThatDeniesEveryone() {
        String member = memberAccountWithRootSessions(UNLOCKING_MANAGEMENT);
        String userName = "locked-out-" + UUID.randomUUID();
        String memberAuthorization = EnforcementFixtures.auth(member, "iam");
        EnforcementFixtures.UserCredentials user = EnforcementFixtures
                .createUser(cleanup, baseUri.getPort(), memberAuthorization, userName);
        EnforcementFixtures.putUserPolicy(baseUri.getPort(), memberAuthorization, userName, "s3-admin",
                "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\","
                        + "\"Action\":\"s3:*\",\"Resource\":\"*\"}]}");
        S3RequestSigner owner = S3RequestSigner.signedAs(user.accessKeyId(), user.secretAccessKey());
        String bucket = "locked-out-" + UUID.randomUUID().toString().substring(0, 8);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), owner, bucket));
        given().filter(owner).put("/" + bucket).then().statusCode(200);
        given().filter(owner).body("data").put("/" + bucket + "/object.txt").then().statusCode(200);
        given().filter(owner).contentType("application/json").body("""
                {"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:*",
                  "Resource":["arn:aws:s3:::%s","arn:aws:s3:::%s/*"]}]}
                """.formatted(bucket, bucket)).put("/" + bucket + "?policy").then().statusCode(200);
        given().filter(owner).delete("/" + bucket + "?policy").then().statusCode(403);

        ExtractableResponse<Response> session = privilegedSession(member, callerWithAssumeRoot(UNLOCKING_MANAGEMENT),
                UNLOCK_BUCKET_POLICY);
        S3RequestSigner root = S3RequestSigner.signedAs(
                session.path("AssumeRootResponse.AssumeRootResult.Credentials.AccessKeyId"),
                session.path("AssumeRootResponse.AssumeRootResult.Credentials.SecretAccessKey"),
                session.path("AssumeRootResponse.AssumeRootResult.Credentials.SessionToken"));

        given().filter(root).get("/" + bucket + "/object.txt").then().statusCode(403);
        given().filter(root).get("/" + bucket + "?policy").then().statusCode(200);
        given().filter(root).delete("/" + bucket + "?policy").then().statusCode(204);
        given().filter(owner).get("/" + bucket + "/object.txt").then().statusCode(200);
    }

    /**
     * The task the IAM User Guide gives {@code SQSUnlockQueuePolicy}: "view and delete an Amazon Simple Queue Service
     * resource-based policy that denies all principals from accessing an Amazon SQS queue", with ListQueues,
     * GetQueueUrl, GetQueueAttributes and SetQueueAttributes. The queue policy has no say on those calls of the
     * queue owner's root; the task policy still refuses the session anything else.
     */
    @Test
    void aPrivilegedSessionDeletesAQueuePolicyThatDeniesEveryone() {
        String member = memberAccountWithRootSessions(QUEUE_UNLOCKING_MANAGEMENT);
        SqsTestQueue queue = SqsTestQueue.create(sqsService, member, "us-east-1", "locked-out-");
        cleanup.register(queue::delete);
        queue.setPolicy("""
                {"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*",
                 "Action":"sqs:*","Resource":"%s"}]}
                """.formatted(queue.arn()));
        String userName = "locked-out-" + UUID.randomUUID();
        String memberAuthorization = EnforcementFixtures.auth(member, "iam");
        String owner = EnforcementFixtures
                .createUser(cleanup, baseUri.getPort(), memberAuthorization, userName).accessKeyId();
        EnforcementFixtures.putUserPolicy(baseUri.getPort(), memberAuthorization, userName, "sqs-admin",
                "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\","
                        + "\"Action\":\"sqs:*\",\"Resource\":\"*\"}]}");
        queueCall(owner, null, "SetQueueAttributes", queue)
                .formParam("Attribute.1.Name", "Policy").formParam("Attribute.1.Value", "")
                .post("/").then().statusCode(403);

        ExtractableResponse<Response> session = privilegedSession(member,
                callerWithAssumeRoot(QUEUE_UNLOCKING_MANAGEMENT), UNLOCK_QUEUE_POLICY);
        String accessKeyId = session.path("AssumeRootResponse.AssumeRootResult.Credentials.AccessKeyId");
        String sessionToken = session.path("AssumeRootResponse.AssumeRootResult.Credentials.SessionToken");

        queueCall(accessKeyId, sessionToken, "SendMessage", queue).formParam("MessageBody", "hello")
                .post("/").then().statusCode(403);
        given().header("Authorization", EnforcementFixtures.auth(accessKeyId, "sqs"))
                .header("X-Amz-Security-Token", sessionToken)
                .formParam("Action", "GetQueueUrl").formParam("Version", "2012-11-05")
                .formParam("QueueName", queue.name())
                .post("/").then().statusCode(200).body(containsString(queue.url()));
        queueCall(accessKeyId, sessionToken, "GetQueueAttributes", queue).formParam("AttributeName.1", "Policy")
                .post("/").then().statusCode(200).body(containsString("Deny"));
        queueCall(accessKeyId, sessionToken, "SetQueueAttributes", queue)
                .formParam("Attribute.1.Name", "Policy").formParam("Attribute.1.Value", "")
                .post("/").then().statusCode(200);

        queueCall(owner, null, "SendMessage", queue).formParam("MessageBody", "hello")
                .post("/").then().statusCode(200);
    }

    /** An organization of {@code management} with one member account and {@code RootSessions} enabled. */
    private String memberAccountWithRootSessions(String management) {
        OrganizationsRequests.request(management, "CreateOrganization", "{\"FeatureSet\":\"ALL\"}")
                .when().post("/").then().statusCode(200);
        String member = OrganizationsRequests.request(management, "CreateAccount",
                "{\"Email\":\"audit@example.com\",\"AccountName\":\"Audit\"}")
                .when().post("/").then().statusCode(200)
                .extract().jsonPath().getString("CreateAccountStatus.AccountId");
        OrganizationsRequests.request(management, "EnableAWSServiceAccess",
                "{\"ServicePrincipal\":\"iam.amazonaws.com\"}")
                .when().post("/").then().statusCode(200);
        given().header("Authorization", EnforcementFixtures.auth(management, "iam"))
                .formParam("Action", "EnableOrganizationsRootSessions")
                .formParam("Version", "2010-05-08")
                .when().post("/").then().statusCode(200);
        return member;
    }

    /**
     * An IAM user of the management account allowed {@code sts:AssumeRoot}, which is the caller the
     * guide's prerequisites ask for. The account root cannot be it, AssumeRoot refusing root
     * credentials, so under enforcement the permission is granted to somebody rather than
     * inherited from the account's own allow-all.
     */
    private String callerWithAssumeRoot(String management) {
        String userName = "root-session-caller-" + UUID.randomUUID();
        String authorization = EnforcementFixtures.auth(management, "iam");
        String accessKeyId = EnforcementFixtures
                .createUser(cleanup, baseUri.getPort(), authorization, userName).accessKeyId();
        EnforcementFixtures.putUserPolicy(baseUri.getPort(), authorization, userName, "assume-root",
                "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\","
                        + "\"Action\":\"sts:AssumeRoot\",\"Resource\":\"*\"}]}");
        return accessKeyId;
    }

    private ExtractableResponse<Response> privilegedSession(String member, String callerKey, String taskPolicy) {
        return given()
                .header("Authorization", EnforcementFixtures.auth(callerKey, "sts"))
                .formParam("Action", "AssumeRoot")
                .formParam("Version", "2011-06-15")
                .formParam("TargetPrincipal", member)
                .formParam("TaskPolicyArn.arn", taskPolicy)
                .when().post("/").then().statusCode(200).extract();
    }

    /** An SQS Query call on {@code queue}, with the session token when there is one. */
    private static RequestSpecification queueCall(String accessKeyId, String sessionToken, String action,
                                                  SqsTestQueue queue) {
        RequestSpecification request = given()
                .header("Authorization", EnforcementFixtures.auth(accessKeyId, "sqs"))
                .formParam("Action", action)
                .formParam("Version", "2012-11-05")
                .formParam("QueueUrl", queue.url());
        return sessionToken == null ? request : request.header("X-Amz-Security-Token", sessionToken);
    }

    private static RequestSpecification privileged(String accessKeyId, String sessionToken, String action) {
        return given()
                .header("Authorization", EnforcementFixtures.auth(accessKeyId, "iam"))
                .header("X-Amz-Security-Token", sessionToken)
                .formParam("Action", action)
                .formParam("Version", "2010-05-08");
    }
}
