package io.floci.aws.services.cloudtrail;

import io.floci.aws.core.common.JacksonConfig;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.nullValue;

class CloudTrailShapesTest {

    private static final CloudTrailShapes SHAPES = CloudTrailShapes.of("iam");
    private static final CloudTrailShapes SQS = CloudTrailShapes.of("sqs");
    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();

    private static MultivaluedMap<String, String> params(String... pairs) {
        MultivaluedMap<String, String> params = new MultivaluedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            params.putSingle(pairs[i], pairs[i + 1]);
        }
        return params;
    }

    @Test
    void requestParametersAreTheMembersWithALowerFirstLetterAndTheirModelTypes() {
        ObjectNode read = SHAPES.requestParameters("CreateRole", params("Action", "CreateRole",
                "Version", "2010-05-08", "RoleName", "ops", "AssumeRolePolicyDocument", "{\"Version\":\"2012-10-17\"}",
                "MaxSessionDuration", "7200", "Tags.member.1.Key", "team", "Tags.member.1.Value", "it",
                "Tags.member.2.Key", "env", "Tags.member.2.Value", "prod"));
        assertThat(read.path("roleName").asString(), equalTo("ops"));
        assertThat(read.path("assumeRolePolicyDocument").asString(), equalTo("{\"Version\":\"2012-10-17\"}"));
        assertThat(read.path("maxSessionDuration").isNumber(), equalTo(true));
        assertThat(read.path("maxSessionDuration").asInt(), equalTo(7200));
        assertThat(read.path("tags").size(), equalTo(2));
        assertThat(read.path("tags").get(1).path("key").asString(), equalTo("env"));
        assertThat(read.path("tags").get(1).path("value").asString(), equalTo("prod"));
        assertThat(read.has("action"), equalTo(false));
        assertThat(read.has("version"), equalTo(false));
    }

    @Test
    void aListOfStringsIsAnArrayOfThem() {
        ObjectNode read = SHAPES.requestParameters("UntagUser", params("Action", "UntagUser",
                "UserName", "alice", "TagKeys.member.1", "team", "TagKeys.member.2", "env"));
        assertThat(read.path("userName").asString(), equalTo("alice"));
        assertThat(read.path("tagKeys").size(), equalTo(2));
        assertThat(read.path("tagKeys").get(0).asString(), equalTo("team"));
    }

    @Test
    void aCallWhoseOnlyMembersAreSensitiveHasNoRequestParameters() {
        assertThat(SHAPES.requestParameters("ChangePassword",
                params("Action", "ChangePassword", "OldPassword", "old-one", "NewPassword", "new-one")), nullValue());
    }

    @Test
    void aSensitiveMemberIsLeftOutOfTheRequestParameters() {
        ObjectNode read = SHAPES.requestParameters("CreateLoginProfile", params("Action", "CreateLoginProfile",
                "UserName", "alice", "Password", "s3cr3t-P@ss", "PasswordResetRequired", "true"));
        assertThat(read.has("password"), equalTo(false));
        assertThat(read.path("userName").asString(), equalTo("alice"));
        assertThat(read.path("passwordResetRequired").isBoolean(), equalTo(true));
    }

    @Test
    void anOperationTheModelDoesNotCarryHasNoRequestParameters() {
        assertThat(SHAPES.requestParameters("MadeUpOperation", params("UserName", "alice")), nullValue());
    }

    @Test
    void theResultLeavesSecretsOutAndWritesTimestampsAsCloudTrailDoes() {
        String xml = """
                <CreateAccessKeyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
                  <CreateAccessKeyResult><AccessKey>
                    <UserName>alice</UserName><AccessKeyId>AKIAIOSFODNN7EXAMPLE</AccessKeyId>
                    <Status>Active</Status><SecretAccessKey>wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY</SecretAccessKey>
                    <CreateDate>2023-07-19T21:25:09Z</CreateDate>
                  </AccessKey></CreateAccessKeyResult>
                  <ResponseMetadata><RequestId>7a62c49f-347e-4fc4-9331-6e8eEXAMPLE</RequestId></ResponseMetadata>
                </CreateAccessKeyResponse>""";
        ObjectNode result = SHAPES.result("CreateAccessKey", xml);
        assertThat(result.path("accessKey").path("accessKeyId").asString(), equalTo("AKIAIOSFODNN7EXAMPLE"));
        assertThat(result.path("accessKey").has("secretAccessKey"), equalTo(false));
        assertThat(result.path("accessKey").path("createDate").asString(), equalTo("Jul 19, 2023 9:25:09 PM"));
    }

    @Test
    void aQueryResultWritesItsTimestampsInTheFormatGiven() {
        String xml = "<DetachInstancesResponse><DetachInstancesResult><Activities><member>"
                + "<ActivityId>63a68389-b40c-c87b-5c17-5f0700fdab27</ActivityId>"
                + "<AutoScalingGroupName>web</AutoScalingGroupName>"
                + "<StartTime>2026-09-27T10:33:10.123Z</StartTime><Progress>50</Progress>"
                + "<StatusCode>InProgress</StatusCode></member></Activities></DetachInstancesResult>"
                + "</DetachInstancesResponse>";
        ObjectNode result = CloudTrailShapes.of("autoscaling").result("DetachInstances", xml,
                DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC));
        JsonNode activity = result.path("activities").get(0);
        // As records of 2026 write an Auto Scaling activity: ISO 8601 to the second, a number as one.
        assertThat(activity.path("startTime").asString(), equalTo("2026-09-27T10:33:10Z"));
        assertThat(activity.path("progress").isNumber(), equalTo(true));
        assertThat(activity.path("autoScalingGroupName").asString(), equalTo("web"));
    }

    @Test
    void aServiceSpecificCredentialsPasswordIsLeftOutOfTheResult() {
        String xml = """
                <CreateServiceSpecificCredentialResponse><CreateServiceSpecificCredentialResult>
                  <ServiceSpecificCredential>
                    <UserName>alice</UserName><ServiceName>codecommit.amazonaws.com</ServiceName>
                    <ServiceUserName>alice-at-123456789012</ServiceUserName><ServicePassword>p4ss</ServicePassword>
                    <ServiceSpecificCredentialId>ACCAEXAMPLE123EXAMPLE</ServiceSpecificCredentialId>
                    <Status>Active</Status><CreateDate>2024-10-29T14:43:20Z</CreateDate>
                  </ServiceSpecificCredential>
                </CreateServiceSpecificCredentialResult></CreateServiceSpecificCredentialResponse>""";
        ObjectNode credential = (ObjectNode) SHAPES.result("CreateServiceSpecificCredential", xml)
                .path("serviceSpecificCredential");
        assertThat(credential.has("servicePassword"), equalTo(false));
        assertThat(credential.path("serviceUserName").asString(), equalTo("alice-at-123456789012"));
    }

    @ParameterizedTest
    @CsvSource({"NoSuchEntity,NoSuchEntityException", "DeleteConflict,DeleteConflictException",
            "MalformedPolicyDocument,MalformedPolicyDocumentException", "ReportInProgress,CredentialReportNotReadyException",
            "NotSupportedService,ServiceNotSupportedException", "AccessDenied,AccessDenied",
            "ValidationError,ValidationError"})
    void modeledErrorsAreRecordedUnderTheirShapesName(String code, String recorded) {
        assertThat(SHAPES.recordedErrorCode(code), equalTo(recorded));
    }

    @Test
    void theResultTypesBooleansAndNumbersAsTheModelDoes() {
        String xml = """
                <CreatePolicyResponse><CreatePolicyResult><Policy>
                  <PolicyName>Level3</PolicyName><DefaultVersionId>v1</DefaultVersionId>
                  <AttachmentCount>0</AttachmentCount><PermissionsBoundaryUsageCount>0</PermissionsBoundaryUsageCount>
                  <IsAttachable>true</IsAttachable><PolicyId>ANPAHI17SXDY4VPL1N1K8</PolicyId>
                  <Description>true</Description>
                </Policy></CreatePolicyResult></CreatePolicyResponse>""";
        ObjectNode policy = (ObjectNode) SHAPES.result("CreatePolicy", xml).path("policy");
        assertThat(policy.path("attachmentCount").isNumber(), equalTo(true));
        assertThat(policy.path("permissionsBoundaryUsageCount").isNumber(), equalTo(true));
        assertThat(policy.path("isAttachable").isBoolean(), equalTo(true));
        assertThat(policy.path("defaultVersionId").asString(), equalTo("v1"));
        assertThat(policy.path("description").isString(), equalTo(true));
    }

    @Test
    void aListInTheResultIsAnArrayAndAnEmptyResultIsNull() {
        String xml = """
                <AddUserToGroupResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
                  <ResponseMetadata><RequestId>1</RequestId></ResponseMetadata>
                </AddUserToGroupResponse>""";
        assertThat(SHAPES.result("AddUserToGroup", xml), nullValue());
        String listed = """
                <CreateRoleResponse><CreateRoleResult><Role>
                  <RoleName>ops</RoleName><MaxSessionDuration>3600</MaxSessionDuration>
                  <Tags><member><Key>a</Key><Value>1</Value></member></Tags>
                </Role></CreateRoleResult></CreateRoleResponse>""";
        ObjectNode role = (ObjectNode) SHAPES.result("CreateRole", listed).path("role");
        assertThat(role.path("tags").get(0).path("key").asString(), equalTo("a"));
        assertThat(role.path("tags").get(0).path("value").asString(), equalTo("1"));
        assertThat(role.path("maxSessionDuration").isNumber(), equalTo(true));
    }

    @Test
    void aJsonRequestKeepsItsMembersWithALowerFirstLetterAndItsMapKeysAsSent() throws Exception {
        JsonNode request = MAPPER.readTree("""
                {"QueueName": "orders", "Attributes": {"VisibilityTimeout": "60", "Policy": "{}"},
                 "tags": {"Team": "ops"}, "Unmodeled": "x"}""");
        ObjectNode read = SQS.requestParameters("CreateQueue", request);
        assertThat(read.path("queueName").asString(), equalTo("orders"));
        assertThat(read.path("attributes").path("VisibilityTimeout").asString(), equalTo("60"));
        assertThat(read.path("attributes").path("Policy").asString(), equalTo("{}"));
        assertThat(read.path("tags").path("Team").asString(), equalTo("ops"));
        assertThat(read.has("unmodeled"), equalTo(false));
    }

    @Test
    void aJsonListIsAnArrayAndANumberStaysOne() throws Exception {
        ObjectNode read = SQS.requestParameters("AddPermission", MAPPER.readTree("""
                {"QueueUrl": "http://localhost/000000000000/q", "Label": "l",
                 "AWSAccountIds": ["111122223333"], "Actions": ["SendMessage"]}"""));
        assertThat(read.path("aWSAccountIds").get(0).asString(), equalTo("111122223333"));
        assertThat(read.path("actions").get(0).asString(), equalTo("SendMessage"));
        ObjectNode moved = SQS.result("CancelMessageMoveTask",
                MAPPER.readTree("{\"ApproximateNumberOfMessagesMoved\": 3}"));
        assertThat(moved.path("approximateNumberOfMessagesMoved").isNumber(), equalTo(true));
    }

    @Test
    void aJsonResultIsNamedAsTheRequestAndAnEmptyOneIsNull() throws Exception {
        assertThat(SQS.result("CreateQueue", MAPPER.readTree("{\"QueueUrl\": \"http://q\"}"))
                .path("queueUrl").asString(), equalTo("http://q"));
        assertThat(SQS.result("DeleteQueue", MAPPER.readTree("{}")), nullValue());
        assertThat(SQS.requestParameters("ListMessageMoveTasks", MAPPER.readTree("{}")), nullValue());
    }
}
