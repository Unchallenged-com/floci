package io.floci.aws.services.identitystore;

import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.ValidatableResponse;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;

@QuarkusTest
class IdentityStoreIntegrationTest {
    private static final String TYPE = "application/x-amz-json-1.1";
    private static final String AUTH = "AWS4-HMAC-SHA256 Credential=AKID/20260904/us-east-1/identitystore/aws4_request";
    private static final String STORE = "d-1234567890";

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void completeLifecycleUsesAwsJson11Shapes() {
        String group = json("AWSIdentityStore.CreateGroup",
                "{\"IdentityStoreId\":\"" + STORE + "\",\"DisplayName\":\"PlatformAdmins\",\"Description\":\"Initial\"}")
                .statusCode(200).body("IdentityStoreId", equalTo(STORE)).extract().path("GroupId");
        String user = json("AWSIdentityStore.CreateUser",
                "{\"IdentityStoreId\":\"" + STORE + "\",\"UserName\":\"admin@example.com\",\"DisplayName\":\"Admin\"}")
                .statusCode(200).body("IdentityStoreId", equalTo(STORE)).extract().path("UserId");

        json("AWSIdentityStore.DescribeGroup",
                "{\"IdentityStoreId\":\"" + STORE + "\",\"GroupId\":\"" + group + "\"}")
                .statusCode(200)
                .body("DisplayName", equalTo("PlatformAdmins"))
                .body("CreatedAt", notNullValue());
        json("AWSIdentityStore.DescribeUser",
                "{\"IdentityStoreId\":\"" + STORE + "\",\"UserId\":\"" + user + "\"}")
                .statusCode(200)
                .body("UserName", equalTo("admin@example.com"))
                .body("CreatedAt", notNullValue());

        json("AWSIdentityStore.GetGroupId",
                "{\"IdentityStoreId\":\"" + STORE + "\",\"AlternateIdentifier\":{\"UniqueAttribute\":{\"AttributePath\":\"displayName\",\"AttributeValue\":\"PlatformAdmins\"}}}")
                .statusCode(200).body("GroupId", equalTo(group));
        json("AWSIdentityStore.GetUserId",
                "{\"IdentityStoreId\":\"" + STORE + "\",\"AlternateIdentifier\":{\"UniqueAttribute\":{\"AttributePath\":\"userName\",\"AttributeValue\":\"admin@example.com\"}}}")
                .statusCode(200).body("UserId", equalTo(user));

        json("AWSIdentityStore.UpdateGroup",
                "{\"IdentityStoreId\":\"" + STORE + "\",\"GroupId\":\"" + group + "\",\"Operations\":[{\"AttributePath\":\"description\",\"AttributeValue\":\"Updated\"}]}")
                .statusCode(200);
        json("AWSIdentityStore.UpdateUser",
                "{\"IdentityStoreId\":\"" + STORE + "\",\"UserId\":\"" + user + "\",\"Operations\":[{\"AttributePath\":\"displayName\",\"AttributeValue\":\"Updated Admin\"}]}")
                .statusCode(200);

        String membershipBody = "{\"IdentityStoreId\":\"" + STORE + "\",\"GroupId\":\"" + group
                + "\",\"MemberId\":{\"UserId\":\"" + user + "\"}}";
        String memberQuery = "{\"IdentityStoreId\":\"" + STORE + "\",\"GroupIds\":[\"" + group
                + "\"],\"MemberId\":{\"UserId\":\"" + user + "\"}}";
        json("AWSIdentityStore.IsMemberInGroups", memberQuery)
                .statusCode(200).body("Results[0].MembershipExists", equalTo(false));
        String membership = json("AWSIdentityStore.CreateGroupMembership", membershipBody)
                .statusCode(200).extract().path("MembershipId");
        json("AWSIdentityStore.DescribeGroupMembership",
                "{\"IdentityStoreId\":\"" + STORE + "\",\"MembershipId\":\"" + membership + "\"}")
                .statusCode(200).body("GroupId", equalTo(group)).body("CreatedAt", notNullValue());
        json("AWSIdentityStore.GetGroupMembershipId", membershipBody)
                .statusCode(200).body("MembershipId", equalTo(membership));
        json("AWSIdentityStore.ListGroupMemberships",
                "{\"IdentityStoreId\":\"" + STORE + "\",\"GroupId\":\"" + group + "\"}")
                .statusCode(200).body("GroupMemberships", hasSize(1));
        json("AWSIdentityStore.ListGroupMembershipsForMember",
                "{\"IdentityStoreId\":\"" + STORE + "\",\"MemberId\":{\"UserId\":\"" + user + "\"}}")
                .statusCode(200).body("GroupMemberships", hasSize(1));
        json("AWSIdentityStore.IsMemberInGroups", memberQuery)
                .statusCode(200).body("Results[0].MembershipExists", equalTo(true));

        json("AWSIdentityStore.DeleteGroupMembership",
                "{\"IdentityStoreId\":\"" + STORE + "\",\"MembershipId\":\"" + membership + "\"}")
                .statusCode(200);
        json("AWSIdentityStore.DeleteUser",
                "{\"IdentityStoreId\":\"" + STORE + "\",\"UserId\":\"" + user + "\"}")
                .statusCode(200);
        json("AWSIdentityStore.DeleteGroup",
                "{\"IdentityStoreId\":\"" + STORE + "\",\"GroupId\":\"" + group + "\"}")
                .statusCode(200);

        json("AWSIdentityStore.ListUsers", "{\"IdentityStoreId\":\"" + STORE + "\"}")
                .statusCode(200).body("Users", hasSize(0));
        json("AWSIdentityStore.ListGroups", "{\"IdentityStoreId\":\"" + STORE + "\"}")
                .statusCode(200).body("Groups", hasSize(0));
    }

    @Test
    void extensionsAreReturnedOnlyWhenRequested() {
        String store = "d-0987654321";
        String user = json("AWSIdentityStore.CreateUser",
                "{\"IdentityStoreId\":\"" + store + "\",\"UserName\":\"extensions@example.com\","
                        + "\"Extensions\":{\"aws:identitystore:enterprise\":{\"department\":\"Platform\"}}}")
                .statusCode(200).extract().path("UserId");

        String describe = "{\"IdentityStoreId\":\"" + store + "\",\"UserId\":\"" + user + "\"}";
        json("AWSIdentityStore.DescribeUser", describe)
                .statusCode(200).body("Extensions", nullValue());
        json("AWSIdentityStore.DescribeUser",
                "{\"IdentityStoreId\":\"" + store + "\",\"UserId\":\"" + user
                        + "\",\"Extensions\":[\"aws:identitystore:enterprise\"]}")
                .statusCode(200)
                .body("Extensions.'aws:identitystore:enterprise'.department", equalTo("Platform"));
    }

    @Test
    void duplicateUserReturnsConflict() {
        String body = "{\"IdentityStoreId\":\"d-1111111111\",\"UserName\":\"duplicate@example.com\"}";
        json("AWSIdentityStore.CreateUser", body).statusCode(200);
        json("AWSIdentityStore.CreateUser", body)
                .statusCode(400)
                .body("__type", equalTo("ConflictException"))
                .body("message", equalTo("Duplicate UserName"))
                .body("Reason", equalTo("UNIQUENESS_CONSTRAINT_VIOLATION"))
                .body(not(containsString("duplicate@example.com")));
    }

    @Test
    void userRenamedToATakenUserNameConflictsWithoutNamingIt() {
        String store = "d-3333333333";
        String taken = "taken-" + UUID.randomUUID() + "@example.com";
        json("AWSIdentityStore.CreateUser",
                "{\"IdentityStoreId\":\"" + store + "\",\"UserName\":\"" + taken + "\"}")
                .statusCode(200);
        String user = json("AWSIdentityStore.CreateUser",
                "{\"IdentityStoreId\":\"" + store + "\",\"UserName\":\"renamed-" + UUID.randomUUID()
                        + "@example.com\"}")
                .statusCode(200).extract().path("UserId");

        json("AWSIdentityStore.UpdateUser",
                "{\"IdentityStoreId\":\"" + store + "\",\"UserId\":\"" + user
                        + "\",\"Operations\":[{\"AttributePath\":\"userName\",\"AttributeValue\":\"" + taken + "\"}]}")
                .statusCode(400)
                .body("__type", equalTo("ConflictException"))
                .body("message", equalTo("Duplicate UserName"))
                .body("Reason", equalTo("UNIQUENESS_CONSTRAINT_VIOLATION"))
                .body(not(containsString(taken)));
    }

    @Test
    void duplicateGroupDisplayNameConflictsWithoutNamingIt() {
        String store = "d-4444444444";
        String taken = "Taken Group " + UUID.randomUUID();
        json("AWSIdentityStore.CreateGroup",
                "{\"IdentityStoreId\":\"" + store + "\",\"DisplayName\":\"" + taken + "\"}")
                .statusCode(200);
        json("AWSIdentityStore.CreateGroup",
                "{\"IdentityStoreId\":\"" + store + "\",\"DisplayName\":\"" + taken + "\"}")
                .statusCode(400)
                .body("__type", equalTo("ConflictException"))
                .body("message", equalTo("Duplicate GroupDisplayName"))
                .body("Reason", equalTo("UNIQUENESS_CONSTRAINT_VIOLATION"))
                .body(not(containsString(taken)));

        String group = json("AWSIdentityStore.CreateGroup",
                "{\"IdentityStoreId\":\"" + store + "\",\"DisplayName\":\"Renamed Group " + UUID.randomUUID() + "\"}")
                .statusCode(200).extract().path("GroupId");
        json("AWSIdentityStore.UpdateGroup",
                "{\"IdentityStoreId\":\"" + store + "\",\"GroupId\":\"" + group
                        + "\",\"Operations\":[{\"AttributePath\":\"displayName\",\"AttributeValue\":\"" + taken + "\"}]}")
                .statusCode(400)
                .body("__type", equalTo("ConflictException"))
                .body("message", equalTo("Duplicate GroupDisplayName"))
                .body("Reason", equalTo("UNIQUENESS_CONSTRAINT_VIOLATION"))
                .body(not(containsString(taken)));
    }

    @Test
    void duplicateMembershipConflictsWithAwsMessage() {
        String store = "d-6666666666";
        String user = json("AWSIdentityStore.CreateUser",
                "{\"IdentityStoreId\":\"" + store + "\",\"UserName\":\"member-" + UUID.randomUUID()
                        + "@example.com\"}")
                .statusCode(200).extract().path("UserId");
        String group = json("AWSIdentityStore.CreateGroup",
                "{\"IdentityStoreId\":\"" + store + "\",\"DisplayName\":\"Members " + UUID.randomUUID() + "\"}")
                .statusCode(200).extract().path("GroupId");
        String body = "{\"IdentityStoreId\":\"" + store + "\",\"GroupId\":\"" + group
                + "\",\"MemberId\":{\"UserId\":\"" + user + "\"}}";
        json("AWSIdentityStore.CreateGroupMembership", body).statusCode(200);

        json("AWSIdentityStore.CreateGroupMembership", body)
                .statusCode(400)
                .body("__type", equalTo("ConflictException"))
                .body("message", equalTo("Member and Group relationship already exists"))
                .body("Reason", equalTo("UNIQUENESS_CONSTRAINT_VIOLATION"));
    }

    @Test
    void updatesRejectImmutableAndResourceSpecificAttributePaths() {
        String store = "d-2222222222";
        String user = json("AWSIdentityStore.CreateUser",
                "{\"IdentityStoreId\":\"" + store + "\",\"UserName\":\"immutable@example.com\"}")
                .statusCode(200).extract().path("UserId");
        String group = json("AWSIdentityStore.CreateGroup",
                "{\"IdentityStoreId\":\"" + store + "\",\"DisplayName\":\"ImmutableGroup\"}")
                .statusCode(200).extract().path("GroupId");

        json("AWSIdentityStore.UpdateUser",
                "{\"IdentityStoreId\":\"" + store + "\",\"UserId\":\"" + user
                        + "\",\"Operations\":[{\"AttributePath\":\"UserId\",\"AttributeValue\":\"forbidden\"}]}")
                .statusCode(400).body("__type", equalTo("ValidationException"));
        json("AWSIdentityStore.UpdateGroup",
                "{\"IdentityStoreId\":\"" + store + "\",\"GroupId\":\"" + group
                        + "\",\"Operations\":[{\"AttributePath\":\"aws:identitystore:enterprise.department\","
                        + "\"AttributeValue\":\"forbidden\"}]}")
                .statusCode(400).body("__type", equalTo("ValidationException"));

        json("AWSIdentityStore.DescribeUser",
                "{\"IdentityStoreId\":\"" + store + "\",\"UserId\":\"" + user + "\"}")
                .statusCode(200)
                .body("UserId", equalTo(user))
                .body("UserName", equalTo("immutable@example.com"));
    }

    @Test
    void missingUserAnswersAwsNotFoundMessages() {
        String store = "d-7777777777";
        String userName = "gone-" + UUID.randomUUID() + "@example.com";
        String user = json("AWSIdentityStore.CreateUser",
                "{\"IdentityStoreId\":\"" + store + "\",\"UserName\":\"" + userName + "\"}")
                .statusCode(200).extract().path("UserId");
        String group = json("AWSIdentityStore.CreateGroup",
                "{\"IdentityStoreId\":\"" + store + "\",\"DisplayName\":\"Kept " + UUID.randomUUID() + "\"}")
                .statusCode(200).extract().path("GroupId");
        json("AWSIdentityStore.DeleteUser", "{\"IdentityStoreId\":\"" + store + "\",\"UserId\":\"" + user + "\"}")
                .statusCode(200);

        json("AWSIdentityStore.DescribeUser", "{\"IdentityStoreId\":\"" + store + "\",\"UserId\":\"" + user + "\"}")
                .statusCode(400)
                .body("__type", equalTo("ResourceNotFoundException"))
                .body("message", equalTo("User not found"))
                .body("ResourceType", equalTo("USER"))
                .body("ResourceId", nullValue());
        json("AWSIdentityStore.UpdateUser",
                "{\"IdentityStoreId\":\"" + store + "\",\"UserId\":\"" + user
                        + "\",\"Operations\":[{\"AttributePath\":\"displayName\",\"AttributeValue\":\"Back\"}]}")
                .statusCode(400)
                .body("__type", equalTo("ResourceNotFoundException"))
                .body("message", equalTo("User not found"));
        json("AWSIdentityStore.GetUserId",
                "{\"IdentityStoreId\":\"" + store + "\",\"AlternateIdentifier\":{\"UniqueAttribute\":"
                        + "{\"AttributePath\":\"userName\",\"AttributeValue\":\"" + userName + "\"}}}")
                .statusCode(400)
                .body("__type", equalTo("ResourceNotFoundException"))
                .body("message", equalTo("USER not found."));
        json("AWSIdentityStore.CreateGroupMembership",
                "{\"IdentityStoreId\":\"" + store + "\",\"GroupId\":\"" + group
                        + "\",\"MemberId\":{\"UserId\":\"" + user + "\"}}")
                .statusCode(400)
                .body("__type", equalTo("ResourceNotFoundException"))
                .body("message", equalTo("User with provided member ID not found"));
    }

    @Test
    void missingGroupAnswersAwsNotFoundMessages() {
        String store = "d-8888888888";
        String displayName = "Gone " + UUID.randomUUID();
        String group = json("AWSIdentityStore.CreateGroup",
                "{\"IdentityStoreId\":\"" + store + "\",\"DisplayName\":\"" + displayName + "\"}")
                .statusCode(200).extract().path("GroupId");
        json("AWSIdentityStore.DeleteGroup", "{\"IdentityStoreId\":\"" + store + "\",\"GroupId\":\"" + group + "\"}")
                .statusCode(200);

        json("AWSIdentityStore.DescribeGroup", "{\"IdentityStoreId\":\"" + store + "\",\"GroupId\":\"" + group + "\"}")
                .statusCode(400)
                .body("__type", equalTo("ResourceNotFoundException"))
                .body("message", equalTo("Group not found"))
                .body("ResourceType", equalTo("GROUP"))
                .body("ResourceId", nullValue());
        json("AWSIdentityStore.UpdateGroup",
                "{\"IdentityStoreId\":\"" + store + "\",\"GroupId\":\"" + group
                        + "\",\"Operations\":[{\"AttributePath\":\"description\",\"AttributeValue\":\"Back\"}]}")
                .statusCode(400)
                .body("__type", equalTo("ResourceNotFoundException"))
                .body("message", equalTo("Group not found"));
        json("AWSIdentityStore.GetGroupId",
                "{\"IdentityStoreId\":\"" + store + "\",\"AlternateIdentifier\":{\"UniqueAttribute\":"
                        + "{\"AttributePath\":\"displayName\",\"AttributeValue\":\"" + displayName + "\"}}}")
                .statusCode(400)
                .body("__type", equalTo("ResourceNotFoundException"))
                .body("message", equalTo("GROUP not found."));
    }

    @Test
    void missingMembershipAnswersAwsNotFoundMessage() {
        String store = "d-9999999999";
        String user = json("AWSIdentityStore.CreateUser",
                "{\"IdentityStoreId\":\"" + store + "\",\"UserName\":\"member-" + UUID.randomUUID()
                        + "@example.com\"}")
                .statusCode(200).extract().path("UserId");
        String group = json("AWSIdentityStore.CreateGroup",
                "{\"IdentityStoreId\":\"" + store + "\",\"DisplayName\":\"Members " + UUID.randomUUID() + "\"}")
                .statusCode(200).extract().path("GroupId");
        String membership = json("AWSIdentityStore.CreateGroupMembership",
                "{\"IdentityStoreId\":\"" + store + "\",\"GroupId\":\"" + group
                        + "\",\"MemberId\":{\"UserId\":\"" + user + "\"}}")
                .statusCode(200).extract().path("MembershipId");
        json("AWSIdentityStore.DeleteGroupMembership",
                "{\"IdentityStoreId\":\"" + store + "\",\"MembershipId\":\"" + membership + "\"}")
                .statusCode(200);

        json("AWSIdentityStore.DescribeGroupMembership",
                "{\"IdentityStoreId\":\"" + store + "\",\"MembershipId\":\"" + membership + "\"}")
                .statusCode(400)
                .body("__type", equalTo("ResourceNotFoundException"))
                .body("message", equalTo("Group membership not found for given pool and membershipId."))
                .body("ResourceType", equalTo("GROUP_MEMBERSHIP"))
                .body("ResourceId", nullValue());
    }

    @Test
    void deletingAnAlreadyDeletedResourceSucceedsAndKeepsItGone() {
        String store = "d-6666666666";
        String user = json("AWSIdentityStore.CreateUser",
                "{\"IdentityStoreId\":\"" + store + "\",\"UserName\":\"twice-" + UUID.randomUUID()
                        + "@example.com\"}")
                .statusCode(200).extract().path("UserId");
        String group = json("AWSIdentityStore.CreateGroup",
                "{\"IdentityStoreId\":\"" + store + "\",\"DisplayName\":\"Twice " + UUID.randomUUID() + "\"}")
                .statusCode(200).extract().path("GroupId");
        String membership = json("AWSIdentityStore.CreateGroupMembership",
                "{\"IdentityStoreId\":\"" + store + "\",\"GroupId\":\"" + group
                        + "\",\"MemberId\":{\"UserId\":\"" + user + "\"}}")
                .statusCode(200).extract().path("MembershipId");
        String userBody = "{\"IdentityStoreId\":\"" + store + "\",\"UserId\":\"" + user + "\"}";
        String groupBody = "{\"IdentityStoreId\":\"" + store + "\",\"GroupId\":\"" + group + "\"}";
        String membershipBody = "{\"IdentityStoreId\":\"" + store + "\",\"MembershipId\":\"" + membership + "\"}";

        for (int attempt = 0; attempt < 2; attempt++) {
            json("AWSIdentityStore.DeleteGroupMembership", membershipBody).statusCode(200).body(equalTo("{}"));
            json("AWSIdentityStore.DeleteUser", userBody).statusCode(200).body(equalTo("{}"));
            json("AWSIdentityStore.DeleteGroup", groupBody).statusCode(200).body(equalTo("{}"));
        }

        json("AWSIdentityStore.DescribeGroupMembership", membershipBody)
                .statusCode(400).body("__type", equalTo("ResourceNotFoundException"));
        json("AWSIdentityStore.DescribeUser", userBody)
                .statusCode(400).body("__type", equalTo("ResourceNotFoundException"));
        json("AWSIdentityStore.DescribeGroup", groupBody)
                .statusCode(400).body("__type", equalTo("ResourceNotFoundException"));
    }

    /**
     * The default account's IAM Identity Center instance holds its identity store, which an account outside that
     * account's organization cannot see, and a store no instance holds stays usable by any account. The refused
     * requests leave that account with no instance of its own.
     */
    @Test
    void anotherAccountCannotSeeTheDefaultAccountsIdentityStore() {
        String outsiderAccount = "210987654321";
        String outsider = "AWS4-HMAC-SHA256 Credential=" + outsiderAccount
                + "/20260904/us-east-1/identitystore/aws4_request";
        String owned = "d-9067f2a3c1";
        String userId = json("AWSIdentityStore.CreateUser",
                "{\"IdentityStoreId\":\"" + owned + "\",\"UserName\":\"owner-only-" + UUID.randomUUID()
                        + "@example.com\",\"DisplayName\":\"Owner Only\"}")
                .statusCode(200).extract().path("UserId");
        try {
            json(outsider, "AWSIdentityStore.DescribeUser",
                    "{\"IdentityStoreId\":\"" + owned + "\",\"UserId\":\"" + userId + "\"}")
                    .statusCode(400)
                    .body("__type", equalTo("ResourceNotFoundException"))
                    .body("ResourceType", equalTo("IDENTITY_STORE"));
            json(outsider, "AWSIdentityStore.ListUsers", "{\"IdentityStoreId\":\"" + owned + "\"}")
                    .statusCode(400).body("__type", equalTo("ResourceNotFoundException"));
            json(outsider, "AWSIdentityStore.CreateUser",
                    "{\"IdentityStoreId\":\"" + owned + "\",\"UserName\":\"intruder-" + UUID.randomUUID()
                            + "@example.com\",\"DisplayName\":\"Intruder\"}")
                    .statusCode(400).body("__type", equalTo("ResourceNotFoundException"));
            json(outsider, "AWSIdentityStore.ListUsers", "{\"IdentityStoreId\":\"" + STORE + "\"}")
                    .statusCode(200);
            given()
                    .contentType(TYPE)
                    .header("Authorization", "AWS4-HMAC-SHA256 Credential=" + outsiderAccount
                            + "/20260904/us-east-1/sso/aws4_request")
                    .header("X-Amz-Target", "SWBExternalService.ListInstances")
                    .body("{}")
                    .post("/")
                    .then()
                    .statusCode(200)
                    .body("Instances", hasSize(0));
        } finally {
            json("AWSIdentityStore.DeleteUser",
                    "{\"IdentityStoreId\":\"" + owned + "\",\"UserId\":\"" + userId + "\"}");
        }
    }

    private static ValidatableResponse json(String target, String body) {
        return json(AUTH, target, body);
    }

    private static ValidatableResponse json(String auth, String target, String body) {
        return given()
                .contentType(TYPE)
                .header("Authorization", auth)
                .header("X-Amz-Target", target)
                .body(body)
                .post("/")
                .then();
    }
}
