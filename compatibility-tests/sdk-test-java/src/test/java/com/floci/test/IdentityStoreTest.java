package com.floci.test;

import org.junit.jupiter.api.Test;
import software.amazon.awssdk.core.document.Document;
import software.amazon.awssdk.services.identitystore.IdentitystoreClient;
import software.amazon.awssdk.services.identitystore.model.AlternateIdentifier;
import software.amazon.awssdk.services.identitystore.model.AttributeOperation;
import software.amazon.awssdk.services.identitystore.model.ConflictException;
import software.amazon.awssdk.services.identitystore.model.ConflictExceptionReason;
import software.amazon.awssdk.services.identitystore.model.CreateGroupMembershipRequest;
import software.amazon.awssdk.services.identitystore.model.CreateGroupMembershipResponse;
import software.amazon.awssdk.services.identitystore.model.CreateGroupRequest;
import software.amazon.awssdk.services.identitystore.model.CreateGroupResponse;
import software.amazon.awssdk.services.identitystore.model.CreateUserRequest;
import software.amazon.awssdk.services.identitystore.model.CreateUserResponse;
import software.amazon.awssdk.services.identitystore.model.DeleteGroupMembershipRequest;
import software.amazon.awssdk.services.identitystore.model.DeleteGroupRequest;
import software.amazon.awssdk.services.identitystore.model.DeleteUserRequest;
import software.amazon.awssdk.services.identitystore.model.DescribeGroupMembershipRequest;
import software.amazon.awssdk.services.identitystore.model.DescribeGroupMembershipResponse;
import software.amazon.awssdk.services.identitystore.model.DescribeGroupRequest;
import software.amazon.awssdk.services.identitystore.model.DescribeGroupResponse;
import software.amazon.awssdk.services.identitystore.model.DescribeUserRequest;
import software.amazon.awssdk.services.identitystore.model.DescribeUserResponse;
import software.amazon.awssdk.services.identitystore.model.Email;
import software.amazon.awssdk.services.identitystore.model.Filter;
import software.amazon.awssdk.services.identitystore.model.GetGroupIdRequest;
import software.amazon.awssdk.services.identitystore.model.GetGroupMembershipIdRequest;
import software.amazon.awssdk.services.identitystore.model.GetUserIdRequest;
import software.amazon.awssdk.services.identitystore.model.IsMemberInGroupsRequest;
import software.amazon.awssdk.services.identitystore.model.ListGroupMembershipsForMemberRequest;
import software.amazon.awssdk.services.identitystore.model.ListGroupMembershipsRequest;
import software.amazon.awssdk.services.identitystore.model.ListGroupsRequest;
import software.amazon.awssdk.services.identitystore.model.ListUsersRequest;
import software.amazon.awssdk.services.identitystore.model.MemberId;
import software.amazon.awssdk.services.identitystore.model.ResourceNotFoundException;
import software.amazon.awssdk.services.identitystore.model.ResourceType;
import software.amazon.awssdk.services.identitystore.model.UniqueAttribute;
import software.amazon.awssdk.services.identitystore.model.UpdateGroupRequest;
import software.amazon.awssdk.services.identitystore.model.UpdateUserRequest;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IdentityStoreTest {
    private static final String STORE = "d-1234567890";

    @Test
    void completeIdentityStoreApiUsesAwsSdk() {
        try (IdentitystoreClient client = TestFixtures.identityStoreClient()) {
            CreateGroupResponse group = client.createGroup(CreateGroupRequest.builder()
                    .identityStoreId(STORE)
                    .displayName("PlatformAdmins")
                    .description("Platform administrators")
                    .build());
            assertTrue(group.groupId().startsWith("1234567890-"));
            assertEquals(STORE, group.identityStoreId());

            CreateUserResponse user = client.createUser(CreateUserRequest.builder()
                    .identityStoreId(STORE)
                    .userName("identitystore-sdk@example.com")
                    .displayName("Identity Store SDK")
                    .emails(Email.builder().value("identitystore-sdk@example.com").primary(true).build())
                    .build());
            assertTrue(user.userId().startsWith("1234567890-"));
            assertEquals(STORE, user.identityStoreId());

            DescribeGroupResponse describedGroup = client.describeGroup(DescribeGroupRequest.builder()
                    .identityStoreId(STORE).groupId(group.groupId()).build());
            assertEquals("PlatformAdmins", describedGroup.displayName());
            assertNotNull(describedGroup.createdAt());

            DescribeUserResponse describedUser = client.describeUser(DescribeUserRequest.builder()
                    .identityStoreId(STORE).userId(user.userId()).build());
            assertEquals("identitystore-sdk@example.com", describedUser.userName());
            assertEquals("identitystore-sdk@example.com", describedUser.emails().get(0).value());
            assertNotNull(describedUser.createdAt());

            assertEquals(group.groupId(), client.getGroupId(GetGroupIdRequest.builder()
                    .identityStoreId(STORE)
                    .alternateIdentifier(AlternateIdentifier.fromUniqueAttribute(UniqueAttribute.builder()
                            .attributePath("displayName").attributeValue(Document.fromString("PlatformAdmins")).build()))
                    .build()).groupId());
            assertEquals(user.userId(), client.getUserId(GetUserIdRequest.builder()
                    .identityStoreId(STORE)
                    .alternateIdentifier(AlternateIdentifier.fromUniqueAttribute(UniqueAttribute.builder()
                            .attributePath("userName").attributeValue(Document.fromString("identitystore-sdk@example.com")).build()))
                    .build()).userId());

            assertEquals(1, client.listGroups(ListGroupsRequest.builder()
                    .identityStoreId(STORE)
                    .filters(Filter.builder().attributePath("DisplayName").attributeValue("PlatformAdmins").build())
                    .maxResults(1)
                    .build()).groups().size());
            assertEquals(1, client.listUsers(ListUsersRequest.builder()
                    .identityStoreId(STORE)
                    .filters(Filter.builder().attributePath("UserName").attributeValue("identitystore-sdk@example.com").build())
                    .maxResults(1)
                    .build()).users().size());

            client.updateGroup(UpdateGroupRequest.builder()
                    .identityStoreId(STORE)
                    .groupId(group.groupId())
                    .operations(AttributeOperation.builder()
                            .attributePath("description")
                            .attributeValue(Document.fromString("Updated platform administrators"))
                            .build())
                    .build());
            assertEquals("Updated platform administrators", client.describeGroup(DescribeGroupRequest.builder()
                    .identityStoreId(STORE).groupId(group.groupId()).build()).description());

            client.updateUser(UpdateUserRequest.builder()
                    .identityStoreId(STORE)
                    .userId(user.userId())
                    .operations(AttributeOperation.builder()
                            .attributePath("displayName")
                            .attributeValue(Document.fromString("Updated Identity Store SDK"))
                            .build())
                    .build());
            assertEquals("Updated Identity Store SDK", client.describeUser(DescribeUserRequest.builder()
                    .identityStoreId(STORE).userId(user.userId()).build()).displayName());

            MemberId member = MemberId.builder().userId(user.userId()).build();
            assertFalse(client.isMemberInGroups(IsMemberInGroupsRequest.builder()
                    .identityStoreId(STORE).memberId(member).groupIds(group.groupId()).build())
                    .results().get(0).membershipExists());

            CreateGroupMembershipResponse membership = client.createGroupMembership(CreateGroupMembershipRequest.builder()
                    .identityStoreId(STORE).groupId(group.groupId()).memberId(member).build());
            assertTrue(membership.membershipId().startsWith("1234567890-"));

            assertTrue(client.isMemberInGroups(IsMemberInGroupsRequest.builder()
                    .identityStoreId(STORE).memberId(member).groupIds(group.groupId()).build())
                    .results().get(0).membershipExists());

            DescribeGroupMembershipResponse describedMembership = client.describeGroupMembership(DescribeGroupMembershipRequest.builder()
                    .identityStoreId(STORE).membershipId(membership.membershipId()).build());
            assertEquals(group.groupId(), describedMembership.groupId());
            assertEquals(user.userId(), describedMembership.memberId().userId());
            assertNotNull(describedMembership.createdAt());

            assertEquals(membership.membershipId(), client.getGroupMembershipId(GetGroupMembershipIdRequest.builder()
                    .identityStoreId(STORE).groupId(group.groupId()).memberId(member).build()).membershipId());
            assertEquals(1, client.listGroupMemberships(ListGroupMembershipsRequest.builder()
                    .identityStoreId(STORE).groupId(group.groupId()).maxResults(1).build()).groupMemberships().size());
            assertEquals(1, client.listGroupMembershipsForMember(ListGroupMembershipsForMemberRequest.builder()
                    .identityStoreId(STORE).memberId(member).maxResults(1).build()).groupMemberships().size());

            client.deleteGroupMembership(DeleteGroupMembershipRequest.builder()
                    .identityStoreId(STORE).membershipId(membership.membershipId()).build());
            assertFalse(client.isMemberInGroups(IsMemberInGroupsRequest.builder()
                    .identityStoreId(STORE).memberId(member).groupIds(group.groupId()).build())
                    .results().get(0).membershipExists());

            client.deleteUser(DeleteUserRequest.builder().identityStoreId(STORE).userId(user.userId()).build());
            client.deleteGroup(DeleteGroupRequest.builder().identityStoreId(STORE).groupId(group.groupId()).build());

            assertTrue(client.listUsers(ListUsersRequest.builder().identityStoreId(STORE).build()).users().isEmpty());
            assertTrue(client.listGroups(ListGroupsRequest.builder().identityStoreId(STORE).build()).groups().isEmpty());
        }
    }

    @Test
    void conflictsNameNeitherTheUserNorTheGroup() {
        String store = "d-5555555555";
        String userName = "conflict-" + UUID.randomUUID() + "@example.com";
        String displayName = "Conflict Group " + UUID.randomUUID();
        try (IdentitystoreClient client = TestFixtures.identityStoreClient()) {
            String user = client.createUser(CreateUserRequest.builder()
                    .identityStoreId(store).userName(userName).displayName("Conflict User").build()).userId();
            String otherUser = client.createUser(CreateUserRequest.builder()
                    .identityStoreId(store).userName("other-" + userName).displayName("Other User").build()).userId();
            String group = client.createGroup(CreateGroupRequest.builder()
                    .identityStoreId(store).displayName(displayName).build()).groupId();
            String otherGroup = client.createGroup(CreateGroupRequest.builder()
                    .identityStoreId(store).displayName("Other " + displayName).build()).groupId();
            try {
                assertUniquenessConflict("Duplicate UserName", userName, assertThrows(ConflictException.class,
                        () -> client.createUser(CreateUserRequest.builder()
                                .identityStoreId(store).userName(userName).displayName("Second").build())));
                assertUniquenessConflict("Duplicate UserName", userName, assertThrows(ConflictException.class,
                        () -> client.updateUser(UpdateUserRequest.builder()
                                .identityStoreId(store).userId(otherUser)
                                .operations(AttributeOperation.builder()
                                        .attributePath("userName").attributeValue(Document.fromString(userName)).build())
                                .build())));
                assertUniquenessConflict("Duplicate GroupDisplayName", displayName, assertThrows(ConflictException.class,
                        () -> client.createGroup(CreateGroupRequest.builder()
                                .identityStoreId(store).displayName(displayName).build())));
                assertUniquenessConflict("Duplicate GroupDisplayName", displayName, assertThrows(ConflictException.class,
                        () -> client.updateGroup(UpdateGroupRequest.builder()
                                .identityStoreId(store).groupId(otherGroup)
                                .operations(AttributeOperation.builder()
                                        .attributePath("displayName").attributeValue(Document.fromString(displayName))
                                        .build())
                                .build())));

                MemberId member = MemberId.builder().userId(user).build();
                String membership = client.createGroupMembership(CreateGroupMembershipRequest.builder()
                        .identityStoreId(store).groupId(group).memberId(member).build()).membershipId();
                ConflictException duplicateMembership = assertThrows(ConflictException.class,
                        () -> client.createGroupMembership(CreateGroupMembershipRequest.builder()
                                .identityStoreId(store).groupId(group).memberId(member).build()));
                client.deleteGroupMembership(DeleteGroupMembershipRequest.builder()
                        .identityStoreId(store).membershipId(membership).build());
                assertUniquenessConflict("Member and Group relationship already exists", userName,
                        duplicateMembership);
            } finally {
                client.deleteUser(DeleteUserRequest.builder().identityStoreId(store).userId(user).build());
                client.deleteUser(DeleteUserRequest.builder().identityStoreId(store).userId(otherUser).build());
                client.deleteGroup(DeleteGroupRequest.builder().identityStoreId(store).groupId(group).build());
                client.deleteGroup(DeleteGroupRequest.builder().identityStoreId(store).groupId(otherGroup).build());
            }
        }
    }

    @Test
    void notFoundAnswersIamIdentityCenterMessages() {
        String store = "d-5656565656";
        String userName = "gone-" + UUID.randomUUID() + "@example.com";
        String displayName = "Gone Group " + UUID.randomUUID();
        try (IdentitystoreClient client = TestFixtures.identityStoreClient()) {
            String user = client.createUser(CreateUserRequest.builder()
                    .identityStoreId(store).userName(userName).displayName("Gone User").build()).userId();
            String group = client.createGroup(CreateGroupRequest.builder()
                    .identityStoreId(store).displayName(displayName).build()).groupId();
            String membership = client.createGroupMembership(CreateGroupMembershipRequest.builder()
                    .identityStoreId(store).groupId(group).memberId(MemberId.builder().userId(user).build())
                    .build()).membershipId();
            client.deleteGroupMembership(DeleteGroupMembershipRequest.builder()
                    .identityStoreId(store).membershipId(membership).build());
            client.deleteUser(DeleteUserRequest.builder().identityStoreId(store).userId(user).build());

            assertNotFound("User with provided member ID not found", assertThrows(
                    ResourceNotFoundException.class,
                    () -> client.createGroupMembership(CreateGroupMembershipRequest.builder()
                            .identityStoreId(store).groupId(group).memberId(MemberId.builder().userId(user).build())
                            .build())));
            client.deleteGroup(DeleteGroupRequest.builder().identityStoreId(store).groupId(group).build());

            assertNotFound("User not found", ResourceType.USER, assertThrows(ResourceNotFoundException.class,
                    () -> client.describeUser(DescribeUserRequest.builder()
                            .identityStoreId(store).userId(user).build())));
            assertNotFound("User not found", assertThrows(ResourceNotFoundException.class,
                    () -> client.updateUser(UpdateUserRequest.builder()
                            .identityStoreId(store).userId(user)
                            .operations(AttributeOperation.builder()
                                    .attributePath("displayName").attributeValue(Document.fromString("Back")).build())
                            .build())));
            assertNotFound("USER not found.", assertThrows(ResourceNotFoundException.class,
                    () -> client.getUserId(GetUserIdRequest.builder()
                            .identityStoreId(store)
                            .alternateIdentifier(AlternateIdentifier.builder()
                                    .uniqueAttribute(UniqueAttribute.builder()
                                            .attributePath("userName").attributeValue(Document.fromString(userName))
                                            .build())
                                    .build())
                            .build())));
            assertNotFound("Group not found", ResourceType.GROUP, assertThrows(ResourceNotFoundException.class,
                    () -> client.describeGroup(DescribeGroupRequest.builder()
                            .identityStoreId(store).groupId(group).build())));
            assertNotFound("Group not found", assertThrows(ResourceNotFoundException.class,
                    () -> client.updateGroup(UpdateGroupRequest.builder()
                            .identityStoreId(store).groupId(group)
                            .operations(AttributeOperation.builder()
                                    .attributePath("description").attributeValue(Document.fromString("Back")).build())
                            .build())));
            assertNotFound("GROUP not found.", assertThrows(ResourceNotFoundException.class,
                    () -> client.getGroupId(GetGroupIdRequest.builder()
                            .identityStoreId(store)
                            .alternateIdentifier(AlternateIdentifier.builder()
                                    .uniqueAttribute(UniqueAttribute.builder()
                                            .attributePath("displayName")
                                            .attributeValue(Document.fromString(displayName))
                                            .build())
                                    .build())
                            .build())));
            assertNotFound("Group membership not found for given pool and membershipId.",
                    ResourceType.GROUP_MEMBERSHIP, assertThrows(ResourceNotFoundException.class,
                            () -> client.describeGroupMembership(DescribeGroupMembershipRequest.builder()
                                    .identityStoreId(store).membershipId(membership).build())));
        }
    }

    @Test
    void deletingAnAlreadyDeletedResourceSucceeds() {
        String store = "d-5757575757";
        try (IdentitystoreClient client = TestFixtures.identityStoreClient()) {
            String user = client.createUser(CreateUserRequest.builder()
                    .identityStoreId(store).userName("twice-" + UUID.randomUUID() + "@example.com")
                    .displayName("Twice").build()).userId();
            String group = client.createGroup(CreateGroupRequest.builder()
                    .identityStoreId(store).displayName("Twice " + UUID.randomUUID()).build()).groupId();
            String membership = client.createGroupMembership(CreateGroupMembershipRequest.builder()
                    .identityStoreId(store).groupId(group).memberId(MemberId.builder().userId(user).build())
                    .build()).membershipId();

            for (int attempt = 0; attempt < 2; attempt++) {
                client.deleteGroupMembership(DeleteGroupMembershipRequest.builder()
                        .identityStoreId(store).membershipId(membership).build());
                client.deleteUser(DeleteUserRequest.builder().identityStoreId(store).userId(user).build());
                client.deleteGroup(DeleteGroupRequest.builder().identityStoreId(store).groupId(group).build());
            }

            assertThrows(ResourceNotFoundException.class,
                    () -> client.describeGroupMembership(DescribeGroupMembershipRequest.builder()
                            .identityStoreId(store).membershipId(membership).build()));
            assertThrows(ResourceNotFoundException.class,
                    () -> client.describeUser(DescribeUserRequest.builder().identityStoreId(store).userId(user).build()));
            assertThrows(ResourceNotFoundException.class,
                    () -> client.describeGroup(DescribeGroupRequest.builder()
                            .identityStoreId(store).groupId(group).build()));
        }
    }

    private static void assertNotFound(String message, ResourceType type, ResourceNotFoundException notFound) {
        assertNotFound(message, notFound);
        assertEquals(type, notFound.resourceType());
        assertNull(notFound.resourceId());
    }

    private static void assertNotFound(String message, ResourceNotFoundException notFound) {
        assertEquals(400, notFound.statusCode());
        assertEquals(message, notFound.awsErrorDetails().errorMessage());
    }

    private static void assertUniquenessConflict(String message, String name, ConflictException conflict) {
        assertEquals(400, conflict.statusCode());
        assertEquals(message, conflict.awsErrorDetails().errorMessage());
        assertEquals(ConflictExceptionReason.UNIQUENESS_CONSTRAINT_VIOLATION, conflict.reason());
        assertFalse(conflict.getMessage().contains(name), conflict.getMessage());
    }
}
