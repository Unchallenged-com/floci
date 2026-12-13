package io.floci.aws.services.ec2;

import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.RequestScopes;
import io.floci.aws.services.iam.IamService;
import io.floci.aws.services.iam.model.AccessKey;
import io.floci.aws.services.organizations.OrganizationsService;
import io.floci.aws.services.organizations.model.Organization;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.SignedIamEnforcementProfile;
import io.floci.aws.testing.SignedIamUsers;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ec2.Ec2Client;
import software.amazon.awssdk.services.ec2.model.DescribeImageAttributeResponse;
import software.amazon.awssdk.services.ec2.model.Ec2Exception;
import software.amazon.awssdk.services.ec2.model.Image;
import software.amazon.awssdk.services.ec2.model.ImageAttributeName;
import software.amazon.awssdk.services.ec2.model.LaunchPermission;
import software.amazon.awssdk.services.ec2.model.OperationType;
import software.amazon.awssdk.services.ec2.model.PermissionGroup;
import software.amazon.awssdk.services.ec2.model.Tag;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * An AMI's attributes, through the SDK: ModifyImageAttribute adds and removes accounts, the {@code all}
 * group, organizations and organizational units in its {@code launchPermission}, in both request forms,
 * and changes its description; DescribeImageAttribute answers them, ResetImageAttribute clears the launch
 * permissions, the accounts an AMI is shared with see it in DescribeImages ({@code ExecutableBy}), and IAM
 * authorizes each call on the AMI's ARN.
 */
@QuarkusTest
@TestProfile(SignedIamEnforcementProfile.class)
class Ec2ImageAttributeIntegrationTest {

    private static final String OWNER = "000000000000";
    private static final String SHARED_WITH = "111122223333";
    private static final String OTHER = "444455556666";
    /** The management account of the organization the organization and OU cases build, unused elsewhere. */
    private static final String MANAGEMENT = "626262626262";

    @TestHTTPResource("/")
    URI endpoint;

    @Inject
    IamService iam;

    @Inject
    OrganizationsService organizations;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void theStructureFormAddsAndRemovesAccountsGroupsOrganizationsAndUnits() {
        try (Ec2Client owner = admin()) {
            String imageId = image(owner);
            String organizationArn = "arn:aws:organizations::" + MANAGEMENT + ":organization/o-abcde12345";
            String unitArn = "arn:aws:organizations::" + MANAGEMENT + ":ou/o-abcde12345/ou-ab12-cdef3456";
            owner.modifyImageAttribute(r -> r.imageId(imageId).launchPermission(p -> p.add(
                    LaunchPermission.builder().userId(SHARED_WITH).build(),
                    LaunchPermission.builder().group(PermissionGroup.ALL).build(),
                    LaunchPermission.builder().organizationArn(organizationArn).build(),
                    LaunchPermission.builder().organizationalUnitArn(unitArn).build())));
            List<LaunchPermission> shared = permissions(owner, imageId);
            assertEquals(4, shared.size());
            assertTrue(shared.stream().anyMatch(p -> SHARED_WITH.equals(p.userId())));
            assertTrue(shared.stream().anyMatch(p -> p.group() == PermissionGroup.ALL));
            assertTrue(shared.stream().anyMatch(p -> organizationArn.equals(p.organizationArn())));
            assertTrue(shared.stream().anyMatch(p -> unitArn.equals(p.organizationalUnitArn())));
            assertTrue(owner.describeImages(r -> r.imageIds(imageId)).images().getFirst().publicLaunchPermissions());

            owner.modifyImageAttribute(r -> r.imageId(imageId).launchPermission(p -> p.remove(
                    LaunchPermission.builder().group(PermissionGroup.ALL).build(),
                    LaunchPermission.builder().organizationArn(organizationArn).build(),
                    LaunchPermission.builder().organizationalUnitArn(unitArn).build())));
            assertEquals(List.of(SHARED_WITH), permissions(owner, imageId).stream()
                    .map(LaunchPermission::userId).toList());
            assertFalse(owner.describeImages(r -> r.imageIds(imageId)).images().getFirst().publicLaunchPermissions());
        }
    }

    @Test
    void theLegacyFormAddsAndRemovesWithItsOperationType() {
        try (Ec2Client owner = admin()) {
            String imageId = image(owner);
            String organizationArn = "arn:aws:organizations::" + MANAGEMENT + ":organization/o-abcde12345";
            String unitArn = "arn:aws:organizations::" + MANAGEMENT + ":ou/o-abcde12345/ou-ab12-cdef3456";
            owner.modifyImageAttribute(r -> r.imageId(imageId).attribute("launchPermission")
                    .operationType(OperationType.ADD).userIds(SHARED_WITH, OTHER).userGroups("all")
                    .organizationArns(organizationArn).organizationalUnitArns(unitArn));
            assertEquals(5, permissions(owner, imageId).size());

            owner.modifyImageAttribute(r -> r.imageId(imageId).attribute("launchPermission")
                    .operationType(OperationType.REMOVE).userIds(OTHER).userGroups("all")
                    .organizationArns(organizationArn).organizationalUnitArns(unitArn));
            assertEquals(List.of(SHARED_WITH), permissions(owner, imageId).stream()
                    .map(LaunchPermission::userId).toList());
        }
    }

    @Test
    void anOperationTypeOtherThanAddOrRemoveAndAGroupOtherThanAllAreRefused() {
        try (Ec2Client owner = admin()) {
            String imageId = image(owner);
            Ec2Exception missing = assertThrows(Ec2Exception.class, () -> owner.modifyImageAttribute(r -> r
                    .imageId(imageId).attribute("launchPermission").userIds(SHARED_WITH)));
            assertEquals("MissingParameter", missing.awsErrorDetails().errorCode());
            Ec2Exception group = assertThrows(Ec2Exception.class, () -> owner.modifyImageAttribute(r -> r
                    .imageId(imageId).attribute("launchPermission").operationType(OperationType.ADD)
                    .userGroups("everyone")));
            assertEquals("InvalidParameterValue", group.awsErrorDetails().errorCode());
            assertTrue(permissions(owner, imageId).isEmpty());
        }
    }

    @Test
    void resetMakesTheImagePrivateAgain() {
        try (Ec2Client owner = admin()) {
            String imageId = image(owner);
            owner.modifyImageAttribute(r -> r.imageId(imageId).attribute("launchPermission")
                    .operationType(OperationType.ADD).userGroups("all").userIds(SHARED_WITH));
            owner.resetImageAttribute(r -> r.imageId(imageId).attribute("launchPermission"));
            assertTrue(permissions(owner, imageId).isEmpty());
            assertFalse(owner.describeImages(r -> r.imageIds(imageId)).images().getFirst().publicLaunchPermissions());

            Ec2Exception description = assertThrows(Ec2Exception.class, () -> owner.resetImageAttribute(r -> r
                    .imageId(imageId).attribute("description")));
            assertEquals("InvalidParameterValue", description.awsErrorDetails().errorCode());
        }
    }

    @Test
    void theDescriptionChangesInEitherFormAndTheAttributesFlociDoesNotKeepAreEmpty() {
        try (Ec2Client owner = admin()) {
            String imageId = image(owner);
            owner.modifyImageAttribute(r -> r.imageId(imageId).description(d -> d.value("first")));
            assertEquals("first", owner.describeImageAttribute(r -> r.imageId(imageId)
                    .attribute(ImageAttributeName.DESCRIPTION)).description().value());

            owner.modifyImageAttribute(r -> r.imageId(imageId).attribute("description").value("second"));
            assertEquals("second", owner.describeImages(r -> r.imageIds(imageId)).images().getFirst()
                    .description());

            DescribeImageAttributeResponse codes = owner.describeImageAttribute(r -> r.imageId(imageId)
                    .attribute(ImageAttributeName.PRODUCT_CODES));
            assertEquals(imageId, codes.imageId());
            assertTrue(codes.productCodes().isEmpty());
            DescribeImageAttributeResponse kernel = owner.describeImageAttribute(r -> r.imageId(imageId)
                    .attribute(ImageAttributeName.KERNEL));
            assertTrue(kernel.kernelId() == null || kernel.kernelId().value() == null);

            Ec2Exception mapping = assertThrows(Ec2Exception.class, () -> owner.describeImageAttribute(r -> r
                    .imageId(imageId).attribute(ImageAttributeName.BLOCK_DEVICE_MAPPING)));
            assertEquals("AuthFailure", mapping.awsErrorDetails().errorCode());
        }
    }

    @Test
    void anUnknownImageIsNotFoundAndOneTheCallerDoesNotOwnIsNotAuthorized() {
        try (Ec2Client owner = admin(); Ec2Client shared = reader(SHARED_WITH)) {
            Ec2Exception unknown = assertThrows(Ec2Exception.class, () -> owner.describeImageAttribute(r -> r
                    .imageId("ami-0123456789abcdef0").attribute(ImageAttributeName.LAUNCH_PERMISSION)));
            assertEquals("InvalidAMIID.NotFound", unknown.awsErrorDetails().errorCode());

            String imageId = image(owner);
            owner.modifyImageAttribute(r -> r.imageId(imageId).attribute("launchPermission")
                    .operationType(OperationType.ADD).userIds(SHARED_WITH));
            Ec2Exception notOwned = assertThrows(Ec2Exception.class, () -> shared.modifyImageAttribute(r -> r
                    .imageId(imageId).attribute("launchPermission").operationType(OperationType.ADD)
                    .userGroups("all")));
            assertEquals("AuthFailure", notOwned.awsErrorDetails().errorCode());
            assertEquals(1, permissions(owner, imageId).size());
        }
    }

    @Test
    void anAccountTheImageIsSharedWithSeesItAndOthersOnlyOnceItIsPublic() {
        try (Ec2Client owner = admin(); Ec2Client shared = reader(SHARED_WITH); Ec2Client other = reader(OTHER)) {
            String imageId = image(owner);
            owner.createTags(r -> r.resources(imageId).tags(Tag.builder().key("team").value("build").build()));
            assertFalse(ids(shared.describeImages(r -> { }).images()).contains(imageId));

            owner.modifyImageAttribute(r -> r.imageId(imageId).attribute("launchPermission")
                    .operationType(OperationType.ADD).userIds(SHARED_WITH));
            assertTrue(ids(shared.describeImages(r -> { }).images()).contains(imageId));
            Image seen = shared.describeImages(r -> r.imageIds(imageId)).images().getFirst();
            assertEquals(OWNER, seen.ownerId());
            assertFalse(seen.publicLaunchPermissions());
            assertTrue(seen.tags().isEmpty());
            assertTrue(ids(shared.describeImages(r -> r.executableUsers("self")).images()).contains(imageId));
            assertTrue(ids(shared.describeImages(r -> r.executableUsers(SHARED_WITH)).images()).contains(imageId));
            assertTrue(ids(shared.describeImages(r -> r.owners(OWNER)).images()).contains(imageId));
            assertFalse(ids(shared.describeImages(r -> r.owners("self")).images()).contains(imageId));
            assertTrue(ids(owner.describeImages(r -> r.executableUsers(SHARED_WITH)).images()).contains(imageId));
            assertFalse(ids(owner.describeImages(r -> r.executableUsers(OTHER)).images()).contains(imageId));
            assertFalse(ids(owner.describeImages(r -> r.executableUsers("self")).images()).contains(imageId));
            assertFalse(ids(other.describeImages(r -> { }).images()).contains(imageId));
            assertTrue(other.describeImages(r -> r.imageIds(imageId)).images().isEmpty());

            owner.modifyImageAttribute(r -> r.imageId(imageId).attribute("launchPermission")
                    .operationType(OperationType.ADD).userGroups("all"));
            assertTrue(ids(other.describeImages(r -> { }).images()).contains(imageId));
            assertTrue(ids(other.describeImages(r -> r.executableUsers("all")).images()).contains(imageId));
            assertFalse(ids(other.describeImages(r -> r.executableUsers("self")).images()).contains(imageId));

            owner.resetImageAttribute(r -> r.imageId(imageId).attribute("launchPermission"));
            assertFalse(ids(shared.describeImages(r -> { }).images()).contains(imageId));
            assertFalse(ids(other.describeImages(r -> { }).images()).contains(imageId));
        }
    }

    /**
     * "When you share an AMI with an organization or an OU, all of the children accounts gain access to the AMI";
     * an account ID given to {@code ExecutableBy} that is not the caller's own returns only the AMIs shared with
     * that account, "AMIs that are shared with the account's organization or organizational unit (OU) are not
     * returned".
     */
    @Test
    void theAccountsOfAnOrganizationOrOfAUnitBelowTheOneItIsSharedWithSeeIt() {
        Organization organization = RequestScopes.callAs(MANAGEMENT,
                () -> organizations.createOrganization(MANAGEMENT, "ALL"));
        cleanup.register(this::removeOrganization);
        String rootId = RequestScopes.callAs(MANAGEMENT, () -> organizations.listRoots(MANAGEMENT)).getFirst().getId();
        String workloadsId = RequestScopes.callAs(MANAGEMENT, () -> organizations.createOrganizationalUnit(
                MANAGEMENT, rootId, "workloads", Map.of())).getId();
        String teamId = RequestScopes.callAs(MANAGEMENT, () -> organizations.createOrganizationalUnit(
                MANAGEMENT, workloadsId, "team", Map.of())).getId();
        String sandboxId = RequestScopes.callAs(MANAGEMENT, () -> organizations.createOrganizationalUnit(
                MANAGEMENT, rootId, "sandbox", Map.of())).getId();
        cleanup.register(() -> RequestScopes.runAs(MANAGEMENT, () -> {
            organizations.deleteOrganizationalUnit(MANAGEMENT, teamId);
            organizations.deleteOrganizationalUnit(MANAGEMENT, workloadsId);
            organizations.deleteOrganizationalUnit(MANAGEMENT, sandboxId);
        }));
        String inTeam = member("team", rootId, teamId);
        String inSandbox = member("sandbox", rootId, sandboxId);
        String unitArn = "arn:aws:organizations::" + MANAGEMENT + ":ou/" + organization.getId() + "/" + workloadsId;

        try (Ec2Client owner = admin(); Ec2Client team = reader(inTeam); Ec2Client sandbox = reader(inSandbox);
                Ec2Client outside = reader(OTHER)) {
            String byUnit = image(owner);
            owner.modifyImageAttribute(r -> r.imageId(byUnit).launchPermission(p -> p.add(
                    LaunchPermission.builder().organizationalUnitArn(unitArn).build())));
            assertTrue(ids(team.describeImages(r -> { }).images()).contains(byUnit));
            assertTrue(ids(team.describeImages(r -> r.executableUsers("self")).images()).contains(byUnit));
            assertTrue(ids(team.describeImages(r -> r.executableUsers(inTeam)).images()).contains(byUnit));
            assertFalse(ids(sandbox.describeImages(r -> { }).images()).contains(byUnit));
            assertFalse(ids(owner.describeImages(r -> r.executableUsers(inTeam)).images()).contains(byUnit));

            String byOrganization = image(owner);
            owner.modifyImageAttribute(r -> r.imageId(byOrganization).launchPermission(p -> p.add(
                    LaunchPermission.builder().organizationArn(organization.getArn()).build())));
            assertTrue(ids(team.describeImages(r -> { }).images()).contains(byOrganization));
            assertTrue(ids(sandbox.describeImages(r -> r.executableUsers("self")).images()).contains(byOrganization));
            assertFalse(ids(outside.describeImages(r -> { }).images()).contains(byOrganization));
        }
    }

    @Test
    void iamAuthorizesEachCallOnTheImagesArn() throws Exception {
        try (Ec2Client owner = admin()) {
            String allowed = image(owner);
            String refused = image(owner);
            String policy = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":["
                    + "\"ec2:ModifyImageAttribute\",\"ec2:DescribeImageAttribute\",\"ec2:ResetImageAttribute\"],"
                    + "\"Resource\":\"" + arn(allowed) + "\"}]}";
            try (SignedIamUsers.User user = SignedIamUsers.createUser(endpoint, "image-attribute-", "share", policy);
                    Ec2Client caller = AwsTestClients.create(Ec2Client.builder(), user.accessKeyId(),
                            user.secretAccessKey(), Region.US_EAST_1, endpoint)) {
                caller.modifyImageAttribute(r -> r.imageId(allowed).attribute("launchPermission")
                        .operationType(OperationType.ADD).userIds(SHARED_WITH));
                assertEquals(1, permissions(caller, allowed).size());
                caller.resetImageAttribute(r -> r.imageId(allowed).attribute("launchPermission"));

                for (Runnable call : List.<Runnable>of(
                        () -> caller.modifyImageAttribute(r -> r.imageId(refused).attribute("launchPermission")
                                .operationType(OperationType.ADD).userIds(SHARED_WITH)),
                        () -> caller.describeImageAttribute(r -> r.imageId(refused)
                                .attribute(ImageAttributeName.LAUNCH_PERMISSION)),
                        () -> caller.resetImageAttribute(r -> r.imageId(refused).attribute("launchPermission")))) {
                    Ec2Exception error = assertThrows(Ec2Exception.class, call::run);
                    assertEquals("UnauthorizedOperation", error.awsErrorDetails().errorCode());
                }
                assertTrue(permissions(owner, refused).isEmpty());
            }
        }
    }

    private String image(Ec2Client owner) {
        String imageId = owner.registerImage(r -> r.name("shared-" + UUID.randomUUID()).rootDeviceName("/dev/xvda"))
                .imageId();
        cleanup.register(() -> owner.deregisterImage(r -> r.imageId(imageId)));
        return imageId;
    }

    /** A new account of the test's organization, moved into {@code unitId}. */
    private String member(String name, String rootId, String unitId) {
        String accountId = RequestScopes.callAs(MANAGEMENT, () -> organizations.createAccount(MANAGEMENT,
                name + "-" + UUID.randomUUID() + "@example.com", name, Map.of(), false)).getAccountId();
        RequestScopes.runAs(MANAGEMENT, () -> organizations.moveAccount(MANAGEMENT, accountId, rootId, unitId));
        cleanup.register(() -> RequestScopes.runAs(MANAGEMENT,
                () -> organizations.removeAccountFromOrganization(MANAGEMENT, accountId)));
        return accountId;
    }

    private void removeOrganization() {
        RequestScopes.runAs(MANAGEMENT, () -> organizations.deleteOrganization(MANAGEMENT));
    }

    private static List<LaunchPermission> permissions(Ec2Client client, String imageId) {
        return client.describeImageAttribute(r -> r.imageId(imageId)
                .attribute(ImageAttributeName.LAUNCH_PERMISSION)).launchPermissions();
    }

    private static List<String> ids(List<Image> images) {
        return images.stream().map(Image::imageId).toList();
    }

    private Ec2Client admin() {
        return AwsTestClients.create(Ec2Client.builder(), "test", Region.US_EAST_1, endpoint);
    }

    /** A client of a user of {@code account} that may describe every image. */
    private Ec2Client reader(String account) {
        AccessKey key = SignedIamUsers.createUser(iam, cleanup, account, "image-reader-" + UUID.randomUUID(),
                "read", "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\","
                        + "\"Action\":[\"ec2:DescribeImages\",\"ec2:ModifyImageAttribute\"],\"Resource\":\"*\"}]}");
        return AwsTestClients.create(Ec2Client.builder(), key.getAccessKeyId(), key.getSecretAccessKey(),
                Region.US_EAST_1, endpoint);
    }

    private static String arn(String imageId) {
        return AwsArnUtils.Arn.of("ec2", "us-east-1", "", "image/" + imageId).toString();
    }
}
