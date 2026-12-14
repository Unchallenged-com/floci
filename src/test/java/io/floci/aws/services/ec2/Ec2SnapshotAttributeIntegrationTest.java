package io.floci.aws.services.ec2;

import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.services.iam.IamService;
import io.floci.aws.services.iam.model.AccessKey;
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
import software.amazon.awssdk.services.ec2.model.CreateVolumePermission;
import software.amazon.awssdk.services.ec2.model.DescribeSnapshotAttributeResponse;
import software.amazon.awssdk.services.ec2.model.Ec2Exception;
import software.amazon.awssdk.services.ec2.model.OperationType;
import software.amazon.awssdk.services.ec2.model.PermissionGroup;
import software.amazon.awssdk.services.ec2.model.Snapshot;
import software.amazon.awssdk.services.ec2.model.SnapshotAttributeName;
import software.amazon.awssdk.services.ec2.model.SnapshotBlockPublicAccessState;

import java.net.URI;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A snapshot's {@code createVolumePermission}, through the SDK: ModifySnapshotAttribute adds and removes
 * accounts and the {@code all} group in both of its request forms, DescribeSnapshotAttribute answers
 * them, ResetSnapshotAttribute clears them, the accounts it is shared with see it in DescribeSnapshots, unless
 * block public access for snapshots hides a public one, and IAM authorizes each call on the snapshot's ARN.
 */
@QuarkusTest
@TestProfile(SignedIamEnforcementProfile.class)
class Ec2SnapshotAttributeIntegrationTest {

    private static final String OWNER = "000000000000";
    private static final String SHARED_WITH = "111122223333";
    private static final String OTHER = "444455556666";

    @TestHTTPResource("/")
    URI endpoint;

    @Inject
    IamService iam;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void theStructureFormAddsAndRemovesAccountsAndTheAllGroup() {
        try (Ec2Client owner = admin()) {
            String snapshotId = snapshot(owner);
            owner.modifySnapshotAttribute(r -> r.snapshotId(snapshotId)
                    .createVolumePermission(p -> p.add(CreateVolumePermission.builder().userId(SHARED_WITH).build(),
                            CreateVolumePermission.builder().group(PermissionGroup.ALL).build())));
            List<CreateVolumePermission> shared = permissions(owner, snapshotId);
            assertEquals(2, shared.size());
            assertTrue(shared.stream().anyMatch(p -> SHARED_WITH.equals(p.userId())));
            assertTrue(shared.stream().anyMatch(p -> p.group() == PermissionGroup.ALL));

            owner.modifySnapshotAttribute(r -> r.snapshotId(snapshotId)
                    .createVolumePermission(p -> p.remove(CreateVolumePermission.builder()
                            .group(PermissionGroup.ALL).build())));
            assertEquals(List.of(SHARED_WITH), permissions(owner, snapshotId).stream()
                    .map(CreateVolumePermission::userId).toList());
        }
    }

    @Test
    void theLegacyFormAddsAndRemovesWithItsOperationType() {
        try (Ec2Client owner = admin()) {
            String snapshotId = snapshot(owner);
            owner.modifySnapshotAttribute(r -> r.snapshotId(snapshotId)
                    .attribute(SnapshotAttributeName.CREATE_VOLUME_PERMISSION).operationType(OperationType.ADD)
                    .userIds(SHARED_WITH, OTHER).groupNames("all"));
            assertEquals(3, permissions(owner, snapshotId).size());

            owner.modifySnapshotAttribute(r -> r.snapshotId(snapshotId)
                    .attribute(SnapshotAttributeName.CREATE_VOLUME_PERMISSION).operationType(OperationType.REMOVE)
                    .userIds(OTHER).groupNames("all"));
            assertEquals(List.of(SHARED_WITH), permissions(owner, snapshotId).stream()
                    .map(CreateVolumePermission::userId).toList());
        }
    }

    @Test
    void resetMakesTheSnapshotPrivateAgainAndProductCodesAreEmpty() {
        try (Ec2Client owner = admin()) {
            String snapshotId = snapshot(owner);
            owner.modifySnapshotAttribute(r -> r.snapshotId(snapshotId).attribute("createVolumePermission")
                    .operationType(OperationType.ADD).groupNames("all"));
            owner.resetSnapshotAttribute(r -> r.snapshotId(snapshotId)
                    .attribute(SnapshotAttributeName.CREATE_VOLUME_PERMISSION));
            assertTrue(permissions(owner, snapshotId).isEmpty());

            DescribeSnapshotAttributeResponse codes = owner.describeSnapshotAttribute(r -> r.snapshotId(snapshotId)
                    .attribute(SnapshotAttributeName.PRODUCT_CODES));
            assertEquals(snapshotId, codes.snapshotId());
            assertTrue(codes.productCodes().isEmpty());
        }
    }

    @Test
    void anUnknownSnapshotIsNotFound() {
        try (Ec2Client owner = admin()) {
            Ec2Exception error = assertThrows(Ec2Exception.class, () -> owner.describeSnapshotAttribute(r -> r
                    .snapshotId("snap-0123456789abcdef0").attribute(SnapshotAttributeName.CREATE_VOLUME_PERMISSION)));
            assertEquals("InvalidSnapshot.NotFound", error.awsErrorDetails().errorCode());
        }
    }

    @Test
    void anAccountTheSnapshotIsSharedWithSeesItAndOthersOnlyOnceItIsPublic() {
        try (Ec2Client owner = admin(); Ec2Client shared = reader(SHARED_WITH); Ec2Client other = reader(OTHER)) {
            String snapshotId = snapshot(owner);
            assertFalse(ids(shared.describeSnapshots(r -> { }).snapshots()).contains(snapshotId));

            owner.modifySnapshotAttribute(r -> r.snapshotId(snapshotId).attribute("createVolumePermission")
                    .operationType(OperationType.ADD).userIds(SHARED_WITH));
            assertTrue(ids(shared.describeSnapshots(r -> { }).snapshots()).contains(snapshotId));
            Snapshot seen = shared.describeSnapshots(r -> r.snapshotIds(snapshotId)).snapshots().getFirst();
            assertEquals(OWNER, seen.ownerId());
            assertTrue(ids(shared.describeSnapshots(r -> r.restorableByUserIds("self")).snapshots())
                    .contains(snapshotId));
            assertTrue(ids(shared.describeSnapshots(r -> r.ownerIds(OWNER)).snapshots()).contains(snapshotId));
            assertTrue(ids(owner.describeSnapshots(r -> r.restorableByUserIds(SHARED_WITH)).snapshots())
                    .contains(snapshotId));
            assertFalse(ids(other.describeSnapshots(r -> { }).snapshots()).contains(snapshotId));
            assertTrue(other.describeSnapshots(r -> r.snapshotIds(snapshotId)).snapshots().isEmpty());

            owner.modifySnapshotAttribute(r -> r.snapshotId(snapshotId).attribute("createVolumePermission")
                    .operationType(OperationType.ADD).groupNames("all"));
            assertTrue(ids(other.describeSnapshots(r -> { }).snapshots()).contains(snapshotId));
            assertTrue(ids(other.describeSnapshots(r -> r.restorableByUserIds("all")).snapshots())
                    .contains(snapshotId));
        }
    }

    @Test
    void blockAllSharingHidesAPublicSnapshotFromOtherAccountsUntilTheModeIsNarrowed() {
        try (Ec2Client owner = admin(); Ec2Client shared = reader(SHARED_WITH); Ec2Client other = reader(OTHER)) {
            String snapshotId = snapshot(owner);
            owner.modifySnapshotAttribute(r -> r.snapshotId(snapshotId).attribute("createVolumePermission")
                    .operationType(OperationType.ADD).userIds(SHARED_WITH).groupNames("all"));
            cleanup.register(() -> owner.disableSnapshotBlockPublicAccess(r -> { }));
            owner.enableSnapshotBlockPublicAccess(r -> r.state(SnapshotBlockPublicAccessState.BLOCK_ALL_SHARING));

            assertFalse(ids(other.describeSnapshots(r -> { }).snapshots()).contains(snapshotId));
            assertFalse(ids(other.describeSnapshots(r -> r.restorableByUserIds("all")).snapshots())
                    .contains(snapshotId));
            assertFalse(ids(other.describeSnapshots(r -> r.ownerIds(OWNER)).snapshots()).contains(snapshotId));
            assertTrue(other.describeSnapshots(r -> r.snapshotIds(snapshotId)).snapshots().isEmpty());
            assertTrue(ids(shared.describeSnapshots(r -> { }).snapshots()).contains(snapshotId));
            assertTrue(permissions(owner, snapshotId).stream().anyMatch(p -> p.group() == PermissionGroup.ALL));

            owner.enableSnapshotBlockPublicAccess(r -> r.state(SnapshotBlockPublicAccessState.BLOCK_NEW_SHARING));
            assertTrue(ids(other.describeSnapshots(r -> { }).snapshots()).contains(snapshotId));

            owner.enableSnapshotBlockPublicAccess(r -> r.state(SnapshotBlockPublicAccessState.BLOCK_ALL_SHARING));
            owner.disableSnapshotBlockPublicAccess(r -> { });
            assertTrue(ids(other.describeSnapshots(r -> r.restorableByUserIds("all")).snapshots())
                    .contains(snapshotId));
        }
    }

    @Test
    void iamAuthorizesEachCallOnTheSnapshotsArn() throws Exception {
        try (Ec2Client owner = admin()) {
            String allowed = snapshot(owner);
            String refused = snapshot(owner);
            String policy = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":["
                    + "\"ec2:ModifySnapshotAttribute\",\"ec2:DescribeSnapshotAttribute\",\"ec2:ResetSnapshotAttribute\"],"
                    + "\"Resource\":\"" + arn(allowed) + "\"}]}";
            try (SignedIamUsers.User user = SignedIamUsers.createUser(endpoint, "snapshot-attribute-", "share", policy);
                    Ec2Client caller = AwsTestClients.create(Ec2Client.builder(), user.accessKeyId(),
                            user.secretAccessKey(), Region.US_EAST_1, endpoint)) {
                caller.modifySnapshotAttribute(r -> r.snapshotId(allowed).attribute("createVolumePermission")
                        .operationType(OperationType.ADD).userIds(SHARED_WITH));
                assertEquals(1, permissions(caller, allowed).size());
                caller.resetSnapshotAttribute(r -> r.snapshotId(allowed).attribute("createVolumePermission"));

                for (Runnable call : List.<Runnable>of(
                        () -> caller.modifySnapshotAttribute(r -> r.snapshotId(refused)
                                .attribute("createVolumePermission").operationType(OperationType.ADD)
                                .userIds(SHARED_WITH)),
                        () -> caller.describeSnapshotAttribute(r -> r.snapshotId(refused)
                                .attribute(SnapshotAttributeName.CREATE_VOLUME_PERMISSION)),
                        () -> caller.resetSnapshotAttribute(r -> r.snapshotId(refused)
                                .attribute("createVolumePermission")))) {
                    Ec2Exception error = assertThrows(Ec2Exception.class, call::run);
                    assertEquals("UnauthorizedOperation", error.awsErrorDetails().errorCode());
                }
                assertTrue(permissions(owner, refused).isEmpty());
            }
        }
    }

    private String snapshot(Ec2Client owner) {
        String volumeId = owner.createVolume(r -> r.availabilityZone("us-east-1a").size(1)).volumeId();
        cleanup.register(() -> owner.deleteVolume(r -> r.volumeId(volumeId)));
        String snapshotId = owner.createSnapshot(r -> r.volumeId(volumeId)).snapshotId();
        cleanup.register(() -> owner.deleteSnapshot(r -> r.snapshotId(snapshotId)));
        return snapshotId;
    }

    private static List<CreateVolumePermission> permissions(Ec2Client client, String snapshotId) {
        return client.describeSnapshotAttribute(r -> r.snapshotId(snapshotId)
                .attribute(SnapshotAttributeName.CREATE_VOLUME_PERMISSION)).createVolumePermissions();
    }

    private static List<String> ids(List<Snapshot> snapshots) {
        return snapshots.stream().map(Snapshot::snapshotId).toList();
    }

    private Ec2Client admin() {
        return AwsTestClients.create(Ec2Client.builder(), "test", Region.US_EAST_1, endpoint);
    }

    /** A client of a user of {@code account} that may describe every snapshot. */
    private Ec2Client reader(String account) {
        AccessKey key = SignedIamUsers.createUser(iam, cleanup, account, "snapshot-reader-" + UUID.randomUUID(),
                "read", "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\","
                        + "\"Action\":\"ec2:DescribeSnapshots\",\"Resource\":\"*\"}]}");
        return AwsTestClients.create(Ec2Client.builder(), key.getAccessKeyId(), key.getSecretAccessKey(),
                Region.US_EAST_1, endpoint);
    }

    private static String arn(String snapshotId) {
        return AwsArnUtils.Arn.of("ec2", "us-east-1", "", "snapshot/" + snapshotId).toString();
    }
}
