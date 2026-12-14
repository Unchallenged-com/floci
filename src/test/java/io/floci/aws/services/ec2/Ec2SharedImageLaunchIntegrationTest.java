package io.floci.aws.services.ec2;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.PartitionCleanup;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ec2.Ec2Client;
import software.amazon.awssdk.services.ec2.model.BlockDeviceMapping;
import software.amazon.awssdk.services.ec2.model.Ec2Exception;
import software.amazon.awssdk.services.ec2.model.Image;
import software.amazon.awssdk.services.ec2.model.Instance;
import software.amazon.awssdk.services.ec2.model.LaunchPermission;
import software.amazon.awssdk.services.ec2.model.PermissionGroup;
import software.amazon.awssdk.services.ec2.model.Tag;
import software.amazon.awssdk.services.ec2.model.Volume;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Launching and copying an AMI another account owns, through the SDK. "After they have launched an instance using
 * your AMI, they can then create an AMI from the instance they launched", and "you can copy an AMI that you own or
 * an AMI that was shared with you from another account"; an AMI that is not shared with the caller, or no longer
 * is, is refused as AuthFailure ({@code Not authorized for images: [ami-...]}), as RunInstances answers it.
 *
 * @see <a href="https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sharingamis-intro.html">Make your AMI public</a>
 * @see <a href="https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/CopyingAMIs.html">Copy an AMI</a>
 */
@QuarkusTest
class Ec2SharedImageLaunchIntegrationTest {

    private static final String OWNER = "121212121212";
    private static final String SHARED_WITH = "343434343434";
    private static final String OTHER = "565656565656";
    private static final String ROOT = "/dev/sda1";
    private static final int ROOT_SIZE = 20;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void anAccountAnImageIsSharedWithLaunchesItsRootDeviceAndSnapshot() {
        try (Ec2Client owner = client(OWNER); Ec2Client shared = client(SHARED_WITH)) {
            Image image = snapshotBackedImage(owner);
            owner.modifyImageAttribute(r -> r.imageId(image.imageId()).launchPermission(p -> p.add(
                    LaunchPermission.builder().userId(SHARED_WITH).build())));

            Instance instance = launch(shared, image.imageId());

            assertEquals(image.imageId(), instance.imageId());
            assertEquals(ROOT, instance.rootDeviceName());
            Volume root = rootVolume(shared, instance);
            assertEquals(ROOT_SIZE, root.size());
            assertEquals(rootSnapshot(image), root.snapshotId());
        }
    }

    @Test
    void anyAccountLaunchesAPublicImage() {
        try (Ec2Client owner = client(OWNER); Ec2Client other = client(OTHER)) {
            Image image = snapshotBackedImage(owner);
            owner.modifyImageAttribute(r -> r.imageId(image.imageId()).launchPermission(p -> p.add(
                    LaunchPermission.builder().group(PermissionGroup.ALL).build())));

            Instance instance = launch(other, image.imageId());

            assertEquals(ROOT, instance.rootDeviceName());
            assertEquals(ROOT_SIZE, rootVolume(other, instance).size());
        }
    }

    @Test
    void anImageNotSharedWithTheCallerIsNotAuthorized() {
        try (Ec2Client owner = client(OWNER); Ec2Client other = client(OTHER)) {
            Image image = snapshotBackedImage(owner);

            Ec2Exception error = assertThrows(Ec2Exception.class, () -> launch(other, image.imageId()));

            assertEquals("AuthFailure", error.awsErrorDetails().errorCode());
            assertEquals("Not authorized for images: [" + image.imageId() + "]", error.awsErrorDetails().errorMessage());
        }
    }

    @Test
    void anInstanceLaunchedBeforeTheShareIsRemovedKeepsRunningAndNoNewOneLaunches() {
        try (Ec2Client owner = client(OWNER); Ec2Client shared = client(SHARED_WITH)) {
            Image image = snapshotBackedImage(owner);
            owner.modifyImageAttribute(r -> r.imageId(image.imageId()).launchPermission(p -> p.add(
                    LaunchPermission.builder().userId(SHARED_WITH).build())));
            Instance before = launch(shared, image.imageId());

            owner.resetImageAttribute(r -> r.imageId(image.imageId()).attribute("launchPermission"));

            Ec2Exception error = assertThrows(Ec2Exception.class, () -> launch(shared, image.imageId()));
            assertEquals("AuthFailure", error.awsErrorDetails().errorCode());
            assertEquals("running", shared.describeInstances(r -> r.instanceIds(before.instanceId()))
                    .reservations().getFirst().instances().getFirst().state().nameAsString());
        }
    }

    @Test
    void aSharedImageThatIsDeregisteredIsNotAuthorized() {
        try (Ec2Client owner = client(OWNER); Ec2Client shared = client(SHARED_WITH)) {
            Image image = snapshotBackedImage(owner);
            owner.modifyImageAttribute(r -> r.imageId(image.imageId()).launchPermission(p -> p.add(
                    LaunchPermission.builder().userId(SHARED_WITH).build())));
            owner.deregisterImage(r -> r.imageId(image.imageId()));

            Ec2Exception error = assertThrows(Ec2Exception.class, () -> launch(shared, image.imageId()));

            assertEquals("AuthFailure", error.awsErrorDetails().errorCode());
        }
    }

    @Test
    void anAccountAnImageIsSharedWithCopiesItIntoAnImageOfItsOwn() {
        try (Ec2Client owner = client(OWNER); Ec2Client shared = client(SHARED_WITH)) {
            Image image = snapshotBackedImage(owner);
            owner.createTags(r -> r.resources(image.imageId()).tags(Tag.builder().key("team").value("build").build()));
            owner.modifyImageAttribute(r -> r.imageId(image.imageId()).launchPermission(p -> p.add(
                    LaunchPermission.builder().userId(SHARED_WITH).build())));

            String copyId = shared.copyImage(r -> r.sourceImageId(image.imageId()).sourceRegion("us-east-1")
                    .name("copy-" + UUID.randomUUID()).copyImageTags(true)).imageId();
            cleanup.register(() -> shared.deregisterImage(r -> r.imageId(copyId)));

            Image copy = shared.describeImages(r -> r.imageIds(copyId)).images().getFirst();
            assertEquals(SHARED_WITH, copy.ownerId());
            assertEquals(ROOT, copy.rootDeviceName());
            assertTrue(copy.tags().isEmpty());
            String copySnapshot = rootSnapshot(copy);
            assertNotEquals(rootSnapshot(image), copySnapshot);
            assertEquals(SHARED_WITH, shared.describeSnapshots(r -> r.snapshotIds(copySnapshot)).snapshots()
                    .getFirst().ownerId());
            assertEquals(ROOT, launch(shared, copyId).rootDeviceName());
        }
    }

    /** An AMI of {@code owner} whose root device, /dev/sda1, is restored from a 20 GiB snapshot. */
    private Image snapshotBackedImage(Ec2Client owner) {
        String volumeId = owner.createVolume(r -> r.availabilityZone("us-east-1a").size(ROOT_SIZE)).volumeId();
        cleanup.register(() -> owner.deleteVolume(r -> r.volumeId(volumeId)));
        String snapshotId = owner.createSnapshot(r -> r.volumeId(volumeId)).snapshotId();
        String imageId = owner.registerImage(r -> r.name("shared-launch-" + UUID.randomUUID())
                .rootDeviceName(ROOT).architecture("x86_64")
                .blockDeviceMappings(BlockDeviceMapping.builder().deviceName(ROOT)
                        .ebs(e -> e.snapshotId(snapshotId)).build())).imageId();
        cleanup.register(() -> owner.deregisterImage(r -> r.imageId(imageId)));
        return owner.describeImages(r -> r.imageIds(imageId)).images().getFirst();
    }

    private Instance launch(Ec2Client client, String imageId) {
        Instance instance = client.runInstances(r -> r.imageId(imageId).instanceType("t3.micro")
                .minCount(1).maxCount(1)).instances().getFirst();
        cleanup.register(() -> client.terminateInstances(r -> r.instanceIds(instance.instanceId())));
        return instance;
    }

    private static Volume rootVolume(Ec2Client client, Instance instance) {
        return client.describeVolumes(r -> r.filters(
                f -> f.name("attachment.instance-id").values(instance.instanceId()),
                f -> f.name("attachment.device").values(ROOT))).volumes().getFirst();
    }

    private static String rootSnapshot(Image image) {
        return image.blockDeviceMappings().stream()
                .filter(m -> ROOT.equals(m.deviceName()))
                .findFirst().orElseThrow().ebs().snapshotId();
    }

    private static Ec2Client client(String account) {
        return AwsTestClients.create(Ec2Client.builder(), account, Region.US_EAST_1);
    }
}
