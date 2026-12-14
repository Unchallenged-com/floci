package io.floci.aws.services.ec2;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.PartitionCleanup;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ec2.Ec2Client;
import software.amazon.awssdk.services.ec2.model.Ec2Exception;
import software.amazon.awssdk.services.ec2.model.HttpTokensState;
import software.amazon.awssdk.services.ec2.model.ImageAttributeName;
import software.amazon.awssdk.services.ec2.model.ImdsSupportValues;
import software.amazon.awssdk.services.ec2.model.InstanceMetadataOptionsResponse;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * An AMI's {@code imdsSupport}, through the SDK. "Set to {@code v2.0} to indicate that IMDSv2 is specified in the
 * AMI. Instances launched from this AMI will have {@code HttpTokens} automatically set to {@code required} [...]. In
 * addition, {@code HttpPutResponseHopLimit} is set to {@code 2}." RegisterImage and ModifyImageAttribute set it, and
 * DescribeImages and DescribeImageAttribute answer it. A value given at launch "override[s] values specified at the
 * account level or in the AMI", each option on its own.
 *
 * @see <a href="https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RegisterImage.html">RegisterImage</a>
 * @see <a href="https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html">Order of precedence for instance metadata options</a>
 */
@QuarkusTest
class Ec2ImageImdsSupportIntegrationTest {

    private static final String OWNER = "787878787878";

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void anImageRegisteredForImdsV2LaunchesInstancesRequiringTokensWithTwoHops() {
        try (Ec2Client ec2 = client()) {
            String imageId = register(ec2, true);

            assertEquals(ImdsSupportValues.V2_0, ec2.describeImages(r -> r.imageIds(imageId)).images().getFirst()
                    .imdsSupport());
            assertEquals("v2.0", ec2.describeImageAttribute(r -> r.imageId(imageId)
                    .attribute(ImageAttributeName.IMDS_SUPPORT)).imdsSupport().value());
            InstanceMetadataOptionsResponse options = launch(ec2, imageId, null, null);
            assertEquals(HttpTokensState.REQUIRED, options.httpTokens());
            assertEquals(2, options.httpPutResponseHopLimit());
        }
    }

    @Test
    void anImageWithoutItKeepsTheLaunchDefaults() {
        try (Ec2Client ec2 = client()) {
            String imageId = register(ec2, false);

            assertNull(ec2.describeImages(r -> r.imageIds(imageId)).images().getFirst().imdsSupport());
            assertNull(ec2.describeImageAttribute(r -> r.imageId(imageId)
                    .attribute(ImageAttributeName.IMDS_SUPPORT)).imdsSupport().value());
            InstanceMetadataOptionsResponse options = launch(ec2, imageId, null, null);
            assertEquals(HttpTokensState.OPTIONAL, options.httpTokens());
            assertEquals(1, options.httpPutResponseHopLimit());
        }
    }

    @Test
    void eachOptionGivenAtLaunchOverridesTheImage() {
        try (Ec2Client ec2 = client()) {
            String imageId = register(ec2, true);

            InstanceMetadataOptionsResponse tokens = launch(ec2, imageId, HttpTokensState.OPTIONAL, null);
            assertEquals(HttpTokensState.OPTIONAL, tokens.httpTokens());
            assertEquals(2, tokens.httpPutResponseHopLimit());

            InstanceMetadataOptionsResponse hops = launch(ec2, imageId, null, 1);
            assertEquals(HttpTokensState.REQUIRED, hops.httpTokens());
            assertEquals(1, hops.httpPutResponseHopLimit());
        }
    }

    @Test
    void modifyImageAttributeSetsItInEitherForm() {
        try (Ec2Client ec2 = client()) {
            String structure = register(ec2, false);
            ec2.modifyImageAttribute(r -> r.imageId(structure).imdsSupport(v -> v.value("v2.0")));
            assertEquals(ImdsSupportValues.V2_0, ec2.describeImages(r -> r.imageIds(structure)).images()
                    .getFirst().imdsSupport());
            assertEquals(HttpTokensState.REQUIRED, launch(ec2, structure, null, null).httpTokens());

            String legacy = register(ec2, false);
            ec2.modifyImageAttribute(r -> r.imageId(legacy).attribute("imdsSupport").value("v2.0"));
            assertEquals("v2.0", ec2.describeImageAttribute(r -> r.imageId(legacy)
                    .attribute(ImageAttributeName.IMDS_SUPPORT)).imdsSupport().value());
        }
    }

    @Test
    void aValueOtherThanV2IsRefused() {
        try (Ec2Client ec2 = client()) {
            Ec2Exception registered = assertThrows(Ec2Exception.class, () -> ec2.registerImage(r -> r
                    .name("imds-" + UUID.randomUUID()).rootDeviceName("/dev/xvda").imdsSupport("v1.0")));
            assertEquals("InvalidParameterValue", registered.awsErrorDetails().errorCode());

            String imageId = register(ec2, false);
            Ec2Exception modified = assertThrows(Ec2Exception.class, () -> ec2.modifyImageAttribute(r -> r
                    .imageId(imageId).imdsSupport(v -> v.value("v1.0"))));
            assertEquals("InvalidParameterValue", modified.awsErrorDetails().errorCode());
            assertNull(ec2.describeImages(r -> r.imageIds(imageId)).images().getFirst().imdsSupport());
        }
    }

    private String register(Ec2Client ec2, boolean imdsV2) {
        String imageId = ec2.registerImage(r -> r.name("imds-" + UUID.randomUUID()).rootDeviceName("/dev/xvda")
                .imdsSupport(imdsV2 ? ImdsSupportValues.V2_0 : null)).imageId();
        cleanup.register(() -> ec2.deregisterImage(r -> r.imageId(imageId)));
        return imageId;
    }

    private InstanceMetadataOptionsResponse launch(Ec2Client ec2, String imageId, HttpTokensState tokens,
                                                   Integer hops) {
        String instanceId = ec2.runInstances(r -> {
            r.imageId(imageId).instanceType("t3.micro").minCount(1).maxCount(1);
            if (tokens != null || hops != null) {
                r.metadataOptions(m -> m.httpTokens(tokens).httpPutResponseHopLimit(hops));
            }
        }).instances().getFirst().instanceId();
        cleanup.register(() -> ec2.terminateInstances(r -> r.instanceIds(instanceId)));
        return ec2.describeInstances(r -> r.instanceIds(instanceId)).reservations().getFirst().instances()
                .getFirst().metadataOptions();
    }

    private static Ec2Client client() {
        return AwsTestClients.create(Ec2Client.builder(), OWNER, Region.US_EAST_1);
    }
}
