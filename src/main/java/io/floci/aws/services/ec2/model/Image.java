package io.floci.aws.services.ec2.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import io.quarkus.runtime.annotations.RegisterForReflection;

import java.util.ArrayList;
import java.util.List;

@RegisterForReflection
@JsonIgnoreProperties(ignoreUnknown = true)
public class Image {

    private String imageId;
    private String name;
    private String description;
    private String state = "available";
    private String ownerId = "amazon";
    private boolean isPublic = true;
    private String architecture;
    private String rootDeviceType = "ebs";
    private String rootDeviceName = "/dev/xvda";
    private String virtualizationType = "hvm";
    private String hypervisor = "xen";
    private String platform;
    private String imageOwnerAlias = "amazon";
    private String creationDate;
    private String region;
    /**
     * For images produced by CreateImage or CopyImage: the launchable ancestor, the catalog or
     * registered image the chain of sources ends at. Floci uses it to resolve the guest image to
     * run, since a generated ami-* id is not in the catalog and would otherwise fall back to the
     * default guest. This is not the SourceImageId EC2 reports, which is
     * {@link #creationSourceImageId}.
     */
    private String sourceImageId;

    /**
     * What DescribeImages reports as SourceImageId, SourceImageRegion and SourceInstanceId: the AMI
     * a CreateImage or CopyImage image was made from, that AMI's region, and the instance a
     * CreateImage image captured. Null for RegisterImage and catalog images, and for images saved
     * before Floci kept them.
     */
    private String creationSourceImageId;
    private String creationSourceImageRegion;
    private String creationSourceInstanceId;

    /**
     * For images produced by CreateImage: the Docker image the source container was committed
     * to, which is what actually captures the instance's file system. Not an EC2 field. Null
     * when no capture could be made (mock mode, or an instance with no container), in which
     * case launching falls back to {@link #sourceImageId} and the AMI is only a metadata
     * record of its ancestor.
     */
    private String dockerImage;
    private List<BlockDeviceMapping> blockDeviceMappings = new ArrayList<>();
    private List<Tag> tags = new ArrayList<>();
    private List<String> launchPermissionUserIds = new ArrayList<>();
    private List<String> launchPermissionGroups = new ArrayList<>();
    private List<String> launchPermissionOrganizationArns = new ArrayList<>();
    private List<String> launchPermissionOrganizationalUnitArns = new ArrayList<>();
    /** {@code v2.0} when instances launched from the image require IMDSv2 by default; null otherwise. */
    private String imdsSupport;

    public Image() {}

    /**
     * A copy of this image without its tags, as an account it is shared with sees it: "other accounts cannot see
     * the tags that you attached to it".
     */
    public Image withoutTags() {
        Image copy = new Image();
        copy.imageId = imageId;
        copy.name = name;
        copy.description = description;
        copy.state = state;
        copy.ownerId = ownerId;
        copy.isPublic = isPublic;
        copy.architecture = architecture;
        copy.rootDeviceType = rootDeviceType;
        copy.rootDeviceName = rootDeviceName;
        copy.virtualizationType = virtualizationType;
        copy.hypervisor = hypervisor;
        copy.platform = platform;
        copy.imageOwnerAlias = imageOwnerAlias;
        copy.creationDate = creationDate;
        copy.region = region;
        copy.sourceImageId = sourceImageId;
        copy.creationSourceImageId = creationSourceImageId;
        copy.creationSourceImageRegion = creationSourceImageRegion;
        copy.creationSourceInstanceId = creationSourceInstanceId;
        copy.dockerImage = dockerImage;
        copy.blockDeviceMappings = new ArrayList<>(blockDeviceMappings);
        copy.launchPermissionUserIds = new ArrayList<>(launchPermissionUserIds);
        copy.launchPermissionGroups = new ArrayList<>(launchPermissionGroups);
        copy.launchPermissionOrganizationArns = new ArrayList<>(launchPermissionOrganizationArns);
        copy.launchPermissionOrganizationalUnitArns = new ArrayList<>(launchPermissionOrganizationalUnitArns);
        copy.imdsSupport = imdsSupport;
        return copy;
    }

    public String getImageId() { return imageId; }
    public void setImageId(String imageId) { this.imageId = imageId; }

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }

    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }

    public String getState() { return state; }
    public void setState(String state) { this.state = state; }

    public String getOwnerId() { return ownerId; }
    public void setOwnerId(String ownerId) { this.ownerId = ownerId; }

    public boolean isPublic() { return isPublic; }
    public void setPublic(boolean aPublic) { isPublic = aPublic; }

    public String getArchitecture() { return architecture; }
    public void setArchitecture(String architecture) { this.architecture = architecture; }

    public String getRootDeviceType() { return rootDeviceType; }
    public void setRootDeviceType(String rootDeviceType) { this.rootDeviceType = rootDeviceType; }

    public String getRootDeviceName() { return rootDeviceName; }
    public void setRootDeviceName(String rootDeviceName) { this.rootDeviceName = rootDeviceName; }

    public String getVirtualizationType() { return virtualizationType; }
    public void setVirtualizationType(String virtualizationType) { this.virtualizationType = virtualizationType; }

    public String getHypervisor() { return hypervisor; }
    public void setHypervisor(String hypervisor) { this.hypervisor = hypervisor; }

    public String getPlatform() { return platform; }
    public void setPlatform(String platform) { this.platform = platform; }

    public String getImageOwnerAlias() { return imageOwnerAlias; }
    public void setImageOwnerAlias(String imageOwnerAlias) { this.imageOwnerAlias = imageOwnerAlias; }

    public String getCreationDate() { return creationDate; }
    public void setCreationDate(String creationDate) { this.creationDate = creationDate; }

    public String getRegion() { return region; }
    public void setRegion(String region) { this.region = region; }

    public String getSourceImageId() { return sourceImageId; }
    public void setSourceImageId(String sourceImageId) { this.sourceImageId = sourceImageId; }

    public String getCreationSourceImageId() { return creationSourceImageId; }
    public void setCreationSourceImageId(String creationSourceImageId) { this.creationSourceImageId = creationSourceImageId; }

    public String getCreationSourceImageRegion() { return creationSourceImageRegion; }
    public void setCreationSourceImageRegion(String creationSourceImageRegion) { this.creationSourceImageRegion = creationSourceImageRegion; }

    public String getCreationSourceInstanceId() { return creationSourceInstanceId; }
    public void setCreationSourceInstanceId(String creationSourceInstanceId) { this.creationSourceInstanceId = creationSourceInstanceId; }

    public String getDockerImage() { return dockerImage; }
    public void setDockerImage(String dockerImage) { this.dockerImage = dockerImage; }

    public String getImdsSupport() { return imdsSupport; }
    public void setImdsSupport(String imdsSupport) { this.imdsSupport = imdsSupport; }

    public List<BlockDeviceMapping> getBlockDeviceMappings() { return blockDeviceMappings; }
    public void setBlockDeviceMappings(List<BlockDeviceMapping> blockDeviceMappings) { this.blockDeviceMappings = blockDeviceMappings; }

    public List<Tag> getTags() { return tags; }
    public void setTags(List<Tag> tags) { this.tags = tags; }

    /** The accounts the image's {@code launchPermission} names. */
    public List<String> getLaunchPermissionUserIds() { return launchPermissionUserIds; }
    public void setLaunchPermissionUserIds(List<String> launchPermissionUserIds) {
        this.launchPermissionUserIds = launchPermissionUserIds == null ? new ArrayList<>() : launchPermissionUserIds;
    }

    /** The groups the image's {@code launchPermission} names: {@code all} once it is public. */
    public List<String> getLaunchPermissionGroups() { return launchPermissionGroups; }
    public void setLaunchPermissionGroups(List<String> launchPermissionGroups) {
        this.launchPermissionGroups = launchPermissionGroups == null ? new ArrayList<>() : launchPermissionGroups;
    }

    /** The organizations, by ARN, the image's {@code launchPermission} names. */
    public List<String> getLaunchPermissionOrganizationArns() { return launchPermissionOrganizationArns; }
    public void setLaunchPermissionOrganizationArns(List<String> launchPermissionOrganizationArns) {
        this.launchPermissionOrganizationArns = launchPermissionOrganizationArns == null
                ? new ArrayList<>() : launchPermissionOrganizationArns;
    }

    /** The organizational units, by ARN, the image's {@code launchPermission} names. */
    public List<String> getLaunchPermissionOrganizationalUnitArns() { return launchPermissionOrganizationalUnitArns; }
    public void setLaunchPermissionOrganizationalUnitArns(List<String> launchPermissionOrganizationalUnitArns) {
        this.launchPermissionOrganizationalUnitArns = launchPermissionOrganizationalUnitArns == null
                ? new ArrayList<>() : launchPermissionOrganizationalUnitArns;
    }
}
