package io.floci.aws.services.cloudtrail;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import io.floci.aws.services.cloudtrail.model.AdvancedEventSelector;
import io.floci.aws.services.cloudtrail.model.EventSelector;
import io.floci.aws.services.cloudtrail.model.Trail;
import io.quarkus.runtime.annotations.RegisterForReflection;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RegisterForReflection
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonIgnoreProperties(ignoreUnknown = true)
public record CloudTrailEntry(
        Trail trail,
        List<EventSelector> selectors,
        List<AdvancedEventSelector> advancedSelectors,
        boolean logging,
        Long startLoggingTime,
        Long stopLoggingTime,
        Map<String, String> tags,
        Long latestDeliveryTime,
        String latestDeliveryError,
        Long latestCloudWatchLogsDeliveryTime,
        String latestCloudWatchLogsDeliveryError,
        Long latestNotificationTime,
        String latestNotificationError) {

    public CloudTrailEntry(Trail trail, List<EventSelector> selectors,
                           List<AdvancedEventSelector> advancedSelectors, boolean logging,
                           Long startLoggingTime, Long stopLoggingTime,
                           Map<String, String> tags) {
        this(trail, selectors, advancedSelectors, logging, startLoggingTime, stopLoggingTime,
                tags, null, null, null, null, null, null);
    }

    // Not Map.copyOf: AWS allows a tag with a null value (AddTags omitting "Value"),
    // and Map.copyOf/Map.of reject null values.
    public CloudTrailEntry {
        tags = tags == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(tags));
    }

    public CloudTrailEntry withTrail(Trail updated) {
        return new CloudTrailEntry(updated, selectors, advancedSelectors, logging,
                startLoggingTime, stopLoggingTime, tags,
                latestDeliveryTime, latestDeliveryError, latestCloudWatchLogsDeliveryTime,
                latestCloudWatchLogsDeliveryError, latestNotificationTime, latestNotificationError);
    }

    /** Sets basic selectors, clearing any advanced selectors — a trail holds one kind or the other. */
    public CloudTrailEntry withSelectors(List<EventSelector> updated, boolean hasCustomSelectors) {
        Trail updatedTrail = withHasCustomSelectors(hasCustomSelectors);
        return new CloudTrailEntry(updatedTrail, updated, List.of(), logging,
                startLoggingTime, stopLoggingTime, tags,
                latestDeliveryTime, latestDeliveryError, latestCloudWatchLogsDeliveryTime,
                latestCloudWatchLogsDeliveryError, latestNotificationTime, latestNotificationError);
    }

    /** Sets advanced selectors, clearing any basic selectors — a trail holds one kind or the other. */
    public CloudTrailEntry withAdvancedSelectors(List<AdvancedEventSelector> updated, boolean hasCustomSelectors) {
        Trail updatedTrail = withHasCustomSelectors(hasCustomSelectors);
        return new CloudTrailEntry(updatedTrail, List.of(), updated, logging,
                startLoggingTime, stopLoggingTime, tags,
                latestDeliveryTime, latestDeliveryError, latestCloudWatchLogsDeliveryTime,
                latestCloudWatchLogsDeliveryError, latestNotificationTime, latestNotificationError);
    }

    public CloudTrailEntry withTags(Map<String, String> updated) {
        return new CloudTrailEntry(trail, selectors, advancedSelectors, logging,
                startLoggingTime, stopLoggingTime, updated,
                latestDeliveryTime, latestDeliveryError, latestCloudWatchLogsDeliveryTime,
                latestCloudWatchLogsDeliveryError, latestNotificationTime, latestNotificationError);
    }

    public CloudTrailEntry startLogging(long time) {
        return new CloudTrailEntry(trail, selectors, advancedSelectors, true, time,
                stopLoggingTime, tags,
                latestDeliveryTime, latestDeliveryError, latestCloudWatchLogsDeliveryTime,
                latestCloudWatchLogsDeliveryError, latestNotificationTime, latestNotificationError);
    }

    public CloudTrailEntry stopLogging(long time) {
        return new CloudTrailEntry(trail, selectors, advancedSelectors, false, startLoggingTime,
                time, tags,
                latestDeliveryTime, latestDeliveryError, latestCloudWatchLogsDeliveryTime,
                latestCloudWatchLogsDeliveryError, latestNotificationTime, latestNotificationError);
    }

    public CloudTrailEntry withDeliveryFailure(String error) {
        return new CloudTrailEntry(trail, selectors, advancedSelectors, logging,
                startLoggingTime, stopLoggingTime, tags, latestDeliveryTime, error, latestCloudWatchLogsDeliveryTime,
                latestCloudWatchLogsDeliveryError, latestNotificationTime, latestNotificationError);
    }

    public CloudTrailEntry withDeliverySuccess(long time) {
        return new CloudTrailEntry(trail, selectors, advancedSelectors, logging,
                startLoggingTime, stopLoggingTime, tags, time, null, latestCloudWatchLogsDeliveryTime,
                latestCloudWatchLogsDeliveryError, latestNotificationTime, latestNotificationError);
    }

    /**
     * The outcome of a CloudWatch Logs delivery: its time when it succeeded, else its error, which stays until a
     * delivery succeeds, as {@code GetTrailStatus} reports them.
     */
    public CloudTrailEntry withCloudWatchLogsDelivery(Long time, String error) {
        return new CloudTrailEntry(trail, selectors, advancedSelectors, logging, startLoggingTime, stopLoggingTime,
                tags, latestDeliveryTime, latestDeliveryError,
                error == null ? time : latestCloudWatchLogsDeliveryTime, error, latestNotificationTime,
                latestNotificationError);
    }

    /** As {@link #withCloudWatchLogsDelivery}, for an SNS notification. */
    public CloudTrailEntry withNotification(Long time, String error) {
        return new CloudTrailEntry(trail, selectors, advancedSelectors, logging, startLoggingTime, stopLoggingTime,
                tags, latestDeliveryTime, latestDeliveryError, latestCloudWatchLogsDeliveryTime,
                latestCloudWatchLogsDeliveryError, error == null ? time : latestNotificationTime, error);
    }

    private Trail withHasCustomSelectors(boolean hasCustomSelectors) {
        return new Trail(
                trail.name(), trail.trailArn(), trail.s3BucketName(), trail.s3KeyPrefix(),
                trail.snsTopicArn(), trail.includeGlobalServiceEvents(), trail.isMultiRegionTrail(),
                trail.homeRegion(), trail.logFileValidationEnabled(), hasCustomSelectors,
                trail.hasInsightSelectors(), trail.isOrganizationTrail(), trail.kmsKeyId(),
                trail.cloudWatchLogsLogGroupArn(), trail.cloudWatchLogsRoleArn(), trail.recursiveLogging());
    }

    /** Returns a mutable copy suitable for merging in new tags. */
    public Map<String, String> mutableTags() {
        return new LinkedHashMap<>(tags);
    }
}
