package io.floci.aws.services.iam;

import java.time.Duration;
import java.time.Instant;
import java.util.Set;

/**
 * Where and for how long IAM keeps last accessed information, which a role's last use is part of. The IAM User Guide's
 * "Where AWS tracks last accessed information" lists the Regions: "If a Region is not listed in the previous table,
 * then that Region does not yet provide last accessed information"; and {@code RoleLastUsed} says "Activity is only
 * reported for the trailing 400 days". Every listed Region started tracking more than 400 days ago, so none has a
 * shorter period.
 *
 * @see <a href="https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_last-accessed.html">Where AWS tracks last accessed information</a>
 */
final class LastAccessedTracking {

    static final Duration TRACKING_PERIOD = Duration.ofDays(400);

    private static final Set<String> TRACKED_REGIONS = Set.of(
            "us-east-2", "us-east-1", "us-west-1", "us-west-2", "af-south-1", "ap-east-1", "ap-south-2",
            "ap-southeast-3", "ap-southeast-4", "ap-south-1", "ap-northeast-3", "ap-northeast-2", "ap-southeast-1",
            "ap-southeast-2", "ap-northeast-1", "ca-central-1", "eu-central-1", "eu-west-1", "eu-west-2", "eu-south-1",
            "eu-west-3", "eu-south-2", "eu-north-1", "eu-central-2", "il-central-1", "me-south-1", "me-central-1",
            "sa-east-1", "us-gov-east-1", "us-gov-west-1");

    private LastAccessedTracking() {
    }

    /** Whether activity in {@code region} is tracked at all. */
    static boolean tracks(String region) {
        return region != null && TRACKED_REGIONS.contains(region);
    }

    /** Whether activity at {@code used} is still reported at {@code now}. */
    static boolean reports(Instant used, Instant now) {
        return !used.isBefore(now.minus(TRACKING_PERIOD));
    }
}
