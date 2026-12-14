package io.floci.aws.services.organizations;

import java.time.Instant;

/**
 * Told when an account joins an organization or departs from it, whichever call made it: CloudTrail records it in
 * the organization's management account ({@link OrganizationsCloudTrailEvents}).
 *
 * <p>Organizations says what changed; the listener owns what follows from it, the way
 * {@link AccountPlacementListener} keeps Organizations apart from CloudFormation.
 */
public interface AccountMembershipListener {

    /**
     * {@code accountId} joined the organization {@code managementAccountId} manages at {@code joinedAt}, by
     * {@code joinedMethod} ({@code CREATED} or {@code INVITED}). Called once the change is stored.
     */
    void accountJoined(String managementAccountId, String accountId, String joinedMethod, Instant joinedAt);

    /**
     * {@code accountId} departed from the organization {@code managementAccountId} managed at {@code departedAt},
     * by {@code departureMethod} ({@code REMOVED} or {@code LEFT}). Called once the change is stored.
     */
    void accountDeparted(String managementAccountId, String accountId, String departureMethod, Instant departedAt);
}
