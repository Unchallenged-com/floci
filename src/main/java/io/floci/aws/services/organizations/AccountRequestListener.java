package io.floci.aws.services.organizations;

import io.floci.aws.services.organizations.model.CreateAccountStatus;

import java.time.Instant;

/**
 * Told when an account creation or closure Organizations started ends, whichever path started it (the API or a
 * CloudFormation stack): CloudTrail records its end in the organization's management account
 * ({@link OrganizationsCloudTrailEvents}).
 *
 * <p>Organizations says what ended; the listener owns what follows from it, as {@link AccountMembershipListener}
 * does for membership.
 */
public interface AccountRequestListener {

    /**
     * The creation {@code status} tracks, in the organization {@code managementAccountId} manages, ended, succeeded
     * or failed. Called once the status is stored.
     */
    void accountCreationEnded(String managementAccountId, CreateAccountStatus status);

    /**
     * {@code accountId}, in the organization {@code managementAccountId} manages, was closed at {@code closedAt}.
     * Called once the change is stored.
     */
    void accountClosureEnded(String managementAccountId, String accountId, Instant closedAt);
}
