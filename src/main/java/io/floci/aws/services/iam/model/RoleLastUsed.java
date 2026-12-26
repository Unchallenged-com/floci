package io.floci.aws.services.iam.model;

import io.quarkus.runtime.annotations.RegisterForReflection;

import java.time.Instant;

/**
 * The last time a role was used, and the Region it was used in. One value, so that a reader never sees the date of one
 * use with the Region of another.
 *
 * @see <a href="https://docs.aws.amazon.com/IAM/latest/APIReference/API_RoleLastUsed.html">RoleLastUsed</a>
 */
@RegisterForReflection
public record RoleLastUsed(Instant lastUsedDate, String region) {}
