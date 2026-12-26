package io.floci.aws.services.iam.model;

import io.quarkus.runtime.annotations.RegisterForReflection;

import java.time.Instant;

/**
 * An IAM entity's most recent attempt to access one service: the service's namespace, when, and the Region of the
 * request. One value, so that a reader never sees the date of one attempt with the Region of another.
 *
 * @see <a href="https://docs.aws.amazon.com/IAM/latest/APIReference/API_ServiceLastAccessed.html">ServiceLastAccessed</a>
 */
@RegisterForReflection
public record ServiceAccess(String serviceNamespace, Instant lastAuthenticated, String region) {}
