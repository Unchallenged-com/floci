package io.floci.aws.services.guardduty.model;

import io.quarkus.runtime.annotations.RegisterForReflection;

import java.util.Map;

/**
 * A saved findings filter of a detector. {@code criterion} maps a finding field to its condition, each condition
 * holding only the members GuardDuty models (lists of strings, or a number for the comparisons); null when the
 * request's {@code findingCriteria} had none. Timestamps are ISO-8601 instants.
 */
@RegisterForReflection
public record Filter(String name, String arn, String description, String action, Integer rank,
                     Map<String, Map<String, Object>> criterion, Map<String, String> tags, String clientToken,
                     String createdAt, String updatedAt, long version) {}
