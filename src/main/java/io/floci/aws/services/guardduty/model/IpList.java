package io.floci.aws.services.guardduty.model;

import io.quarkus.runtime.annotations.RegisterForReflection;

import java.util.Map;

/** A trusted IP list (IPSet) or a threat list (ThreatIntelSet) of a detector; both have the same shape. */
@RegisterForReflection
public record IpList(String id, String arn, String name, String format, String location, String status,
                     String expectedBucketOwner, Map<String, String> tags, String clientToken) {}
