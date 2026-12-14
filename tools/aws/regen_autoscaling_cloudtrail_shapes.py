#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/autoscaling-cloudtrail-shapes.json from botocore's Auto Scaling model.

CloudTrail records Amazon EC2 Auto Scaling's API calls, and `AutoScalingCloudTrailEvents` writes each
record's `requestParameters` and `responseElements` from the call's Query form and XML result. The file
is `request_shapes.build`'s, as IAM's (`regen_iam_cloudtrail_shapes.py`), the other Query service whose
records are written from botocore's model: each operation's input shape, its result shape and the element
its result is wrapped in (`resultWrapper`), every shape they reach with its type and the `sensitive`
flag, and every error Auto Scaling models, from the code it answers with to its shape's name
(`AlreadyExists` as `AlreadyExistsFault`, as records of 2026 write it).

"Amazon EC2 Auto Scaling logs all Auto Scaling control plane operations as management events"
(https://docs.aws.amazon.com/autoscaling/ec2/userguide/logging-using-cloudtrail.html), and only those
Floci serves are recorded, so only those operations' shapes are vendored (`OPERATIONS`).

The model is botocore's `autoscaling/2011-01-01/` (Apache-2.0, https://github.com/boto/botocore), located,
in order, at `--botocore-data`, the `local/aws/botocore` checkout, then the installed `botocore` package,
which `requirements.txt` pins so CI regenerates the same bytes.

Run from anywhere in the repo:
    python3 tools/aws/regen_autoscaling_cloudtrail_shapes.py            # rewrite the vendored file in place
    python3 tools/aws/regen_autoscaling_cloudtrail_shapes.py --check    # exit 1 when the vendored file is stale
"""
from __future__ import annotations

import sys
from pathlib import Path

import request_shapes
from request_shapes import REPO_ROOT

OUTPUT = REPO_ROOT / "src/main/resources/aws/autoscaling-cloudtrail-shapes.json"
MODEL = Path("autoscaling/2011-01-01")

# The Auto Scaling calls Floci serves (AutoScalingQueryHandler), whose shapes are vendored.
OPERATIONS = (
    "AttachInstances", "AttachLoadBalancerTargetGroups", "AttachLoadBalancers", "AttachTrafficSources",
    "CompleteLifecycleAction", "CreateAutoScalingGroup", "CreateLaunchConfiguration", "CreateOrUpdateTags",
    "DeleteAutoScalingGroup", "DeleteLaunchConfiguration", "DeleteLifecycleHook", "DeletePolicy",
    "DeleteScheduledAction", "DeleteTags", "DeleteWarmPool", "DescribeAccountLimits", "DescribeAdjustmentTypes",
    "DescribeAutoScalingGroups", "DescribeAutoScalingInstances", "DescribeAutoScalingNotificationTypes",
    "DescribeInstanceRefreshes", "DescribeLaunchConfigurations", "DescribeLifecycleHookTypes",
    "DescribeLifecycleHooks", "DescribeLoadBalancerTargetGroups", "DescribeLoadBalancers",
    "DescribeMetricCollectionTypes", "DescribePolicies", "DescribeScalingActivities", "DescribeScheduledActions",
    "DescribeTags", "DescribeTerminationPolicyTypes", "DescribeTrafficSources", "DescribeWarmPool",
    "DetachInstances", "DetachLoadBalancerTargetGroups", "DetachLoadBalancers", "DetachTrafficSources",
    "DisableMetricsCollection", "EnableMetricsCollection", "EnterStandby", "ExitStandby", "PutLifecycleHook",
    "PutScalingPolicy", "PutScheduledUpdateGroupAction", "PutWarmPool", "RecordLifecycleActionHeartbeat",
    "ResumeProcesses", "SetDesiredCapacity", "SetInstanceHealth", "SetInstanceProtection",
    "StartInstanceRefresh", "SuspendProcesses", "TerminateInstanceInAutoScalingGroup", "UpdateAutoScalingGroup",
)

# The member traits `CloudTrailShapes` reads beside the shape a member names. Any other, or a shape
# type the record does not read, is one it would pass over or misread, so the generation stops
# rather than vendoring it. A deprecation (a traffic source's `TrafficSource`) says nothing of how a record
# names, types or redacts a member.
MEMBER_TRAITS = {"shape", "documentation", "deprecated", "deprecatedMessage"}
record_check = request_shapes.record_check(MEMBER_TRAITS)

# The one member the model sends under another name: an instance requirement's baseline performance
# references, sent as `Reference.item.N`. Floci does not serve them (AutoScalingQueryHandler leaves
# BaselinePerformanceFactors out), so the record does not read them either.
RENAMED = {("CpuPerformanceFactorRequest", "References"): "Reference"}


def readable(name: str, shape: dict) -> None:
    members = {member: {trait: value for trait, value in spec.items()
                        if not (trait == "locationName" and RENAMED.get((name, member)) == value)}
               for member, spec in shape.get("members", {}).items()}
    record_check(name, dict(shape, members=members) if "members" in shape else shape)


def main(argv: list[str] | None = None) -> int:
    return request_shapes.main(argv, script=__file__, model=MODEL, output=OUTPUT, description=__doc__,
                               results=True, sensitive=True, errors=True, check=readable, subset=OPERATIONS)


if __name__ == "__main__":
    sys.exit(main())
