#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/application-autoscaling-cloudtrail-shapes.json from botocore's
Application Auto Scaling model.

CloudTrail records Application Auto Scaling's API calls, and `ApplicationAutoScalingCloudTrailEvents` writes
each record's `requestParameters` and `responseElements` from the call's request and result. The file is
`request_shapes.build`'s, as CloudWatch Logs' (`regen_logs_cloudtrail_shapes.py`), the other JSON service
whose records are written from botocore's model: each operation's input shape, its result shape, every shape
they reach with its type and the `sensitive` flag, and every error Application Auto Scaling models, from the
code it answers with to its shape's name.

"Application Auto Scaling logs all Application Auto Scaling control plane operations as management events"
(https://docs.aws.amazon.com/autoscaling/application/userguide/logging-using-cloudtrail.html), and only those
Floci serves are recorded, so only those operations' shapes are vendored (`OPERATIONS`).

The model is botocore's `application-autoscaling/2016-02-06/` (Apache-2.0, https://github.com/boto/botocore),
located, in order, at `--botocore-data`, the `local/aws/botocore` checkout, then the installed `botocore`
package, which `requirements.txt` pins so CI regenerates the same bytes.

Run from anywhere in the repo:
    python3 tools/aws/regen_application_autoscaling_cloudtrail_shapes.py            # rewrite the vendored file
    python3 tools/aws/regen_application_autoscaling_cloudtrail_shapes.py --check    # exit 1 when it is stale
"""
from __future__ import annotations

import sys
from pathlib import Path

import request_shapes
from request_shapes import REPO_ROOT

OUTPUT = REPO_ROOT / "src/main/resources/aws/application-autoscaling-cloudtrail-shapes.json"
MODEL = Path("application-autoscaling/2016-02-06")

# The Application Auto Scaling calls Floci serves (ApplicationAutoScalingJsonHandler), whose shapes are vendored.
OPERATIONS = (
    "DeleteScalingPolicy", "DeleteScheduledAction", "DeregisterScalableTarget", "DescribeScalableTargets",
    "DescribeScalingActivities", "DescribeScalingPolicies", "DescribeScheduledActions", "ListTagsForResource",
    "PutScalingPolicy", "PutScheduledAction", "RegisterScalableTarget", "TagResource", "UntagResource",
)

# The member traits `CloudTrailShapes` reads beside the shape a member names. Any other is one it would
# pass over or misread, so the generation stops rather than vendoring it.
MEMBER_TRAITS = {"shape", "documentation"}
readable = request_shapes.record_check(MEMBER_TRAITS)


def main(argv: list[str] | None = None) -> int:
    return request_shapes.main(argv, script=__file__, model=MODEL, output=OUTPUT, description=__doc__,
                               results=True, sensitive=True, errors=True, check=readable, subset=OPERATIONS)


if __name__ == "__main__":
    sys.exit(main())
