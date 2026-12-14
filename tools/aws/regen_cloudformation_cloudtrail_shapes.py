#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/cloudformation-cloudtrail-shapes.json from botocore's CloudFormation model.

CloudTrail records CloudFormation's API calls, and `CloudFormationCloudTrailEvents` writes each record's
`requestParameters` and `responseElements` from the call's request and result. The file is
`request_shapes.build`'s, as IAM's (`regen_iam_cloudtrail_shapes.py`): each operation's input shape, its
result shape, and every shape they reach with its type and the `sensitive` flag. No error map is kept: no
record shows under which name a failed CloudFormation call's error is written, so the code it answered is
kept as answered.

"All CloudFormation actions are logged by CloudTrail"
(https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-api-logging-cloudtrail.html), so
every operation of the model is vendored. Beside the shape a member names, these member traits say
nothing of how a record names, types or redacts it: a deprecation, which leaves the member as it is, and
`idempotencyToken`, which only says an SDK fills the member in when the caller does not (a
`CreateStackSet` record of 2024 carries the `clientRequestToken` it was sent). Any other stops the
generation.

The model is botocore's `cloudformation/2010-05-15/` (Apache-2.0, https://github.com/boto/botocore),
located, in order, at `--botocore-data`, the `local/aws/botocore` checkout, then the installed `botocore`
package, which `requirements.txt` pins so CI regenerates the same bytes.

Run from anywhere in the repo:
    python3 tools/aws/regen_cloudformation_cloudtrail_shapes.py            # rewrite the vendored file in place
    python3 tools/aws/regen_cloudformation_cloudtrail_shapes.py --check    # exit 1 when the vendored file is stale
"""
from __future__ import annotations

import sys
from pathlib import Path

import request_shapes
from request_shapes import REPO_ROOT

OUTPUT = REPO_ROOT / "src/main/resources/aws/cloudformation-cloudtrail-shapes.json"
MODEL = Path("cloudformation/2010-05-15")

MEMBER_TRAITS = {"shape", "documentation", "deprecated", "deprecatedMessage", "idempotencyToken"}
readable = request_shapes.record_check(MEMBER_TRAITS)


def main(argv: list[str] | None = None) -> int:
    return request_shapes.main(argv, script=__file__, model=MODEL, output=OUTPUT, description=__doc__,
                               results=True, sensitive=True, check=readable)


if __name__ == "__main__":
    sys.exit(main())
