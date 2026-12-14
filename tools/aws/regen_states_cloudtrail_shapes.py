#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/states-cloudtrail-shapes.json from botocore's Step Functions model.

CloudTrail records Step Functions' API calls, and `StepFunctionsCloudTrailEvents` writes each record's
`requestParameters` and `responseElements` from the call's request and result. The file is
`request_shapes.build`'s, as CloudWatch Logs's (`regen_logs_cloudtrail_shapes.py`): each operation's
input shape, its result shape, every shape they reach with its type and the `sensitive` flag, and every
error Step Functions models, from the code it answers with to its shape's name.

Step Functions' management events are the calls its guide lists
(https://docs.aws.amazon.com/step-functions/latest/dg/procedure-cloud-trail.html), and only those Floci
serves are recorded, so only those operations' shapes are vendored (`OPERATIONS`).

Step Functions' model is a JSON one whose member names are the names its JSON gives them
(`"stateMachineArn"`). Beside the shape a member names, a deprecation and `box` say nothing of how a record
names, types or redacts it. Any other member trait stops the generation.

The model is botocore's `stepfunctions/2016-11-23/` (Apache-2.0, https://github.com/boto/botocore),
located, in order, at `--botocore-data`, the `local/aws/botocore` checkout, then the installed `botocore`
package, which `requirements.txt` pins so CI regenerates the same bytes.

Run from anywhere in the repo:
    python3 tools/aws/regen_states_cloudtrail_shapes.py            # rewrite the vendored file in place
    python3 tools/aws/regen_states_cloudtrail_shapes.py --check    # exit 1 when the vendored file is stale
"""
from __future__ import annotations

import sys
from pathlib import Path

import request_shapes
from request_shapes import REPO_ROOT

OUTPUT = REPO_ROOT / "src/main/resources/aws/states-cloudtrail-shapes.json"
MODEL = Path("stepfunctions/2016-11-23")

# The Step Functions management events Floci serves (StepFunctionsJsonHandler), whose shapes are vendored.
OPERATIONS = (
    "CreateActivity", "CreateStateMachine", "CreateStateMachineAlias", "DeleteActivity", "DeleteStateMachine",
    "DeleteStateMachineAlias", "DeleteStateMachineVersion", "DescribeActivity", "DescribeExecution",
    "DescribeMapRun", "DescribeStateMachine", "DescribeStateMachineAlias", "GetExecutionHistory",
    "ListActivities", "ListExecutions", "ListStateMachineAliases", "ListStateMachineVersions",
    "ListStateMachines", "ListTagsForResource", "PublishStateMachineVersion", "SendTaskFailure",
    "SendTaskHeartbeat", "SendTaskSuccess", "StartExecution", "StopExecution", "TagResource",
    "UntagResource", "UpdateStateMachine", "UpdateStateMachineAlias", "ValidateStateMachineDefinition",
)

MEMBER_TRAITS = {"shape", "documentation", "deprecated", "deprecatedMessage", "box"}
readable = request_shapes.record_check(MEMBER_TRAITS)


def main(argv: list[str] | None = None) -> int:
    return request_shapes.main(argv, script=__file__, model=MODEL, output=OUTPUT, description=__doc__,
                               results=True, sensitive=True, errors=True, check=readable, subset=OPERATIONS)


if __name__ == "__main__":
    sys.exit(main())
