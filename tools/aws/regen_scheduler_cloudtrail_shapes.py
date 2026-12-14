#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/scheduler-cloudtrail-shapes.json from botocore's EventBridge Scheduler model.

CloudTrail records EventBridge Scheduler's API calls, and `SchedulerCloudTrailEvents` writes each record's
`requestParameters` and `responseElements` from the call's request and result. The file is
`request_shapes.build`'s, as Lambda's (`regen_lambda_cloudtrail_shapes.py`): each operation's input shape,
its result shape, every shape they reach with its type and the `sensitive` flag, and every error Scheduler
models, from the code it answers with to its shape's name.

"All EventBridge Scheduler API actions are logged by CloudTrail"
(https://docs.aws.amazon.com/scheduler/latest/UserGuide/logging-using-cloudtrail.html), but only the calls
Floci serves are recorded, so only those operations' shapes are vendored (`OPERATIONS`).

Scheduler's model is a REST-JSON one: a request carries some of its members in its path and its query
rather than its body, and the record writes them as members all the same (`"name"`, `"groupName"`), so
those members are kept with the structure's `locations`. Beside the shape a member names, `location` and
`locationName` (where it travels) and `idempotencyToken` say nothing of how a record types or redacts a
member. Any other stops the generation.

The model is botocore's `scheduler/2021-06-30/` (Apache-2.0, https://github.com/boto/botocore), located, in
order, at `--botocore-data`, the `local/aws/botocore` checkout, then the installed `botocore` package, which
`requirements.txt` pins so CI regenerates the same bytes.

Run from anywhere in the repo:
    python3 tools/aws/regen_scheduler_cloudtrail_shapes.py            # rewrite the vendored file in place
    python3 tools/aws/regen_scheduler_cloudtrail_shapes.py --check    # exit 1 when the vendored file is stale
"""
from __future__ import annotations

import sys
from pathlib import Path

import request_shapes
from request_shapes import REPO_ROOT

OUTPUT = REPO_ROOT / "src/main/resources/aws/scheduler-cloudtrail-shapes.json"
MODEL = Path("scheduler/2021-06-30")

# The Scheduler calls Floci serves (SchedulerController and its tagging), whose shapes are vendored.
OPERATIONS = (
    "CreateSchedule", "CreateScheduleGroup", "DeleteSchedule", "DeleteScheduleGroup", "GetSchedule",
    "GetScheduleGroup", "ListScheduleGroups", "ListSchedules", "ListTagsForResource", "TagResource",
    "UntagResource", "UpdateSchedule",
)

MEMBER_TRAITS = {"shape", "documentation", "location", "locationName", "idempotencyToken"}
readable = request_shapes.record_check(MEMBER_TRAITS)


def main(argv: list[str] | None = None) -> int:
    return request_shapes.main(argv, script=__file__, model=MODEL, output=OUTPUT, description=__doc__,
                               results=True, sensitive=True, errors=True, check=readable,
                               subset=OPERATIONS, located=True)


if __name__ == "__main__":
    sys.exit(main())
