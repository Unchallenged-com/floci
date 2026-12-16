#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/kinesis-cloudtrail-shapes.json from botocore's Kinesis model.

CloudTrail records Kinesis Data Streams' API calls, and `KinesisCloudTrailEvents` writes each record's
`requestParameters` and `responseElements` from the call's request and result. The file is
`request_shapes.build`'s, as CloudWatch Logs's (`regen_logs_cloudtrail_shapes.py`): each operation's
input shape, its result shape, every shape they reach with its type and the `sensitive` flag, and every
error Kinesis models, from the code it answers with to its shape's name.

Only the management and data events Floci serves are recorded (`regen_cloudtrail_events.py`), so only
those operations' shapes are vendored (`OPERATIONS`).

Kinesis's model is a JSON one. Beside the shape a member names, a deprecation says nothing of how a
record names, types or redacts it, nor does `contextParam`, which only routes the request to an
endpoint. Any other member trait stops the generation.

The model is botocore's `kinesis/2013-12-02/` (Apache-2.0, https://github.com/boto/botocore), located, in
order, at `--botocore-data`, the `local/aws/botocore` checkout, then the installed `botocore`
package, which `requirements.txt` pins so CI regenerates the same bytes.

Run from anywhere in the repo:
    python3 tools/aws/regen_kinesis_cloudtrail_shapes.py            # rewrite the vendored file in place
    python3 tools/aws/regen_kinesis_cloudtrail_shapes.py --check    # exit 1 when the vendored file is stale
"""
from __future__ import annotations

import sys
from pathlib import Path

import request_shapes
from request_shapes import REPO_ROOT

OUTPUT = REPO_ROOT / "src/main/resources/aws/kinesis-cloudtrail-shapes.json"
MODEL = Path("kinesis/2013-12-02")

# The Kinesis management events, then the data events, Floci serves (KinesisJsonHandler), whose shapes are
# vendored.
OPERATIONS = (
    "AddTagsToStream", "CreateStream", "DecreaseStreamRetentionPeriod", "DeleteStream",
    "DeregisterStreamConsumer", "DescribeStream", "DescribeStreamConsumer", "DescribeStreamSummary",
    "DisableEnhancedMonitoring", "EnableEnhancedMonitoring", "IncreaseStreamRetentionPeriod", "ListShards",
    "ListStreamConsumers", "ListStreams", "ListTagsForResource", "ListTagsForStream", "MergeShards",
    "RegisterStreamConsumer", "RemoveTagsFromStream", "SplitShard", "StartStreamEncryption",
    "StopStreamEncryption", "TagResource", "UntagResource", "UpdateMaxRecordSize", "UpdateShardCount",
    "UpdateStreamMode",
    "GetRecords", "GetShardIterator", "PutRecord", "PutRecords", "SubscribeToShard",
)

MEMBER_TRAITS = {"shape", "documentation", "deprecated", "deprecatedMessage", "contextParam"}
readable = request_shapes.record_check(MEMBER_TRAITS)


def main(argv: list[str] | None = None) -> int:
    return request_shapes.main(argv, script=__file__, model=MODEL, output=OUTPUT, description=__doc__,
                               results=True, sensitive=True, errors=True, check=readable, subset=OPERATIONS)


if __name__ == "__main__":
    sys.exit(main())
