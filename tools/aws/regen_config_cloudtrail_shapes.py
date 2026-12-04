#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/config-cloudtrail-shapes.json from botocore's AWS Config model.

CloudTrail records AWS Config's API calls, and `ConfigCloudTrailEvents` writes each record's
`requestParameters` and `responseElements` from the call's request and result. The file is
`request_shapes.build`'s, as GuardDuty's (`regen_guardduty_cloudtrail_shapes.py`): each operation's input
shape, its result shape, and every shape they reach with its type and the `sensitive` flag.

"All AWS Config operations are logged by CloudTrail"
(https://docs.aws.amazon.com/config/latest/developerguide/log-api-calls.html), but only the calls Floci
serves are recorded, so only those operations' shapes are vendored (`OPERATIONS`).

AWS Config's model is a JSON one. Beside the shape a member names, one member trait says nothing of how a
record names, types or redacts it: `box`, which only says the member has no default value. Any other
stops the generation.

The model is botocore's `config/2014-11-12/` (Apache-2.0, https://github.com/boto/botocore), located, in
order, at `--botocore-data`, the `local/aws/botocore` checkout, then the installed `botocore`
package, which `requirements.txt` pins so CI regenerates the same bytes.

Run from anywhere in the repo:
    python3 tools/aws/regen_config_cloudtrail_shapes.py            # rewrite the vendored file in place
    python3 tools/aws/regen_config_cloudtrail_shapes.py --check    # exit 1 when the vendored file is stale
"""
from __future__ import annotations

import sys
from pathlib import Path

import request_shapes
from request_shapes import REPO_ROOT

OUTPUT = REPO_ROOT / "src/main/resources/aws/config-cloudtrail-shapes.json"
MODEL = Path("config/2014-11-12")

# The AWS Config calls Floci serves, whose shapes are vendored.
OPERATIONS = (
    "DeleteAggregationAuthorization", "DeleteConfigRule", "DeleteConfigurationAggregator",
    "DeleteConfigurationRecorder", "DeleteConformancePack", "DeleteDeliveryChannel", "DeleteEvaluationResults",
    "DeleteRetentionConfiguration", "DescribeAggregationAuthorizations", "DescribeComplianceByConfigRule",
    "DescribeComplianceByResource", "DescribeConfigRuleEvaluationStatus", "DescribeConfigRules",
    "DescribeConfigurationAggregators", "DescribeConfigurationRecorderStatus", "DescribeConfigurationRecorders",
    "DescribeConformancePackStatus", "DescribeConformancePacks", "DescribeDeliveryChannels",
    "DescribeRetentionConfigurations", "GetComplianceDetailsByConfigRule", "GetComplianceDetailsByResource",
    "GetComplianceSummaryByConfigRule", "GetComplianceSummaryByResourceType", "ListTagsForResource",
    "PutAggregationAuthorization", "PutConfigRule", "PutConfigurationAggregator", "PutConfigurationRecorder",
    "PutConformancePack", "PutDeliveryChannel", "PutEvaluations", "PutExternalEvaluation",
    "PutRetentionConfiguration", "StartConfigRulesEvaluation", "StartConfigurationRecorder",
    "StopConfigurationRecorder", "TagResource", "UntagResource",
)

MEMBER_TRAITS = {"shape", "documentation", "box"}
readable = request_shapes.record_check(MEMBER_TRAITS)


def main(argv: list[str] | None = None) -> int:
    return request_shapes.main(argv, script=__file__, model=MODEL, output=OUTPUT, description=__doc__,
                               results=True, sensitive=True, check=readable, subset=OPERATIONS)


if __name__ == "__main__":
    sys.exit(main())
