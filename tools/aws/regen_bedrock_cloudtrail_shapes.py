#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/bedrock-cloudtrail-shapes.json from botocore's Amazon Bedrock model.

CloudTrail records Amazon Bedrock's API calls, and `BedrockCloudTrailEvents` writes each record's
`requestParameters` and `responseElements` from the call's request and result. The file is
`request_shapes.build`'s, as Lambda's (`regen_lambda_cloudtrail_shapes.py`): each operation's input shape,
its result shape, every shape they reach with its type and the `sensitive` flag.

"Amazon Bedrock logs the remainder of Amazon Bedrock API operations as management events"
(https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html), but only the calls
Floci serves are recorded, so only those operations' shapes are vendored (`OPERATIONS`). The runtime calls
(`InvokeModel`, `Converse`, `ConverseStream`) are another model's, `bedrock-runtime`, whose records carry
only the model the call names, so none of its shapes is vendored.

Amazon Bedrock's model is a REST-JSON one whose members are named in camel case, as a record writes them
(`"guardrailIdentifier"`, `"maxResults"`); the members it carries in its path and its query are kept with
the structure's `locations`, as Lambda's are. Beside the shape a member names, `location` and
`locationName` (where it travels), a deprecation (`deprecatedSince` too) and `idempotencyToken` say
nothing of how a record types or redacts a member. Any other stops the generation.

The model is botocore's `bedrock/2023-04-20/` (Apache-2.0, https://github.com/boto/botocore), located, in
order, at `--botocore-data`, the `local/aws/botocore` checkout, then the installed `botocore`
package, which `requirements.txt` pins so CI regenerates the same bytes.

Run from anywhere in the repo:
    python3 tools/aws/regen_bedrock_cloudtrail_shapes.py            # rewrite the vendored file in place
    python3 tools/aws/regen_bedrock_cloudtrail_shapes.py --check    # exit 1 when the vendored file is stale
"""
from __future__ import annotations

import sys
from pathlib import Path

import request_shapes
from request_shapes import REPO_ROOT

OUTPUT = REPO_ROOT / "src/main/resources/aws/bedrock-cloudtrail-shapes.json"
MODEL = Path("bedrock/2023-04-20")

# The Amazon Bedrock control plane calls Floci serves, whose shapes are vendored.
OPERATIONS = (
    "CreateGuardrail", "CreateGuardrailVersion", "CreateInferenceProfile", "DeleteEnforcedGuardrailConfiguration",
    "DeleteGuardrail", "DeleteInferenceProfile", "DeleteModelInvocationLoggingConfiguration", "DeleteResourcePolicy",
    "GetFoundationModel", "GetGuardrail", "GetInferenceProfile", "GetModelInvocationLoggingConfiguration",
    "GetResourcePolicy", "ListEnforcedGuardrailsConfiguration", "ListFoundationModels", "ListGuardrails",
    "ListInferenceProfiles", "ListTagsForResource", "PutEnforcedGuardrailConfiguration",
    "PutModelInvocationLoggingConfiguration", "PutResourcePolicy", "TagResource", "UntagResource", "UpdateGuardrail",
)

MEMBER_TRAITS = {"shape", "documentation", "location", "locationName", "deprecated", "deprecatedMessage",
                 "deprecatedSince", "idempotencyToken"}
readable = request_shapes.record_check(MEMBER_TRAITS)


def main(argv: list[str] | None = None) -> int:
    return request_shapes.main(argv, script=__file__, model=MODEL, output=OUTPUT, description=__doc__,
                               results=True, sensitive=True, check=readable, subset=OPERATIONS, located=True)


if __name__ == "__main__":
    sys.exit(main())
