#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/ecr-cloudtrail-shapes.json from botocore's ECR model.

CloudTrail records Amazon ECR's API calls, and `EcrCloudTrailEvents` writes each record's
`requestParameters` and `responseElements` from the call's request and result. The file is
`request_shapes.build`'s, as CloudWatch Logs's (`regen_logs_cloudtrail_shapes.py`): each operation's
input shape, its result shape, every shape they reach with its type and the `sensitive` flag, and every
error ECR models, from the code it answers with to its shape's name.

"All Amazon ECR API actions are logged by CloudTrail"
(https://docs.aws.amazon.com/AmazonECR/latest/userguide/logging-using-cloudtrail.html), but only the
calls Floci serves are recorded, so only those operations' shapes are vendored (`OPERATIONS`).

ECR's model is a JSON one whose member names are the names its JSON gives them (`"repositoryName"`).
Beside the shape a member names, a deprecation says nothing of how a record names, types or redacts
it. Any other member trait stops the generation.

The model is botocore's `ecr/2015-09-21/` (Apache-2.0, https://github.com/boto/botocore), located, in
order, at `--botocore-data`, the `local/aws/botocore` checkout, then the installed `botocore`
package, which `requirements.txt` pins so CI regenerates the same bytes.

Run from anywhere in the repo:
    python3 tools/aws/regen_ecr_cloudtrail_shapes.py            # rewrite the vendored file in place
    python3 tools/aws/regen_ecr_cloudtrail_shapes.py --check    # exit 1 when the vendored file is stale
"""
from __future__ import annotations

import sys
from pathlib import Path

import request_shapes
from request_shapes import REPO_ROOT

OUTPUT = REPO_ROOT / "src/main/resources/aws/ecr-cloudtrail-shapes.json"
MODEL = Path("ecr/2015-09-21")

# The ECR calls Floci serves (EcrJsonHandler), whose shapes are vendored.
OPERATIONS = (
    "BatchCheckLayerAvailability", "BatchDeleteImage", "BatchGetImage",
    "BatchGetRepositoryScanningConfiguration", "CompleteLayerUpload", "CreatePullThroughCacheRule",
    "CreateRepository", "CreateRepositoryCreationTemplate", "DeleteLifecyclePolicy",
    "DeletePullThroughCacheRule", "DeleteRegistryPolicy", "DeleteRepository",
    "DeleteRepositoryCreationTemplate", "DeleteRepositoryPolicy", "DeregisterPullTimeUpdateExclusion",
    "DescribeImages", "DescribePullThroughCacheRules", "DescribeRegistry", "DescribeRepositories",
    "DescribeRepositoryCreationTemplates", "GetAccountSetting", "GetAuthorizationToken",
    "GetDownloadUrlForLayer", "GetLifecyclePolicy", "GetRegistryPolicy", "GetRegistryScanningConfiguration",
    "GetRepositoryPolicy", "InitiateLayerUpload", "ListImages", "ListPullTimeUpdateExclusions",
    "ListTagsForResource", "PutAccountSetting", "PutImage", "PutImageScanningConfiguration",
    "PutImageTagMutability", "PutLifecyclePolicy", "PutRegistryPolicy", "PutRegistryScanningConfiguration",
    "PutReplicationConfiguration", "RegisterPullTimeUpdateExclusion", "SetRepositoryPolicy", "TagResource",
    "UntagResource", "UpdatePullThroughCacheRule", "UpdateRepositoryCreationTemplate", "UploadLayerPart",
    "ValidatePullThroughCacheRule",
)

MEMBER_TRAITS = {"shape", "documentation", "deprecated", "deprecatedMessage"}
readable = request_shapes.record_check(MEMBER_TRAITS)


def main(argv: list[str] | None = None) -> int:
    return request_shapes.main(argv, script=__file__, model=MODEL, output=OUTPUT, description=__doc__,
                               results=True, sensitive=True, errors=True, check=readable, subset=OPERATIONS)


if __name__ == "__main__":
    sys.exit(main())
