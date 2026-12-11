#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/opensearch-cloudtrail-shapes.json from botocore's OpenSearch Service model.

CloudTrail records OpenSearch Service's configuration API calls, and `OpenSearchCloudTrailEvents` writes each
record's `requestParameters` and `responseElements` from the call's request and result. The file is
`request_shapes.build`'s, as Lambda's (`regen_lambda_cloudtrail_shapes.py`): each operation's input shape,
its result shape, every shape they reach with its type and the `sensitive` flag, and the members the model
locates in the path and the query with where each travels.

"All OpenSearch Service configuration API actions are logged by CloudTrail"
(https://docs.aws.amazon.com/opensearch-service/latest/developerguide/managedomains-cloudtrailauditing.html),
but only the calls Floci serves are recorded, so only those operations' shapes are vendored (`OPERATIONS`).
The Elasticsearch API's (2015-01-01) are `regen_es_cloudtrail_shapes.py`'s.

The model is botocore's `opensearch/2021-01-01/` (Apache-2.0, https://github.com/boto/botocore), located, in
order, at `--botocore-data`, the `local/aws/botocore` checkout, then the installed `botocore`
package, which `requirements.txt` pins so CI regenerates the same bytes.

Run from anywhere in the repo:
    python3 tools/aws/regen_opensearch_cloudtrail_shapes.py            # rewrite the vendored file in place
    python3 tools/aws/regen_opensearch_cloudtrail_shapes.py --check    # exit 1 when the vendored file is stale
"""
from __future__ import annotations

import sys
from pathlib import Path

import request_shapes
from request_shapes import REPO_ROOT

OUTPUT = REPO_ROOT / "src/main/resources/aws/opensearch-cloudtrail-shapes.json"
MODEL = Path("opensearch/2021-01-01")

# The OpenSearch API calls Floci serves, whose shapes are vendored.
OPERATIONS = (
    "AddTags", "CancelDomainConfigChange", "CancelServiceSoftwareUpdate", "CreateDomain", "CreateVpcEndpoint",
    "DeleteDomain", "DeleteVpcEndpoint", "DescribeDomain", "DescribeDomainAutoTunes",
    "DescribeDomainChangeProgress", "DescribeDomainConfig", "DescribeDomainHealth", "DescribeDomains",
    "DescribeDryRunProgress", "DescribeInstanceTypeLimits", "DescribeVpcEndpoints", "GetCompatibleVersions",
    "GetUpgradeHistory", "GetUpgradeStatus", "ListDomainNames", "ListInstanceTypeDetails", "ListTags",
    "ListVersions", "ListVpcEndpoints", "ListVpcEndpointsForDomain", "RemoveTags", "StartServiceSoftwareUpdate",
    "UpdateDomainConfig", "UpdateVpcEndpoint", "UpgradeDomain",
)

MEMBER_TRAITS = {"shape", "documentation", "location", "locationName", "deprecated", "deprecatedMessage",
                 "idempotencyToken"}
readable = request_shapes.record_check(MEMBER_TRAITS)


def main(argv: list[str] | None = None) -> int:
    return request_shapes.main(argv, script=__file__, model=MODEL, output=OUTPUT, description=__doc__,
                               results=True, sensitive=True, check=readable, subset=OPERATIONS, located=True)


if __name__ == "__main__":
    sys.exit(main())
