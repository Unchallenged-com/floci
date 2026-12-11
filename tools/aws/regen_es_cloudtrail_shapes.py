#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/es-cloudtrail-shapes.json from botocore's Elasticsearch Service model.

OpenSearch Service still serves the Elasticsearch API (2015-01-01) beside the OpenSearch API, and "All
OpenSearch Service configuration API actions are logged by CloudTrail"
(https://docs.aws.amazon.com/opensearch-service/latest/developerguide/managedomains-cloudtrailauditing.html).
`OpenSearchCloudTrailEvents` writes the record of such a call from this file, which is
`request_shapes.build`'s, as the OpenSearch API's (`regen_opensearch_cloudtrail_shapes.py`): only the calls
Floci serves (`OPERATIONS`).

The model is botocore's `es/2015-01-01/` (Apache-2.0, https://github.com/boto/botocore), located, in
order, at `--botocore-data`, the `local/aws/botocore` checkout, then the installed `botocore`
package, which `requirements.txt` pins so CI regenerates the same bytes.

Run from anywhere in the repo:
    python3 tools/aws/regen_es_cloudtrail_shapes.py            # rewrite the vendored file in place
    python3 tools/aws/regen_es_cloudtrail_shapes.py --check    # exit 1 when the vendored file is stale
"""
from __future__ import annotations

import sys
from pathlib import Path

import regen_opensearch_cloudtrail_shapes as opensearch
import request_shapes
from request_shapes import REPO_ROOT

OUTPUT = REPO_ROOT / "src/main/resources/aws/es-cloudtrail-shapes.json"
MODEL = Path("es/2015-01-01")

# The Elasticsearch API calls Floci serves, whose shapes are vendored.
OPERATIONS = (
    "AddTags", "CreateElasticsearchDomain", "DeleteElasticsearchDomain", "DescribeElasticsearchDomain",
    "DescribeElasticsearchDomainConfig", "DescribeElasticsearchDomains", "ListDomainNames", "ListTags",
    "RemoveTags", "UpdateElasticsearchDomainConfig",
)


def main(argv: list[str] | None = None) -> int:
    return request_shapes.main(argv, script=__file__, model=MODEL, output=OUTPUT, description=__doc__,
                               results=True, sensitive=True, check=opensearch.readable, subset=OPERATIONS,
                               located=True)


if __name__ == "__main__":
    sys.exit(main())
