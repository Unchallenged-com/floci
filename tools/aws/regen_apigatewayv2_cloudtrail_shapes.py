#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/apigatewayv2-cloudtrail-shapes.json from botocore's API Gateway V2 model.

CloudTrail records API Gateway's API calls, those of its HTTP and WebSocket APIs included, under
`apigateway.amazonaws.com`, and `ApiGatewayCloudTrailEvents` writes each V2 call's `requestParameters` and
`responseElements` from the call's request and result. The file is `request_shapes.build`'s, as Scheduler's
(`regen_scheduler_cloudtrail_shapes.py`): each operation's input shape, its result shape, every shape they reach
with its type, and every error API Gateway V2 models, from the code it answers with to its shape's name.

"Amazon API Gateway logs all API Gateway actions as management events, except for TestInvokeAuthorizer and
TestInvokeMethod" (https://docs.aws.amazon.com/apigateway/latest/developerguide/cloudtrail.html), but only the
calls Floci serves are recorded, so only those operations' shapes are vendored (`OPERATIONS`).

API Gateway V2's JSON names every member as its `locationName` does (`"routeKey"` for `RouteKey`), and a record
writes it by that name, so the members its body carries are keyed by it (`json_names`); the members a request
carries in its path and its query are kept with the structure's `locations`. Beside the shape a member names,
`location` and `locationName` (where it travels and its name there) and `enum` say nothing of how a record types
or redacts a member. Any other stops the generation.

The model is botocore's `apigatewayv2/2018-11-29/` (Apache-2.0, https://github.com/boto/botocore), located, in
order, at `--botocore-data`, the `local/aws/botocore` checkout, then the installed `botocore` package, which
`requirements.txt` pins so CI regenerates the same bytes.

Run from anywhere in the repo:
    python3 tools/aws/regen_apigatewayv2_cloudtrail_shapes.py            # rewrite the vendored file in place
    python3 tools/aws/regen_apigatewayv2_cloudtrail_shapes.py --check    # exit 1 when the vendored file is stale
"""
from __future__ import annotations

import sys
from pathlib import Path

import request_shapes
from request_shapes import REPO_ROOT

OUTPUT = REPO_ROOT / "src/main/resources/aws/apigatewayv2-cloudtrail-shapes.json"
MODEL = Path("apigatewayv2/2018-11-29")

# The HTTP and WebSocket API calls Floci serves (ApiGatewayController's /v2 routes), whose shapes are vendored.
OPERATIONS = (
    "CreateApi", "CreateApiMapping", "CreateAuthorizer", "CreateDeployment", "CreateDomainName", "CreateIntegration",
    "CreateIntegrationResponse", "CreateModel", "CreateRoute", "CreateRouteResponse", "CreateStage", "CreateVpcLink",
    "DeleteApi", "DeleteApiMapping", "DeleteAuthorizer", "DeleteCorsConfiguration", "DeleteDeployment",
    "DeleteDomainName", "DeleteIntegration", "DeleteIntegrationResponse", "DeleteModel", "DeleteRoute",
    "DeleteRouteResponse", "DeleteStage", "DeleteVpcLink", "GetApi", "GetApiMapping", "GetApiMappings", "GetApis",
    "GetAuthorizer", "GetAuthorizers", "GetDeployment", "GetDeployments", "GetDomainName", "GetDomainNames",
    "GetIntegration", "GetIntegrationResponse", "GetIntegrationResponses", "GetIntegrations", "GetModel",
    "GetModelTemplate", "GetModels", "GetRoute", "GetRouteResponse", "GetRouteResponses", "GetRoutes", "GetStage",
    "GetStages", "GetTags", "GetVpcLink", "GetVpcLinks", "ImportApi", "ReimportApi", "TagResource", "UntagResource",
    "UpdateApi", "UpdateApiMapping", "UpdateAuthorizer", "UpdateDeployment", "UpdateDomainName", "UpdateIntegration",
    "UpdateIntegrationResponse", "UpdateModel", "UpdateRoute", "UpdateRouteResponse", "UpdateStage", "UpdateVpcLink",
)

MEMBER_TRAITS = {"shape", "documentation", "location", "locationName", "enum"}
readable = request_shapes.record_check(MEMBER_TRAITS)


def main(argv: list[str] | None = None) -> int:
    return request_shapes.main(argv, script=__file__, model=MODEL, output=OUTPUT, description=__doc__,
                               results=True, sensitive=True, errors=True, check=readable,
                               subset=OPERATIONS, located=True, json_names=True)


if __name__ == "__main__":
    sys.exit(main())
