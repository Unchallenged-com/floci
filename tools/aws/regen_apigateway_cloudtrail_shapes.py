#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/apigateway-cloudtrail-shapes.json from botocore's API Gateway (REST APIs) model.

CloudTrail records API Gateway's API calls, and `ApiGatewayCloudTrailEvents` writes each REST API call's
`requestParameters` and `responseElements` from the call's request and result. The file is
`request_shapes.build`'s, as Scheduler's (`regen_scheduler_cloudtrail_shapes.py`): each operation's input shape,
its result shape, every shape they reach with its type, and every error API Gateway models, from the code it
answers with to its shape's name.

"Amazon API Gateway logs all API Gateway actions as management events, except for TestInvokeAuthorizer and
TestInvokeMethod" (https://docs.aws.amazon.com/apigateway/latest/developerguide/cloudtrail.html), but only the
calls Floci serves are recorded, so only those operations' shapes are vendored (`OPERATIONS`).

A record writes the members a call carries in its path and its query as members (`"restApiId"`), so those
are kept with the structure's `locations`; the body it writes as sent, under the call's own name
(`"createRestApiInput"`), so the body members' shapes are not what it is read by. Beside the shape a member
names, `location` and `locationName` (where it travels) say nothing of how a record types a member. Any other
stops the generation.

The model is botocore's `apigateway/2015-07-09/` (Apache-2.0, https://github.com/boto/botocore), located, in
order, at `--botocore-data`, the `local/aws/botocore` checkout, then the installed `botocore` package, which
`requirements.txt` pins so CI regenerates the same bytes.

Run from anywhere in the repo:
    python3 tools/aws/regen_apigateway_cloudtrail_shapes.py            # rewrite the vendored file in place
    python3 tools/aws/regen_apigateway_cloudtrail_shapes.py --check    # exit 1 when the vendored file is stale
"""
from __future__ import annotations

import sys
from pathlib import Path

import request_shapes
from request_shapes import REPO_ROOT

OUTPUT = REPO_ROOT / "src/main/resources/aws/apigateway-cloudtrail-shapes.json"
MODEL = Path("apigateway/2015-07-09")

# The REST API calls Floci serves (ApiGatewayController, and the tagging SharedTagsController serves), whose
# shapes are vendored.
OPERATIONS = (
    "CreateApiKey", "CreateAuthorizer", "CreateBasePathMapping", "CreateDeployment", "CreateDocumentationPart",
    "CreateDomainName", "CreateModel", "CreateRequestValidator", "CreateResource", "CreateRestApi", "CreateStage",
    "CreateUsagePlan", "CreateUsagePlanKey", "CreateVpcLink", "DeleteApiKey", "DeleteAuthorizer",
    "DeleteBasePathMapping", "DeleteDeployment", "DeleteDocumentationPart", "DeleteDomainName",
    "DeleteGatewayResponse", "DeleteIntegration", "DeleteIntegrationResponse", "DeleteMethod",
    "DeleteMethodResponse", "DeleteModel", "DeleteRequestValidator", "DeleteResource", "DeleteRestApi",
    "DeleteStage", "DeleteUsagePlan", "DeleteUsagePlanKey", "DeleteVpcLink", "FlushStageAuthorizersCache",
    "GetAccount", "GetApiKey", "GetApiKeys", "GetAuthorizer", "GetAuthorizers", "GetBasePathMapping",
    "GetBasePathMappings", "GetDeployment", "GetDeployments", "GetDocumentationPart", "GetDocumentationParts",
    "GetDomainName", "GetDomainNames", "GetExport", "GetGatewayResponse", "GetGatewayResponses", "GetIntegration",
    "GetIntegrationResponse", "GetMethod", "GetMethodResponse", "GetModel", "GetModelTemplate", "GetModels",
    "GetRequestValidator", "GetRequestValidators", "GetResource", "GetResources", "GetRestApi", "GetRestApis",
    "GetStage", "GetStages", "GetTags", "GetUsage", "GetUsagePlan", "GetUsagePlanKey", "GetUsagePlanKeys",
    "GetUsagePlans", "GetVpcLink", "GetVpcLinks", "ImportApiKeys", "ImportRestApi", "PutGatewayResponse",
    "PutIntegration", "PutIntegrationResponse", "PutMethod", "PutMethodResponse", "PutRestApi", "TagResource",
    "UntagResource", "UpdateAccount", "UpdateApiKey", "UpdateAuthorizer", "UpdateBasePathMapping",
    "UpdateDeployment", "UpdateDocumentationPart", "UpdateDomainName", "UpdateGatewayResponse", "UpdateIntegration",
    "UpdateIntegrationResponse", "UpdateMethod", "UpdateMethodResponse", "UpdateModel", "UpdateRequestValidator",
    "UpdateResource", "UpdateRestApi", "UpdateStage", "UpdateUsagePlan", "UpdateVpcLink",
)

MEMBER_TRAITS = {"shape", "documentation", "location", "locationName"}
readable = request_shapes.record_check(MEMBER_TRAITS)


def main(argv: list[str] | None = None) -> int:
    return request_shapes.main(argv, script=__file__, model=MODEL, output=OUTPUT, description=__doc__,
                               results=True, sensitive=True, errors=True, check=readable,
                               subset=OPERATIONS, located=True)


if __name__ == "__main__":
    sys.exit(main())
