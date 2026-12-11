#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/ecs-cloudtrail-shapes.json from botocore's ECS model.

CloudTrail records Amazon ECS's API calls, and `EcsCloudTrailEvents` writes each record's
`requestParameters` and `responseElements` from the call's request and result. The file is
`request_shapes.build`'s, as CloudWatch Logs's (`regen_logs_cloudtrail_shapes.py`): each operation's
input shape, its result shape, every shape they reach with its type and the `sensitive` flag, and every
error ECS models, from the code it answers with to its shape's name.

"Amazon Elastic Container Service logs all Amazon ECS control plane operations as management events"
(https://docs.aws.amazon.com/AmazonECS/latest/developerguide/logging-using-cloudtrail.html), but only
the calls Floci serves are recorded, so only those operations' shapes are vendored (`OPERATIONS`).

ECS's model is a JSON one whose member names are the names its JSON gives them (`"clusterName"`).
Beside the shape a member names, these member traits say nothing of how a record names, types or
redacts it: a deprecation, which leaves the member as it is, `box`, which only says the member has no
default value, and `idempotencyToken`, which only says an SDK fills the member in when the caller does
not. Any other stops the generation.

The model is botocore's `ecs/2014-11-13/` (Apache-2.0, https://github.com/boto/botocore), located, in
order, at `--botocore-data`, the `local/aws/botocore` checkout, then the installed `botocore`
package, which `requirements.txt` pins so CI regenerates the same bytes.

Run from anywhere in the repo:
    python3 tools/aws/regen_ecs_cloudtrail_shapes.py            # rewrite the vendored file in place
    python3 tools/aws/regen_ecs_cloudtrail_shapes.py --check    # exit 1 when the vendored file is stale
"""
from __future__ import annotations

import sys
from pathlib import Path

import request_shapes
from request_shapes import REPO_ROOT

OUTPUT = REPO_ROOT / "src/main/resources/aws/ecs-cloudtrail-shapes.json"
MODEL = Path("ecs/2014-11-13")

# The ECS calls Floci serves (EcsJsonHandler), whose shapes are vendored.
OPERATIONS = (
    "CreateCapacityProvider", "CreateCluster", "CreateService", "CreateTaskSet", "DeleteAccountSetting",
    "DeleteAttributes", "DeleteCapacityProvider", "DeleteCluster", "DeleteService", "DeleteTaskDefinitions",
    "DeleteTaskSet", "DeregisterContainerInstance", "DeregisterTaskDefinition", "DescribeCapacityProviders",
    "DescribeClusters", "DescribeContainerInstances", "DescribeServiceDeployments", "DescribeServiceRevisions",
    "DescribeServices", "DescribeTaskDefinition", "DescribeTaskSets", "DescribeTasks", "DiscoverPollEndpoint",
    "ExecuteCommand", "GetTaskProtection", "ListAccountSettings", "ListAttributes", "ListClusters",
    "ListContainerInstances", "ListServiceDeployments", "ListServices", "ListServicesByNamespace",
    "ListTagsForResource", "ListTaskDefinitionFamilies", "ListTaskDefinitions", "ListTasks", "PutAccountSetting",
    "PutAccountSettingDefault", "PutAttributes", "PutClusterCapacityProviders", "RegisterContainerInstance",
    "RegisterTaskDefinition", "RunTask", "StartTask", "StopTask", "SubmitAttachmentStateChanges",
    "SubmitContainerStateChange", "SubmitTaskStateChange", "TagResource", "UntagResource",
    "UpdateCapacityProvider", "UpdateCluster", "UpdateClusterSettings", "UpdateContainerAgent",
    "UpdateContainerInstancesState", "UpdateService", "UpdateServicePrimaryTaskSet", "UpdateTaskProtection",
    "UpdateTaskSet",
)

MEMBER_TRAITS = {"shape", "documentation", "deprecated", "deprecatedMessage", "deprecatedSince", "box",
                 "idempotencyToken"}
readable = request_shapes.record_check(MEMBER_TRAITS)


def main(argv: list[str] | None = None) -> int:
    return request_shapes.main(argv, script=__file__, model=MODEL, output=OUTPUT, description=__doc__,
                               results=True, sensitive=True, errors=True, check=readable, subset=OPERATIONS)


if __name__ == "__main__":
    sys.exit(main())
