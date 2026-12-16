#!/usr/bin/env python3
"""Regenerate src/main/resources/aws/<service>-cloudtrail-events.json: which of a service's calls
CloudTrail records as management events, which as data events, and which of them are read-only.

Which calls are management events is each service's guide's, which no machine-readable source
carries, so it stays in SERVICES below, as the guide lists them:

- SQS (https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/logging-using-cloudtrail.html):
  "Amazon SQS logs the following control plane operations to CloudTrail as management events".
  Its data events are the "Data APIs logged to CloudTrail" of the `AWS::SQS::Queue` resource type,
  which a trail logs only when an advanced event selector selects them.
- Secrets Manager (https://docs.aws.amazon.com/secretsmanager/latest/userguide/cloudtrail_log_entries.html):
  "AWS Secrets Manager writes entries to your AWS CloudTrail log for all Secrets Manager
  operations", followed by the entries its operations generate.
- KMS (https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html): "CloudTrail
  logs all AWS KMS operations", so every operation of botocore's KMS model.
- CloudWatch Logs (https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/logging_cw_api_calls_cwl.html):
  "CloudWatch Logs supports logging the following actions as events in CloudTrail log files", followed
  by the list. `PutLogEvents` is not in it.
- AWS Config (https://docs.aws.amazon.com/config/latest/developerguide/log-api-calls.html): "All AWS
  Config operations are logged by CloudTrail", so every call; the file lists the ones Floci serves, which
  regen_config_cloudtrail_shapes.py vendors the shapes of.
- EC2 (https://docs.aws.amazon.com/AWSEC2/latest/APIReference/using-cloudtrail.html): "All Amazon EC2
  API actions are logged as management events", so every operation of botocore's EC2 model that the
  service reference publishes (an operation it does not publish has no access level to read).
- CloudWatch (https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/logging_cw_api_calls.html): "CloudWatch
  supports logging the following actions as events in CloudTrail log files", followed by the list, whose
  `DeleteAlarmActions` is no CloudWatch action: records of `DeleteAlarms` (2024) show it is that call.
  `PutMetricData`, `GetMetricData` and the other metric calls are data events.
- RDS (https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html): "All Amazon
  RDS actions are logged by CloudTrail", so every operation of botocore's RDS model. Neptune and DocumentDB
  calls are "logged as calls made to the Amazon RDS API" (their guides' CloudTrail pages), under these names.
- CloudFormation (https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-api-logging-cloudtrail.html):
  "All CloudFormation actions are logged by CloudTrail and are documented in the AWS CloudFormation API
  Reference", so every operation of botocore's CloudFormation model.
- EventBridge (https://docs.aws.amazon.com/eventbridge/latest/userguide/logging-using-cloudtrail.html):
  "All Amazon EventBridge API operations except PutEvents and PutPartnerEvents are control plane
  operations", so every other operation of botocore's EventBridge model (`events/2015-10-07/`).
  `PutEvents` is the data event of the `AWS::Events::EventBus` resource type; Floci serves no
  `PutPartnerEvents`.
- Elastic Load Balancing (https://docs.aws.amazon.com/elasticloadbalancing/latest/userguide/cloudtrail-logs.html):
  "Elastic Load Balancing logs control plane operations as management events", listed by the API reference,
  so every operation of botocore's `elbv2` model (API version 2015-12-01). The file is named after the IAM
  service prefix, which the 2012-06-01 API of Classic Load Balancers shares.
- Lambda (https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html): "Lambda supports
  logging the following actions as management events in CloudTrail log files", followed by the list.
  A record names most of them with the API version they are served under (`CreateFunction20150331`),
  which the file carries as `eventNames`: "the `eventName` might include date and version information,
  but it is still referring to the same public API action". Its data event is `Invoke`, of the
  `AWS::Lambda::Function` resource type.
- Amazon Cognito user pools (https://docs.aws.amazon.com/cognito/latest/developerguide/logging-using-cloudtrail.html):
  "Amazon Cognito supports logging for all of the actions listed on the User pool actions page as events in
  CloudTrail log files" and "logs user pool events to CloudTrail as management events". The file lists the
  ones Floci serves that the Service Reference publishes, which regen_cognito_idp_cloudtrail_shapes.py vendors
  the shapes of; the WebAuthn calls and GetUserAuthFactors, which it does not publish, have no access level
  to read.
- Kinesis Data Streams (https://docs.aws.amazon.com/streams/latest/dev/logging-using-cloudtrail.html):
  "CloudTrail captures all API calls for Kinesis Data Streams as events", and the guide lists the
  actions it logs. Records of 2026 write GetRecords, GetShardIterator, PutRecord, PutRecords and
  SubscribeToShard as data events (`"eventCategory": "Data"`), and as management events the guide's
  others and DescribeStreamSummary, ListShards, the resource policy and generic tag calls,
  UpdateMaxRecordSize, DescribeLimits and DescribeAccountSettings, which it leaves out. The file lists
  the management and data events Floci serves, which regen_kinesis_cloudtrail_shapes.py vendors the
  shapes of. Those records show every data event read-only, PutRecord and PutRecords included.
- Organizations (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_cloudtrail-integration.html):
  "All AWS Organizations actions are logged by CloudTrail", so every call; the file lists the ones Floci
  serves, which regen_organizations_cloudtrail_shapes.py vendors the shapes of.
- Account Management (https://docs.aws.amazon.com/accounts/latest/reference/monitoring-cloudtrail.html):
  "AWS CloudTrail logs all Account Management API operations", so every call; the file lists the ones
  Floci serves, which regen_account_cloudtrail_shapes.py vendors the shapes of.
- ECS (https://docs.aws.amazon.com/AmazonECS/latest/developerguide/logging-using-cloudtrail.html): "Amazon
  Elastic Container Service logs all Amazon ECS control plane operations as management events", so every
  call but the data events the guide lists (Poll, StartTelemetrySession, PutSystemLogEvents), none of
  which botocore models; the file lists the ones Floci serves, which regen_ecs_cloudtrail_shapes.py vendors
  the shapes of.
- EC2 Instance Connect (https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html, "Audit
  connections made using EC2 Instance Connect"): the event history shows "the events that correspond to the
  SendSSHPublicKey API calls" under the event source `ec2-instance-connect.amazonaws.com`, and records of
  SendSerialConsoleSSHPublicKey (November 2024) show it a management event too. OpenTunnel, which the
  EC2 Instance Connect Endpoint guide lists, is not an API call Floci records here.
- Systems Manager (https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-cloudtrail-logs.html):
  "Systems Manager logs all control plane operations to CloudTrail as management events", so every
  operation of botocore's SSM model Floci serves. CreateControlChannel, OpenControlChannel and
  RequestManagedInstanceRoleToken are data events.
- SNS (https://docs.aws.amazon.com/sns/latest/dg/logging-using-cloudtrail.html): "AWS SNS logs the following
  SNS control plane operations to CloudTrail as management events", followed by the list. `Publish` and
  `PublishBatch` are data events of the `AWS::SNS::Topic` and `AWS::SNS::PlatformEndpoint` resource types.
- IAM Identity Center (`sso`) and the Identity Store (`identitystore`)
  (https://docs.aws.amazon.com/singlesignon/latest/userguide/sso-info-in-cloudtrail.html): "The following
  list contains the CloudTrail events that the public IAM Identity Center operations emit with the
  sso.amazonaws.com event source", and the same for the public Identity Store operations and
  identitystore.amazonaws.com, followed by each list. IAM Identity Center's operations the list does not
  name are recorded too: "CloudTrail captures API calls for IAM Identity Center as events"
  (https://docs.aws.amazon.com/singlesignon/latest/userguide/logging-using-cloudtrail.html).
- Route 53 (https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/logging-using-cloudtrail.html): "All
  Route 53 actions are logged by CloudTrail", Route 53 Resolver's among them (the page's example records
  CreateResolverEndpoint from `route53resolver.amazonaws.com`), so every call; each file lists the ones
  Floci serves, which regen_route53_cloudtrail_shapes.py and regen_route53resolver_cloudtrail_shapes.py
  vendor the shapes of.
- Amazon Bedrock (https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html): it
  "logs Amazon Bedrock Runtime API operations (`InvokeModel`, `InvokeModelWithResponseStream`, `Converse`,
  and `ConverseStream`) as management events" and "the remainder of Amazon Bedrock API operations as
  management events"; the file lists the ones Floci serves, which regen_bedrock_cloudtrail_shapes.py
  vendors the shapes of.
- GuardDuty (https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html): "CloudTrail
  logs all the GuardDuty API operations", so every call; the file lists the ones Floci serves, which
  regen_guardduty_cloudtrail_shapes.py vendors the shapes of.
- AWS Backup (https://docs.aws.amazon.com/aws-backup/latest/devguide/logging-using-cloudtrail.html):
  "CloudTrail captures all API calls for AWS Backup as events", so every call Floci serves, under its
  own name, as the guide's examples record StartBackupJob and DeleteRecoveryPoint. The events the
  guide lists by name are the ones AWS Backup logs on its own (`AwsServiceEvent`), not API calls.
- OpenSearch Service (https://docs.aws.amazon.com/opensearch-service/latest/developerguide/managedomains-cloudtrailauditing.html):
  "All OpenSearch Service configuration API actions are logged by CloudTrail", the OpenSearch API
  (2021-01-01) and the Elasticsearch API (2015-01-01) alike, both signed for `es`; calls to a domain's own
  endpoint (`_search`, `_bulk`) are not. The file lists the configuration calls Floci serves, which
  regen_opensearch_cloudtrail_shapes.py and regen_es_cloudtrail_shapes.py vendor the shapes of.
- EKS (https://docs.aws.amazon.com/eks/latest/userguide/logging-using-cloudtrail.html): "CloudTrail
  captures all API calls for Amazon EKS as events", so every call; the file lists the ones Floci serves.
- ECR (https://docs.aws.amazon.com/AmazonECR/latest/userguide/logging-using-cloudtrail.html): "All Amazon
  ECR API actions are logged by CloudTrail", so every call; the file lists the ones Floci serves, which
  regen_ecr_cloudtrail_shapes.py vendors the shapes of.
- Step Functions (https://docs.aws.amazon.com/step-functions/latest/dg/procedure-cloud-trail.html): the
  calls its guide lists under "Management events in CloudTrail"; the file lists the ones Floci serves,
  which regen_states_cloudtrail_shapes.py vendors the shapes of. StartSyncExecution and GetActivityTask
  are data events.
- EventBridge Scheduler (https://docs.aws.amazon.com/scheduler/latest/UserGuide/logging-using-cloudtrail.html):
  "All EventBridge Scheduler API actions are logged by CloudTrail", so every call; the file lists the ones
  Floci serves, which regen_scheduler_cloudtrail_shapes.py vendors the shapes of.
- API Gateway (https://docs.aws.amazon.com/apigateway/latest/developerguide/cloudtrail.html): "Amazon API Gateway
  logs all API Gateway actions as management events, except for TestInvokeAuthorizer and TestInvokeMethod", its
  REST APIs' and its HTTP and WebSocket APIs' (records of 2026 show both under `apigateway.amazonaws.com`); the
  file lists the ones Floci serves, which regen_apigateway_cloudtrail_shapes.py and
  regen_apigatewayv2_cloudtrail_shapes.py vendor the shapes of.
- Amazon EC2 Auto Scaling (https://docs.aws.amazon.com/autoscaling/ec2/userguide/logging-using-cloudtrail.html):
  "Amazon EC2 Auto Scaling logs all Auto Scaling control plane operations as management events"; the file
  lists the ones Floci serves, which regen_autoscaling_cloudtrail_shapes.py vendors the shapes of.
- DynamoDB (https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/logging-using-cloudtrail.html):
  "CloudTrail captures all API calls for DynamoDB as events", and "The following API actions are
  logged by default as events in CloudTrail files", followed by the DynamoDB and DynamoDB Streams
  lists. Its data events are the guide's "DynamoDB data plane events in CloudTrail", the item calls,
  PartiQL, transactions, `SearchVectors` and the Streams reads (`GetRecords`, `GetShardIterator`);
  every other call Floci serves is a management event,
  those lists' and the ones they leave out (`UpdateContinuousBackups`, `ExportTableToPointInTime`,
  `PutResourcePolicy`, ...). The list's reserved capacity, Application Auto Scaling and DAX calls are
  not DynamoDB API operations, so they are not in it here.
- Application Auto Scaling (https://docs.aws.amazon.com/autoscaling/application/userguide/logging-using-cloudtrail.html):
  "Application Auto Scaling logs all Application Auto Scaling control plane operations as management events";
  the file lists the ones Floci serves, which regen_application_autoscaling_cloudtrail_shapes.py vendors the
  shapes of.

Which of them are read-only is the access level AWS's Service Reference gives each action, read as
`regen_iam_action_resources.py` reads IAM's: an action with none of the Write, Permissions
management or Tagging properties is one CloudTrail "considers ... read-only"
(https://servicereference.us-east-1.amazonaws.com/v1/<service>/<service>.json). That endpoint is
live, so a fresh generation can differ from a vendored file only when AWS changes an access level.
A call the reference authorizes under other actions (`reference_actions`) is read-only when every one
of them is. A service guide can also show calls read-only whose access level is Write: KMS's cryptographic
operations, which its log entry examples record with `"readOnly": true`. SERVICES lists those, and
the calls the reference does not publish that records show read-only (DynamoDB's `TransactGetItems`).
The reference authorizes API Gateway's calls by their HTTP method (`apigateway:GET`, `apigateway:POST`) rather
than by name, so one of its calls is read-only when the action of the method its route takes in botocore's model
(the vendored `rest-routes.json`) is; SERVICES names those models (`route_models`).


- `--check` is offline and structural: each file lists exactly its service's management events and
  data events, sorted, none both, its read-only actions are among them, and the anchors SERVICES gives (a read that is
  read-only, a write that is not) hold.
- `--verify` needs the network: every management and data event is an action the reference publishes, and
  the read-only list is the one the reference gives.

Run from anywhere in the repo:
    python3 tools/aws/regen_cloudtrail_events.py           # rewrite every vendored file in place
    python3 tools/aws/regen_cloudtrail_events.py --check   # offline: shape of the vendored files
    python3 tools/aws/regen_cloudtrail_events.py --verify  # online: the access levels are AWS's (2: unreachable)
    python3 tools/aws/regen_cloudtrail_events.py --service sqs --source <file>  # one service, from a saved copy
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from regen_iam_action_resources import read_only_actions_from
from regen_partitions import resolve_botocore_data
from request_shapes import load_model

REPO_ROOT = Path(__file__).resolve().parents[2]
RESOURCES = REPO_ROOT / "src/main/resources/aws"
REST_ROUTES = RESOURCES / "rest-routes.json"
REFERENCE_URL = "https://servicereference.us-east-1.amazonaws.com/v1/{service}/{service}.json"
FETCH_TIMEOUT_SECONDS = 30


@dataclass(frozen=True)
class Service:
    """A service's guide, the calls it lists as management events, and the access levels to keep."""

    guide: str
    management_events: tuple[str, ...]
    # Read-only or not, whichever way the reference says, for a read and a write the file must carry.
    read_only_anchors: dict[str, bool]
    # Calls the guide shows read-only although the reference gives them a mutating access level.
    read_only_operations: tuple[str, ...] = ()
    # Calls the reference authorizes under other action names, rather than their own.
    reference_actions: dict[str, tuple[str, ...]] = field(default_factory=dict)
    # The name a call's record gives it, where it is not the call's own.
    event_names: dict[str, str] = field(default_factory=dict)
    # The botocore models, in rest-routes.json, whose routes' HTTP methods name the actions the reference
    # authorizes the calls under, for a service authorized by method.
    route_models: tuple[str, ...] = ()
    # A botocore model whose every operation the reference publishes is a management event, in place of
    # management_events.
    model: str | None = None
    # The calls the guide lists as data events, which a trail records only when a selector selects them.
    data_events: tuple[str, ...] = ()


SERVICES: dict[str, Service] = {
    "bedrock": Service(
        guide="https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html",
        # The calls Floci serves, control plane and runtime. InvokeModelWithResponseStream, which Floci
        # answers as unsupported, is left out. Records since 2024 name each by its own name (InvokeModel,
        # ConverseStream, UpdateGuardrail, DeleteGuardrail, ListGuardrails).
        management_events=(
            "Converse", "ConverseStream", "CreateGuardrail", "CreateGuardrailVersion", "CreateInferenceProfile",
            "DeleteEnforcedGuardrailConfiguration", "DeleteGuardrail", "DeleteInferenceProfile",
            "DeleteResourcePolicy", "GetFoundationModel", "GetGuardrail", "GetInferenceProfile",
            "GetResourcePolicy", "InvokeModel", "ListEnforcedGuardrailsConfiguration", "ListFoundationModels",
            "ListGuardrails", "ListInferenceProfiles", "ListTagsForResource", "PutEnforcedGuardrailConfiguration",
            "PutResourcePolicy", "TagResource", "UntagResource", "UpdateGuardrail",
        ),
        # InvokeModel's 2024 record and ListGuardrails' 2025 one carry "readOnly": true, UpdateGuardrail's
        # and DeleteGuardrail's (2025) "readOnly": false.
        read_only_anchors={"InvokeModel": True, "Converse": True, "ListGuardrails": True,
                           "DeleteGuardrail": False},
        # Converse "requires permission for the bedrock:InvokeModel action"
        # (https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html), ConverseStream
        # "for the bedrock:InvokeModelWithResponseStream action"
        # (https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ConverseStream.html).
        reference_actions={"Converse": ("InvokeModel",), "ConverseStream": ("InvokeModelWithResponseStream",)},
    ),
    "sqs": Service(
        guide="https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/logging-using-cloudtrail.html",
        management_events=(
            "AddPermission",
            "CancelMessageMoveTask",
            "CreateQueue",
            "DeleteQueue",
            "ListMessageMoveTasks",
            "PurgeQueue",
            "RemovePermission",
            "SetQueueAttributes",
            "StartMessageMoveTask",
            "TagQueue",
            "UntagQueue",
        ),
        read_only_anchors={"ListMessageMoveTasks": True, "DeleteQueue": False, "ReceiveMessage": True,
                           "SendMessage": False},
        # The guide's "Data APIs logged to CloudTrail" for the AWS::SQS::Queue resource type.
        data_events=(
            "ChangeMessageVisibility", "ChangeMessageVisibilityBatch", "DeleteMessage", "DeleteMessageBatch",
            "GetQueueAttributes", "GetQueueUrl", "ListDeadLetterSourceQueues", "ListQueues", "ListQueueTags",
            "ReceiveMessage", "SendMessage", "SendMessageBatch",
        ),
        # A batch call's required permission is its single call's: "The permission required to use this
        # action is sqs:SendMessage" (SendMessageBatch, ChangeMessageVisibilityBatch, DeleteMessageBatch in the
        # Amazon SQS API Reference, each naming its single call).
        reference_actions={"ChangeMessageVisibilityBatch": ("ChangeMessageVisibility",),
                           "DeleteMessageBatch": ("DeleteMessage",), "SendMessageBatch": ("SendMessage",)},
    ),
    "dynamodb": Service(
        guide="https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/logging-using-cloudtrail.html",
        # The guide's Amazon DynamoDB list, its DynamoDB Streams one, then the other calls Floci serves that
        # its data plane list leaves out (docs/services/dynamodb.md).
        management_events=(
            "CreateBackup", "CreateGlobalTable", "CreateTable", "DeleteBackup", "DeleteTable", "DescribeBackup",
            "DescribeContinuousBackups", "DescribeGlobalTable", "DescribeLimits", "DescribeTable",
            "DescribeTimeToLive", "ListBackups", "ListGlobalTables", "ListTables", "ListTagsOfResource",
            "RestoreTableFromBackup", "RestoreTableToPointInTime", "TagResource", "UntagResource",
            "UpdateGlobalTable", "UpdateTable", "UpdateTimeToLive",
            "DescribeStream", "ListStreams",
            "DeleteResourcePolicy", "DescribeContributorInsights", "DescribeEndpoints", "DescribeExport",
            "DescribeImport", "DescribeKinesisStreamingDestination", "DisableKinesisStreamingDestination",
            "EnableKinesisStreamingDestination", "ExportTableToPointInTime", "GetResourcePolicy", "ImportTable",
            "ListContributorInsights", "ListExports", "ListImports", "PutResourcePolicy", "UpdateContinuousBackups",
            "UpdateContributorInsights", "UpdateKinesisStreamingDestination",
        ),
        read_only_anchors={"DescribeTable": True, "DescribeStream": True, "DeleteTable": False, "GetItem": True,
                           "GetRecords": True, "PutItem": False, "ExecuteStatement": False},
        # The guide's "DynamoDB data plane events in CloudTrail": its Amazon DynamoDB list, then its DynamoDB
        # Streams one.
        data_events=(
            "BatchExecuteStatement", "BatchGetItem", "BatchWriteItem", "DeleteItem", "ExecuteStatement",
            "ExecuteTransaction", "GetItem", "PutItem", "Query", "Scan", "SearchVectors", "TransactGetItems",
            "TransactWriteItems", "UpdateItem",
            "GetRecords", "GetShardIterator",
        ),
        # Records of 2026 show TransactGetItems read-only; the reference publishes no action of its name.
        read_only_operations=("TransactGetItems",),
        # PartiQL calls are authorized under "dynamodb:PartiQLSelect", "dynamodb:PartiQLInsert",
        # "dynamodb:PartiQLUpdate" and "dynamodb:PartiQLDelete" (ql-iam.html), the transactions under the item
        # calls they make (transaction-apis-iam.html). None of those makes a PartiQL call read-only: records of
        # 2026 show every one, SELECT included, with "readOnly": false.
        reference_actions={
            "BatchExecuteStatement": ("PartiQLSelect", "PartiQLInsert", "PartiQLUpdate", "PartiQLDelete"),
            "ExecuteStatement": ("PartiQLSelect", "PartiQLInsert", "PartiQLUpdate", "PartiQLDelete"),
            "ExecuteTransaction": ("PartiQLSelect", "PartiQLInsert", "PartiQLUpdate", "PartiQLDelete"),
            "TransactGetItems": ("GetItem",),
            "TransactWriteItems": ("PutItem", "UpdateItem", "DeleteItem", "ConditionCheckItem"),
        },
    ),
    "cloudformation": Service(
        guide="https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-api-logging-cloudtrail.html",
        # Every operation of botocore's CloudFormation model, each of which the Service Reference publishes.
        management_events=(
            "ActivateOrganizationsAccess", "ActivateType", "BatchDescribeTypeConfigurations", "CancelUpdateStack",
            "ContinueUpdateRollback", "CreateChangeSet", "CreateGeneratedTemplate", "CreateStack",
            "CreateStackInstances", "CreateStackRefactor", "CreateStackSet", "DeactivateOrganizationsAccess",
            "DeactivateType", "DeleteChangeSet", "DeleteGeneratedTemplate", "DeleteStack", "DeleteStackInstances",
            "DeleteStackSet", "DeregisterType", "DescribeAccountLimits", "DescribeChangeSet", "DescribeChangeSetHooks",
            "DescribeEvents", "DescribeGeneratedTemplate", "DescribeOrganizationsAccess", "DescribePublisher",
            "DescribeResourceScan", "DescribeStackDriftDetectionStatus", "DescribeStackEvents",
            "DescribeStackInstance", "DescribeStackRefactor", "DescribeStackResource", "DescribeStackResourceDrifts",
            "DescribeStackResources", "DescribeStackSet", "DescribeStackSetOperation", "DescribeStacks",
            "DescribeType", "DescribeTypeRegistration", "DetectStackDrift", "DetectStackResourceDrift",
            "DetectStackSetDrift", "EstimateTemplateCost", "ExecuteChangeSet", "ExecuteStackRefactor",
            "GetGeneratedTemplate", "GetHookResult", "GetStackPolicy", "GetTemplate", "GetTemplateSummary",
            "ImportStacksToStackSet", "ListChangeSets", "ListExports", "ListGeneratedTemplates", "ListHookResults",
            "ListImports", "ListResourceScanRelatedResources", "ListResourceScanResources", "ListResourceScans",
            "ListStackInstanceResourceDrifts", "ListStackInstances", "ListStackRefactorActions", "ListStackRefactors",
            "ListStackResources", "ListStackSetAutoDeploymentTargets", "ListStackSetOperationResults",
            "ListStackSetOperations", "ListStackSets", "ListStacks", "ListTypeRegistrations", "ListTypeVersions",
            "ListTypes", "PublishType", "RecordHandlerProgress", "RegisterPublisher", "RegisterType", "RemoveAlias",
            "RollbackStack", "SetAlias", "SetStackPolicy", "SetTypeConfiguration", "SetTypeDefaultVersion",
            "SignalResource", "StartResourceScan", "StopStackSetOperation", "TestType", "UpdateGeneratedTemplate",
            "UpdateStack", "UpdateStackInstances", "UpdateStackSet", "UpdateTerminationProtection", "ValidateTemplate",
        ),
        read_only_anchors={"DescribeStacks": True, "ListStacks": True, "CreateStack": False, "DeleteStack": False},
    ),
    "cloudwatch": Service(
        guide="https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/logging_cw_api_calls.html",
        # The guide's list, with DeleteAlarms for its DeleteAlarmActions, which is no CloudWatch action:
        # DeleteAlarms is recorded as a management event (2024 records of a call and of a refusal).
        management_events=(
            "DeleteAlarms", "DeleteAnomalyDetector", "DeleteDashboards", "DeleteInsightRules",
            "DeleteMetricDataQueryDefinition", "DeleteMetricStream", "DescribeAlarmHistory", "DescribeAlarms",
            "DescribeAlarmsForMetric", "DescribeAnomalyDetectors", "DescribeInsightRules",
            "DisableAlarmActions", "DisableInsightRules", "EnableAlarmActions", "EnableInsightRules",
            "GetDashboard", "GetInsightRuleReport", "GetMetricDataQueryDefinition", "GetMetricStream",
            "ListDashboards", "ListManagedInsightRules", "ListMetricDataQueryDefinitions", "ListMetricStreams",
            "ListTagsForResource", "PutAnomalyDetector", "PutCompositeAlarm", "PutDashboard", "PutInsightRule",
            "PutLogAlarm", "PutManagedInsightRules", "PutMetricAlarm", "PutMetricDataQueryDefinition",
            "PutMetricStream", "SetAlarmState", "StartMetricStreams", "StopMetricStreams", "TagResource",
            "UntagResource",
        ),
        read_only_anchors={"DescribeAlarms": True, "DeleteAlarms": False},
    ),
    "config": Service(
        guide="https://docs.aws.amazon.com/config/latest/developerguide/log-api-calls.html",
        # Every AWS Config call is a management event; these are the ones Floci serves. Records name each by
        # its own name (the guide's DeleteDeliveryChannel and PutConfigurationRecorder examples, a
        # StopConfigurationRecorder record of 2024).
        management_events=(
            "DeleteAggregationAuthorization", "DeleteConfigRule", "DeleteConfigurationAggregator",
            "DeleteConfigurationRecorder", "DeleteConformancePack", "DeleteDeliveryChannel",
            "DeleteEvaluationResults", "DeleteRetentionConfiguration", "DescribeAggregationAuthorizations",
            "DescribeComplianceByConfigRule", "DescribeComplianceByResource", "DescribeConfigRuleEvaluationStatus",
            "DescribeConfigRules", "DescribeConfigurationAggregators", "DescribeConfigurationRecorderStatus",
            "DescribeConfigurationRecorders", "DescribeConformancePackStatus", "DescribeConformancePacks",
            "DescribeDeliveryChannels", "DescribeRetentionConfigurations", "GetComplianceDetailsByConfigRule",
            "GetComplianceDetailsByResource", "GetComplianceSummaryByConfigRule",
            "GetComplianceSummaryByResourceType", "ListTagsForResource", "PutAggregationAuthorization",
            "PutConfigRule", "PutConfigurationAggregator", "PutConfigurationRecorder", "PutConformancePack",
            "PutDeliveryChannel", "PutEvaluations", "PutExternalEvaluation", "PutRetentionConfiguration",
            "StartConfigRulesEvaluation", "StartConfigurationRecorder", "StopConfigurationRecorder",
            "TagResource", "UntagResource",
        ),
        read_only_anchors={"DescribeConfigurationRecorders": True, "DescribeDeliveryChannels": True,
                           "StopConfigurationRecorder": False, "DeleteDeliveryChannel": False},
    ),
    "cognito-idp": Service(
        guide="https://docs.aws.amazon.com/cognito/latest/developerguide/logging-using-cloudtrail.html",
        # Every user pool call is a management event; these are the ones Floci serves that the reference publishes.
        management_events=(
            "AddCustomAttributes", "AddUserPoolClientSecret", "AdminAddUserToGroup", "AdminConfirmSignUp",
            "AdminCreateUser", "AdminDeleteSoftwareToken", "AdminDeleteUser", "AdminDeleteUserAttributes",
            "AdminDisableUser", "AdminEnableUser", "AdminGetUser", "AdminInitiateAuth", "AdminLinkProviderForUser",
            "AdminListDevices", "AdminListGroupsForUser", "AdminListUserAuthEvents", "AdminRemoveUserFromGroup",
            "AdminResetUserPassword", "AdminRespondToAuthChallenge", "AdminSetUserMFAPreference",
            "AdminSetUserPassword", "AdminUpdateAuthEventFeedback", "AdminUpdateUserAttributes",
            "AdminUserGlobalSignOut", "AssociateSoftwareToken", "ChangePassword", "ConfirmForgotPassword",
            "ConfirmSignUp", "CreateGroup", "CreateIdentityProvider", "CreateManagedLoginBranding",
            "CreateResourceServer", "CreateUserPool", "CreateUserPoolClient", "CreateUserPoolDomain",
            "DeleteGroup", "DeleteIdentityProvider", "DeleteManagedLoginBranding", "DeleteResourceServer",
            "DeleteUser", "DeleteUserAttributes", "DeleteUserPool", "DeleteUserPoolClient",
            "DeleteUserPoolClientSecret", "DeleteUserPoolDomain", "DescribeIdentityProvider",
            "DescribeManagedLoginBranding", "DescribeManagedLoginBrandingByClient", "DescribeResourceServer",
            "DescribeUserPool", "DescribeUserPoolClient", "DescribeUserPoolDomain", "ForgotPassword", "GetGroup",
            "GetLogDeliveryConfiguration", "GetTokensFromRefreshToken", "GetUser",
            "GetUserAttributeVerificationCode", "GetUserPoolMfaConfig", "GlobalSignOut", "InitiateAuth",
            "ListGroups", "ListIdentityProviders", "ListResourceServers", "ListTagsForResource",
            "ListUserPoolClientSecrets", "ListUserPoolClients", "ListUserPools", "ListUsers", "ListUsersInGroup",
            "ResendConfirmationCode", "RespondToAuthChallenge", "RevokeToken", "SetLogDeliveryConfiguration",
            "SetUserMFAPreference", "SetUserPoolMfaConfig", "SignUp", "TagResource", "UntagResource",
            "UpdateAuthEventFeedback", "UpdateGroup", "UpdateIdentityProvider", "UpdateManagedLoginBranding",
            "UpdateResourceServer", "UpdateUserAttributes", "UpdateUserPool", "UpdateUserPoolClient",
            "UpdateUserPoolDomain", "VerifySoftwareToken", "VerifyUserAttribute",
        ),
        read_only_anchors={"GetUser": True, "DescribeUserPool": True, "InitiateAuth": False,
                           "AdminCreateUser": False},
    ),
    "ec2": Service(
        guide="https://docs.aws.amazon.com/AWSEC2/latest/APIReference/using-cloudtrail.html",
        management_events=(),
        read_only_anchors={"GetPasswordData": True, "DescribeInstances": True, "TerminateInstances": False,
                           "CreateVpc": False},
        model="ec2/2016-11-15",
    ),
    "ecs": Service(
        guide="https://docs.aws.amazon.com/AmazonECS/latest/developerguide/logging-using-cloudtrail.html",
        # Every ECS control plane call is a management event; these are the ones Floci serves.
        management_events=(
            "CreateCapacityProvider", "CreateCluster", "CreateService", "CreateTaskSet", "DeleteAccountSetting",
            "DeleteAttributes", "DeleteCapacityProvider", "DeleteCluster", "DeleteService",
            "DeleteTaskDefinitions", "DeleteTaskSet", "DeregisterContainerInstance", "DeregisterTaskDefinition",
            "DescribeCapacityProviders", "DescribeClusters", "DescribeContainerInstances",
            "DescribeServiceDeployments", "DescribeServiceRevisions", "DescribeServices", "DescribeTaskDefinition",
            "DescribeTaskSets", "DescribeTasks", "DiscoverPollEndpoint", "ExecuteCommand", "GetTaskProtection",
            "ListAccountSettings", "ListAttributes", "ListClusters", "ListContainerInstances",
            "ListServiceDeployments", "ListServices", "ListServicesByNamespace", "ListTagsForResource",
            "ListTaskDefinitionFamilies", "ListTaskDefinitions", "ListTasks", "PutAccountSetting",
            "PutAccountSettingDefault", "PutAttributes", "PutClusterCapacityProviders",
            "RegisterContainerInstance", "RegisterTaskDefinition", "RunTask", "StartTask", "StopTask",
            "SubmitAttachmentStateChanges", "SubmitContainerStateChange", "SubmitTaskStateChange", "TagResource",
            "UntagResource", "UpdateCapacityProvider", "UpdateCluster", "UpdateClusterSettings",
            "UpdateContainerAgent", "UpdateContainerInstancesState", "UpdateService", "UpdateServicePrimaryTaskSet",
            "UpdateTaskProtection", "UpdateTaskSet",
        ),
        read_only_anchors={"DescribeClusters": True, "ListClusters": True, "DeleteCluster": False,
                           "ExecuteCommand": False},
    ),
    "ec2-instance-connect": Service(
        guide="https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html",
        management_events=("SendSSHPublicKey", "SendSerialConsoleSSHPublicKey"),
        read_only_anchors={"SendSSHPublicKey": False, "SendSerialConsoleSSHPublicKey": False},
    ),
    "events": Service(
        guide="https://docs.aws.amazon.com/eventbridge/latest/userguide/logging-using-cloudtrail.html",
        # Every operation of botocore's EventBridge model but PutEvents and PutPartnerEvents, the data events.
        management_events=(
            "ActivateEventSource", "CancelReplay", "CreateApiDestination", "CreateArchive", "CreateConnection",
            "CreateEndpoint", "CreateEventBus", "CreatePartnerEventSource", "DeactivateEventSource",
            "DeauthorizeConnection", "DeleteApiDestination", "DeleteArchive", "DeleteConnection", "DeleteEndpoint",
            "DeleteEventBus", "DeletePartnerEventSource", "DeleteRule", "DescribeApiDestination", "DescribeArchive",
            "DescribeConnection", "DescribeEndpoint", "DescribeEventBus", "DescribeEventSource",
            "DescribePartnerEventSource", "DescribeReplay", "DescribeRule", "DisableRule", "EnableRule",
            "ListApiDestinations", "ListArchives", "ListConnections", "ListEndpoints", "ListEventBuses",
            "ListEventSources", "ListPartnerEventSourceAccounts", "ListPartnerEventSources", "ListReplays",
            "ListRuleNamesByTarget", "ListRules", "ListTagsForResource", "ListTargetsByRule", "PutPermission",
            "PutRule", "PutTargets", "RemovePermission", "RemoveTargets", "StartReplay", "TagResource",
            "TestEventPattern", "UntagResource", "UpdateApiDestination", "UpdateArchive", "UpdateConnection",
            "UpdateEndpoint", "UpdateEventBus",
        ),
        read_only_anchors={"DescribeRule": True, "ListRules": True, "DeleteRule": False},
        data_events=("PutEvents",),
    ),
    "backup": Service(
        guide="https://docs.aws.amazon.com/aws-backup/latest/devguide/logging-using-cloudtrail.html",
        # Every API call is recorded; these are the ones Floci serves (docs/services/backup.md).
        management_events=(
            "CreateBackupPlan", "CreateBackupSelection", "CreateBackupVault", "CreateLogicallyAirGappedBackupVault",
            "DeleteBackupPlan", "DeleteBackupSelection", "DeleteBackupVault", "DeleteBackupVaultAccessPolicy",
            "DeleteBackupVaultLockConfiguration", "DeleteBackupVaultNotifications", "DeleteRecoveryPoint",
            "DescribeBackupJob", "DescribeBackupVault", "DescribeRecoveryPoint", "GetBackupPlan",
            "GetBackupSelection", "GetBackupVaultAccessPolicy", "GetBackupVaultNotifications",
            "GetSupportedResourceTypes", "ListBackupJobs", "ListBackupPlans", "ListBackupSelections",
            "ListBackupVaults", "ListRecoveryPointsByBackupVault", "ListTags", "PutBackupVaultAccessPolicy",
            "PutBackupVaultLockConfiguration", "PutBackupVaultNotifications", "StartBackupJob", "StopBackupJob",
            "TagResource", "UntagResource", "UpdateBackupPlan",
        ),
        read_only_anchors={"DescribeBackupVault": True, "ListBackupVaults": True, "DeleteRecoveryPoint": False},
    ),
    "elasticloadbalancing": Service(
        guide="https://docs.aws.amazon.com/elasticloadbalancing/latest/userguide/cloudtrail-logs.html",
        # Every operation of botocore's elbv2 model, the API version 2015-12-01.
        management_events=(
            "AddListenerCertificates", "AddTags", "AddTrustStoreRevocations", "CreateListener",
            "CreateLoadBalancer", "CreateRule", "CreateTargetGroup", "CreateTrustStore", "DeleteListener",
            "DeleteLoadBalancer", "DeleteRule", "DeleteSharedTrustStoreAssociation", "DeleteTargetGroup",
            "DeleteTrustStore", "DeregisterTargets", "DescribeAccountLimits", "DescribeCapacityReservation",
            "DescribeListenerAttributes", "DescribeListenerCertificates", "DescribeListeners",
            "DescribeLoadBalancerAttributes", "DescribeLoadBalancers", "DescribeRules", "DescribeSSLPolicies",
            "DescribeTags", "DescribeTargetGroupAttributes", "DescribeTargetGroups", "DescribeTargetHealth",
            "DescribeTrustStoreAssociations", "DescribeTrustStoreRevocations", "DescribeTrustStores",
            "GetResourcePolicy", "GetTrustStoreCaCertificatesBundle", "GetTrustStoreRevocationContent",
            "ModifyCapacityReservation", "ModifyIpPools", "ModifyListener", "ModifyListenerAttributes",
            "ModifyLoadBalancerAttributes", "ModifyRule", "ModifyTargetGroup", "ModifyTargetGroupAttributes",
            "ModifyTrustStore", "RegisterTargets", "RemoveListenerCertificates", "RemoveTags",
            "RemoveTrustStoreRevocations", "SetIpAddressType", "SetRulePriorities", "SetSecurityGroups",
            "SetSubnets",
        ),
        read_only_anchors={"DescribeLoadBalancers": True, "DeleteLoadBalancer": False},
    ),
    "es": Service(
        guide="https://docs.aws.amazon.com/opensearch-service/latest/developerguide/managedomains-cloudtrailauditing.html",
        # Every configuration API call is a management event; these are the ones Floci serves, of the OpenSearch
        # API and of the Elasticsearch API, which share AddTags, ListTags, RemoveTags and ListDomainNames. A
        # record's eventName is "one of the actions in the API for that service", as the guide's CreateDomain
        # example names it.
        management_events=(
            "AddTags", "CancelDomainConfigChange", "CancelServiceSoftwareUpdate", "CreateDomain",
            "CreateElasticsearchDomain", "CreateVpcEndpoint", "DeleteDomain", "DeleteElasticsearchDomain",
            "DeleteVpcEndpoint", "DescribeDomain", "DescribeDomainAutoTunes", "DescribeDomainChangeProgress",
            "DescribeDomainConfig", "DescribeDomainHealth", "DescribeDomains", "DescribeDryRunProgress",
            "DescribeElasticsearchDomain", "DescribeElasticsearchDomainConfig", "DescribeElasticsearchDomains",
            "DescribeInstanceTypeLimits", "DescribeVpcEndpoints", "GetCompatibleVersions", "GetUpgradeHistory",
            "GetUpgradeStatus", "ListDomainNames", "ListInstanceTypeDetails", "ListTags", "ListVersions",
            "ListVpcEndpoints", "ListVpcEndpointsForDomain", "RemoveTags", "StartServiceSoftwareUpdate",
            "UpdateDomainConfig", "UpdateElasticsearchDomainConfig", "UpdateVpcEndpoint", "UpgradeDomain",
        ),
        read_only_anchors={"DescribeDomain": True, "ListDomainNames": True, "CreateDomain": False,
                           "UpdateElasticsearchDomainConfig": False},
    ),
    "eks": Service(
        guide="https://docs.aws.amazon.com/eks/latest/userguide/logging-using-cloudtrail.html",
        # Every EKS call is a management event; these are the ones Floci serves. Records of 2026 name each by
        # its own name (CreateCluster, DescribeCluster, ListAccessPolicies, AssociateAccessPolicy).
        management_events=(
            "AssociateAccessPolicy", "CreateAccessEntry", "CreateAddon", "CreateCluster", "CreateFargateProfile",
            "CreateNodegroup", "CreatePodIdentityAssociation", "DeleteAccessEntry", "DeleteAddon", "DeleteCluster",
            "DeleteFargateProfile", "DeleteNodegroup", "DeletePodIdentityAssociation", "DescribeAccessEntry",
            "DescribeAddon", "DescribeAddonVersions", "DescribeCluster", "DescribeFargateProfile",
            "DescribeNodegroup", "DescribePodIdentityAssociation", "DescribeUpdate", "DisassociateAccessPolicy",
            "ListAccessEntries", "ListAccessPolicies", "ListAddons", "ListAssociatedAccessPolicies", "ListClusters",
            "ListFargateProfiles", "ListIdentityProviderConfigs", "ListNodegroups", "ListPodIdentityAssociations",
            "ListTagsForResource", "ListUpdates", "TagResource", "UntagResource", "UpdateAccessEntry",
            "UpdateAddon", "UpdateClusterConfig", "UpdatePodIdentityAssociation",
        ),
        read_only_anchors={"DescribeCluster": True, "ListAccessPolicies": True, "DeleteCluster": False},
    ),
    "ecr": Service(
        guide="https://docs.aws.amazon.com/AmazonECR/latest/userguide/logging-using-cloudtrail.html",
        # Every ECR call is a management event; these are the ones Floci serves.
        management_events=(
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
        ),
        read_only_anchors={"DescribeRepositories": True, "BatchGetImage": True, "PutImage": False,
                           "DeleteRepository": False},
    ),
    "states": Service(
        guide="https://docs.aws.amazon.com/step-functions/latest/dg/procedure-cloud-trail.html",
        # The guide's management events that Floci serves.
        management_events=(
            "CreateActivity", "CreateStateMachine", "CreateStateMachineAlias", "DeleteActivity",
            "DeleteStateMachine", "DeleteStateMachineAlias", "DeleteStateMachineVersion", "DescribeActivity",
            "DescribeExecution", "DescribeMapRun", "DescribeStateMachine", "DescribeStateMachineAlias",
            "GetExecutionHistory", "ListActivities", "ListExecutions", "ListStateMachineAliases",
            "ListStateMachineVersions", "ListStateMachines", "ListTagsForResource", "PublishStateMachineVersion",
            "SendTaskFailure", "SendTaskHeartbeat", "SendTaskSuccess", "StartExecution", "StopExecution",
            "TagResource", "UntagResource", "UpdateStateMachine", "UpdateStateMachineAlias",
            "ValidateStateMachineDefinition",
        ),
        read_only_anchors={"DescribeStateMachine": True, "GetExecutionHistory": True, "StartExecution": False,
                           "UpdateStateMachine": False},
    ),
    "scheduler": Service(
        guide="https://docs.aws.amazon.com/scheduler/latest/UserGuide/logging-using-cloudtrail.html",
        # Every Scheduler call is a management event; these are the ones Floci serves.
        management_events=(
            "CreateSchedule", "CreateScheduleGroup", "DeleteSchedule", "DeleteScheduleGroup", "GetSchedule",
            "GetScheduleGroup", "ListScheduleGroups", "ListSchedules", "ListTagsForResource", "TagResource",
            "UntagResource", "UpdateSchedule",
        ),
        read_only_anchors={"GetSchedule": True, "ListSchedules": True, "CreateSchedule": False,
                           "TagResource": False},
    ),
    "apigateway": Service(
        guide="https://docs.aws.amazon.com/apigateway/latest/developerguide/cloudtrail.html",
        # Every call but TestInvokeAuthorizer and TestInvokeMethod is a management event; these are the ones
        # Floci serves, of both APIs.
        management_events=(
            "CreateApi", "CreateApiKey", "CreateApiMapping", "CreateAuthorizer", "CreateBasePathMapping",
            "CreateDeployment", "CreateDocumentationPart", "CreateDomainName", "CreateIntegration",
            "CreateIntegrationResponse", "CreateModel", "CreateRequestValidator", "CreateResource", "CreateRestApi",
            "CreateRoute", "CreateRouteResponse", "CreateStage", "CreateUsagePlan", "CreateUsagePlanKey",
            "CreateVpcLink", "DeleteApi", "DeleteApiKey", "DeleteApiMapping", "DeleteAuthorizer",
            "DeleteBasePathMapping", "DeleteCorsConfiguration", "DeleteDeployment", "DeleteDocumentationPart",
            "DeleteDomainName", "DeleteGatewayResponse", "DeleteIntegration", "DeleteIntegrationResponse",
            "DeleteMethod", "DeleteMethodResponse", "DeleteModel", "DeleteRequestValidator", "DeleteResource",
            "DeleteRestApi", "DeleteRoute", "DeleteRouteResponse", "DeleteStage", "DeleteUsagePlan",
            "DeleteUsagePlanKey", "DeleteVpcLink", "FlushStageAuthorizersCache", "GetAccount", "GetApi", "GetApiKey",
            "GetApiKeys", "GetApiMapping", "GetApiMappings", "GetApis", "GetAuthorizer", "GetAuthorizers",
            "GetBasePathMapping", "GetBasePathMappings", "GetDeployment", "GetDeployments", "GetDocumentationPart",
            "GetDocumentationParts", "GetDomainName", "GetDomainNames", "GetExport", "GetGatewayResponse",
            "GetGatewayResponses", "GetIntegration", "GetIntegrationResponse", "GetIntegrationResponses",
            "GetIntegrations", "GetMethod", "GetMethodResponse", "GetModel", "GetModelTemplate", "GetModels",
            "GetRequestValidator", "GetRequestValidators", "GetResource", "GetResources", "GetRestApi",
            "GetRestApis", "GetRoute", "GetRouteResponse", "GetRouteResponses", "GetRoutes", "GetStage", "GetStages",
            "GetTags", "GetUsage", "GetUsagePlan", "GetUsagePlanKey", "GetUsagePlanKeys", "GetUsagePlans",
            "GetVpcLink", "GetVpcLinks", "ImportApi", "ImportApiKeys", "ImportRestApi", "PutGatewayResponse",
            "PutIntegration", "PutIntegrationResponse", "PutMethod", "PutMethodResponse", "PutRestApi",
            "ReimportApi", "TagResource", "UntagResource", "UpdateAccount", "UpdateApi", "UpdateApiKey",
            "UpdateApiMapping", "UpdateAuthorizer", "UpdateBasePathMapping", "UpdateDeployment",
            "UpdateDocumentationPart", "UpdateDomainName", "UpdateGatewayResponse", "UpdateIntegration",
            "UpdateIntegrationResponse", "UpdateMethod", "UpdateMethodResponse", "UpdateModel",
            "UpdateRequestValidator", "UpdateResource", "UpdateRestApi", "UpdateRoute", "UpdateRouteResponse",
            "UpdateStage", "UpdateUsagePlan", "UpdateVpcLink",
        ),
        read_only_anchors={"GetRestApi": True, "GetApi": True, "GetAccount": True, "CreateRestApi": False,
                           "DeleteApi": False},
        route_models=("apigateway", "apigatewayv2"),
    ),
    "kinesis": Service(
        guide="https://docs.aws.amazon.com/streams/latest/dev/logging-using-cloudtrail.html",
        # The management events Floci serves: the guide's list without its data events, with those 2026
        # records show as management events although the guide leaves them out.
        management_events=(
            "AddTagsToStream", "CreateStream", "DecreaseStreamRetentionPeriod", "DeleteStream",
            "DeregisterStreamConsumer", "DescribeStream", "DescribeStreamConsumer", "DescribeStreamSummary",
            "DisableEnhancedMonitoring", "EnableEnhancedMonitoring", "IncreaseStreamRetentionPeriod", "ListShards",
            "ListStreamConsumers", "ListStreams", "ListTagsForResource", "ListTagsForStream", "MergeShards",
            "RegisterStreamConsumer", "RemoveTagsFromStream", "SplitShard", "StartStreamEncryption",
            "StopStreamEncryption", "TagResource", "UntagResource", "UpdateMaxRecordSize", "UpdateShardCount",
            "UpdateStreamMode",
        ),
        read_only_anchors={"DescribeStreamSummary": True, "ListStreams": True, "DeleteStream": False,
                           "GetRecords": True},
        # The data events records of 2026 write (`"eventCategory": "Data"`).
        data_events=("GetRecords", "GetShardIterator", "PutRecord", "PutRecords", "SubscribeToShard"),
        # Records of 2026 show PutRecord and PutRecords with "readOnly": true, a call that succeeded, failed or
        # was refused alike, although the reference gives them the Write access level.
        read_only_operations=("PutRecord", "PutRecords"),
    ),
    "kms": Service(
        guide="https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html",
        management_events=(
            "CancelKeyDeletion", "ConnectCustomKeyStore", "CreateAlias", "CreateCustomKeyStore", "CreateGrant",
            "CreateKey", "Decrypt", "DeleteAlias", "DeleteCustomKeyStore", "DeleteImportedKeyMaterial",
            "DeriveSharedSecret", "DescribeCustomKeyStores", "DescribeKey", "DisableKey", "DisableKeyRotation",
            "DisconnectCustomKeyStore", "EnableKey", "EnableKeyRotation", "Encrypt", "GenerateDataKey",
            "GenerateDataKeyPair", "GenerateDataKeyPairWithoutPlaintext", "GenerateDataKeyWithoutPlaintext",
            "GenerateMac", "GenerateRandom", "GetKeyLastUsage", "GetKeyPolicy", "GetKeyRotationStatus",
            "GetParametersForImport", "GetPublicKey", "ImportKeyMaterial", "ListAliases", "ListGrants",
            "ListKeyPolicies", "ListKeyRotations", "ListKeys", "ListResourceTags", "ListRetirableGrants",
            "PutKeyPolicy", "ReEncrypt", "ReplicateKey", "RetireGrant", "RevokeGrant", "RotateKeyOnDemand",
            "ScheduleKeyDeletion", "Sign", "TagResource", "UntagResource", "UpdateAlias", "UpdateCustomKeyStore",
            "UpdateKeyDescription", "UpdatePrimaryRegion", "Verify", "VerifyMac",
        ),
        read_only_anchors={"Decrypt": True, "ListAliases": True, "ScheduleKeyDeletion": False},
        # The cryptographic operations (https://docs.aws.amazon.com/kms/latest/developerguide/
        # kms-cryptography.html#cryptographic-operations), which the log entry examples record
        # read-only (ct-decrypt.html, ct-encrypt.html, ct-reencrypt.html, ct-sign.html, ...).
        read_only_operations=(
            "Decrypt", "DeriveSharedSecret", "Encrypt", "GenerateDataKey", "GenerateDataKeyPair",
            "GenerateDataKeyPairWithoutPlaintext", "GenerateDataKeyWithoutPlaintext", "GenerateMac",
            "GenerateRandom", "ReEncrypt", "Sign", "Verify", "VerifyMac",
        ),
        # Its required permissions are "kms:ReEncryptFrom permission on the source KMS key" and
        # "kms:ReEncryptTo permission on the destination KMS key"
        # (https://docs.aws.amazon.com/kms/latest/APIReference/API_ReEncrypt.html).
        reference_actions={"ReEncrypt": ("ReEncryptFrom", "ReEncryptTo")},
    ),
    "guardduty": Service(
        guide="https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html",
        # Every GuardDuty call is a management event; these are the ones Floci serves. Records since 2024
        # name each by its own name (CreateDetector, UpdateDetector, DeletePublishingDestination).
        management_events=(
            "CreateDetector", "CreateMalwareProtectionPlan", "CreateMembers", "CreatePublishingDestination",
            "DeleteDetector", "DeleteMalwareProtectionPlan", "DeletePublishingDestination",
            "DescribeOrganizationConfiguration", "DescribePublishingDestination",
            "DisableOrganizationAdminAccount", "EnableOrganizationAdminAccount", "GetDetector",
            "GetMalwareProtectionPlan", "ListDetectors", "ListMalwareProtectionPlans", "ListMembers",
            "ListPublishingDestinations", "ListTagsForResource", "TagResource", "UntagResource",
            "UpdateDetector", "UpdateMalwareProtectionPlan", "UpdateOrganizationConfiguration",
            "UpdatePublishingDestination",
        ),
        read_only_anchors={"GetDetector": True, "ListDetectors": True, "DeleteDetector": False},
    ),
    "application-autoscaling": Service(
        guide="https://docs.aws.amazon.com/autoscaling/application/userguide/logging-using-cloudtrail.html",
        # Every control plane operation, of which those Floci serves.
        management_events=(
            "DeleteScalingPolicy", "DeleteScheduledAction", "DeregisterScalableTarget", "DescribeScalableTargets",
            "DescribeScalingActivities", "DescribeScalingPolicies", "DescribeScheduledActions",
            "ListTagsForResource", "PutScalingPolicy", "PutScheduledAction", "RegisterScalableTarget",
            "TagResource", "UntagResource",
        ),
        read_only_anchors={"DescribeScalableTargets": True, "DescribeScalingPolicies": True,
                           "RegisterScalableTarget": False, "PutScalingPolicy": False},
    ),
    "autoscaling": Service(
        guide="https://docs.aws.amazon.com/autoscaling/ec2/userguide/logging-using-cloudtrail.html",
        # Every control plane operation, of which those Floci serves.
        management_events=(
            "AttachInstances", "AttachLoadBalancerTargetGroups", "AttachLoadBalancers", "AttachTrafficSources",
            "CompleteLifecycleAction", "CreateAutoScalingGroup", "CreateLaunchConfiguration", "CreateOrUpdateTags",
            "DeleteAutoScalingGroup", "DeleteLaunchConfiguration", "DeleteLifecycleHook", "DeletePolicy",
            "DeleteScheduledAction", "DeleteTags", "DeleteWarmPool", "DescribeAccountLimits",
            "DescribeAdjustmentTypes", "DescribeAutoScalingGroups", "DescribeAutoScalingInstances",
            "DescribeAutoScalingNotificationTypes", "DescribeInstanceRefreshes", "DescribeLaunchConfigurations",
            "DescribeLifecycleHookTypes", "DescribeLifecycleHooks", "DescribeLoadBalancerTargetGroups",
            "DescribeLoadBalancers", "DescribeMetricCollectionTypes", "DescribePolicies",
            "DescribeScalingActivities", "DescribeScheduledActions", "DescribeTags", "DescribeTerminationPolicyTypes",
            "DescribeTrafficSources", "DescribeWarmPool", "DetachInstances", "DetachLoadBalancerTargetGroups",
            "DetachLoadBalancers", "DetachTrafficSources", "DisableMetricsCollection", "EnableMetricsCollection",
            "EnterStandby", "ExitStandby", "PutLifecycleHook", "PutScalingPolicy", "PutScheduledUpdateGroupAction",
            "PutWarmPool", "RecordLifecycleActionHeartbeat", "ResumeProcesses", "SetDesiredCapacity",
            "SetInstanceHealth", "SetInstanceProtection", "StartInstanceRefresh", "SuspendProcesses",
            "TerminateInstanceInAutoScalingGroup", "UpdateAutoScalingGroup",
        ),
        read_only_anchors={"DescribeAutoScalingGroups": True, "DescribeWarmPool": True,
                           "CreateAutoScalingGroup": False, "SetDesiredCapacity": False},
    ),
    "lambda": Service(
        guide="https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html",
        # The guide's list, but GetLayerVersionPolicy, whose event name no record shows: the guide names it
        # without a version, as it does calls whose records carry one (GetFunction, AddLayerVersionPermission).
        # With the calls the guide leaves out that records show as management events: one month of real logs
        # (July 2025) counts GetAccountSettings20160819, GetEventSourceMapping20150331,
        # GetFunctionCodeSigningConfig, GetFunctionEventInvokeConfig, ListAliases20150331, ListLayers20181031,
        # ListTags20170331 and ListVersionsByFunction20150331, as an export of 849 management events
        # (published July 2025) and a timeline of September 2026 (GetAccountSettings20160819) also name them.
        management_events=(
            "AddLayerVersionPermission", "AddPermission", "CreateAlias", "CreateEventSourceMapping",
            "CreateFunction", "CreateFunctionUrlConfig", "DeleteAlias", "DeleteCodeSigningConfig",
            "DeleteEventSourceMapping", "DeleteFunction", "DeleteFunctionConcurrency",
            "DeleteFunctionUrlConfig", "DeleteProvisionedConcurrencyConfig", "GetAccountSettings", "GetAlias",
            "GetEventSourceMapping", "GetFunction", "GetFunctionCodeSigningConfig", "GetFunctionConfiguration",
            "GetFunctionEventInvokeConfig", "GetFunctionUrlConfig", "GetPolicy", "ListAliases",
            "ListEventSourceMappings", "ListFunctionUrlConfigs", "ListFunctions", "ListLayers", "ListTags",
            "ListVersionsByFunction", "PublishLayerVersion", "PublishVersion", "PutFunctionCodeSigningConfig",
            "PutFunctionConcurrency", "PutFunctionEventInvokeConfig", "PutProvisionedConcurrencyConfig",
            "PutRuntimeManagementConfig", "RemovePermission", "TagResource", "UntagResource", "UpdateAlias",
            "UpdateCodeSigningConfig", "UpdateEventSourceMapping", "UpdateFunctionCode",
            "UpdateFunctionConfiguration", "UpdateFunctionEventInvokeConfig", "UpdateFunctionUrlConfig",
        ),
        read_only_anchors={"GetFunction": True, "ListFunctions": True, "DeleteFunction": False},
        # The guide's event names, and where a record shows otherwise, the record's: GetFunction,
        # GetFunctionConfiguration and ListFunctions (2026 and July 2025), ListEventSourceMappings (July 2025),
        # and AddLayerVersionPermission (2026), which the guide names without a version. GetPolicy is logged
        # both as GetPolicy20150331v2 and GetPolicy20150331 (July 2025); the first is the one its 2020 records
        # show for an API call. The
        # calls the guide names without one and no record contradicts keep their own name, as the
        # records of CreateFunctionUrlConfig (2026), GetFunctionCodeSigningConfig (2023) and
        # GetFunctionEventInvokeConfig (2020) keep theirs.
        event_names={
            "AddLayerVersionPermission": "AddLayerVersionPermission20181031",
            "AddPermission": "AddPermission20150331v2",
            "CreateAlias": "CreateAlias20150331",
            "CreateEventSourceMapping": "CreateEventSourceMapping20150331",
            "CreateFunction": "CreateFunction20150331",
            "DeleteAlias": "DeleteAlias20150331",
            "DeleteEventSourceMapping": "DeleteEventSourceMapping20150331",
            "DeleteFunction": "DeleteFunction20150331",
            "DeleteFunctionConcurrency": "DeleteFunctionConcurrency20171031",
            "GetAccountSettings": "GetAccountSettings20160819",
            "GetAlias": "GetAlias20150331",
            "GetEventSourceMapping": "GetEventSourceMapping20150331",
            "GetFunction": "GetFunction20150331v2",
            "GetFunctionConfiguration": "GetFunctionConfiguration20150331v2",
            "GetPolicy": "GetPolicy20150331v2",
            "ListAliases": "ListAliases20150331",
            "ListEventSourceMappings": "ListEventSourceMappings20150331",
            "ListFunctions": "ListFunctions20150331",
            "ListLayers": "ListLayers20181031",
            "ListTags": "ListTags20170331",
            "ListVersionsByFunction": "ListVersionsByFunction20150331",
            "PublishLayerVersion": "PublishLayerVersion20181031",
            "PublishVersion": "PublishVersion20150331",
            "PutFunctionConcurrency": "PutFunctionConcurrency20171031",
            "RemovePermission": "RemovePermission20150331v2",
            "TagResource": "TagResource20170331v2",
            "UntagResource": "UntagResource20170331v2",
            "UpdateAlias": "UpdateAlias20150331",
            "UpdateEventSourceMapping": "UpdateEventSourceMapping20150331",
            "UpdateFunctionCode": "UpdateFunctionCode20150331v2",
            "UpdateFunctionConfiguration": "UpdateFunctionConfiguration20150331v2",
        },
        data_events=("Invoke",),
        # Invoke is authorized as lambda:InvokeFunction.
        reference_actions={"Invoke": ("InvokeFunction",)},
    ),
    "organizations": Service(
        guide="https://docs.aws.amazon.com/organizations/latest/userguide/orgs_cloudtrail-integration.html",
        # Every Organizations call is a management event; these are the ones Floci serves. Records of 2024
        # name each by its own name (DescribeOrganization, LeaveOrganization, ListAccounts), read-only as the
        # reference says.
        management_events=(
            "AcceptHandshake", "AttachPolicy", "CancelHandshake", "CloseAccount", "CreateAccount",
            "CreateGovCloudAccount", "CreateOrganization", "CreateOrganizationalUnit", "CreatePolicy",
            "DeclineHandshake", "DeleteOrganization", "DeleteOrganizationalUnit", "DeletePolicy",
            "DeleteResourcePolicy", "DeregisterDelegatedAdministrator", "DescribeAccount",
            "DescribeCreateAccountStatus", "DescribeEffectivePolicy", "DescribeHandshake", "DescribeOrganization",
            "DescribeOrganizationalUnit", "DescribePolicy", "DescribeResourcePolicy", "DetachPolicy",
            "DisableAWSServiceAccess", "DisablePolicyType", "EnableAWSServiceAccess", "EnableAllFeatures",
            "EnablePolicyType", "InviteAccountToOrganization", "LeaveOrganization",
            "ListAWSServiceAccessForOrganization", "ListAccounts", "ListAccountsForParent",
            "ListAccountsWithInvalidEffectivePolicy", "ListChildren", "ListCreateAccountStatus",
            "ListDelegatedAdministrators", "ListDelegatedServicesForAccount", "ListHandshakesForAccount",
            "ListHandshakesForOrganization", "ListOrganizationalUnitsForParent", "ListParents", "ListPolicies",
            "ListPoliciesForTarget", "ListRoots", "ListTagsForResource", "ListTargetsForPolicy", "MoveAccount",
            "PutResourcePolicy", "RegisterDelegatedAdministrator", "RemoveAccountFromOrganization", "TagResource",
            "UntagResource", "UpdateOrganizationalUnit", "UpdatePolicy",
        ),
        read_only_anchors={"DescribeOrganization": True, "ListAccounts": True, "LeaveOrganization": False},
    ),
    "account": Service(
        guide="https://docs.aws.amazon.com/accounts/latest/reference/monitoring-cloudtrail.html",
        # Every Account Management call is a management event; these are the ones Floci serves. The guide's
        # examples record GetAlternateContact read-only and PutAlternateContact and DeleteAlternateContact not.
        management_events=(
            "DeleteAlternateContact", "GetAccountInformation", "GetAlternateContact", "GetContactInformation",
            "PutAccountName", "PutAlternateContact", "PutContactInformation",
        ),
        read_only_anchors={"GetAlternateContact": True, "PutAlternateContact": False},
    ),
    "logs": Service(
        guide="https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/logging_cw_api_calls_cwl.html",
        management_events=(
            "AssociateKmsKey", "CancelExportTask", "CreateDelivery", "CreateExportTask", "CreateLogAnomalyDetector",
            "CreateLogGroup", "CreateLogStream", "DeleteAccountPolicy", "DeleteDataProtectionPolicy",
            "DeleteDelivery", "DeleteDeliveryDestination", "DeleteDeliveryDestinationPolicy", "DeleteDeliverySource",
            "DeleteDestination", "DeleteIndexPolicy", "DeleteIntegration", "DeleteLogAnomalyDetector",
            "DeleteLogGroup", "DeleteLogStream", "DeleteMetricFilter", "DeleteQueryDefinition",
            "DeleteResourcePolicy", "DeleteRetentionPolicy", "DeleteSubscriptionFilter", "DeleteTransformer",
            "DescribeAccountPolicies", "DescribeConfigurationTemplates", "DescribeDeliveries",
            "DescribeDeliveryDestinations", "DescribeDeliverySources", "DescribeDestinations", "DescribeExportTasks",
            "DescribeFieldIndexes", "DescribeIndexPolicies", "DescribeLogGroups", "DescribeLogStreams",
            "DescribeMetricFilters", "DescribeQueries", "DescribeQueryDefinitions", "DescribeResourcePolicies",
            "DescribeSubscriptionFilters", "DisassociateKmsKey", "FilterLogEvents", "GetDataProtectionPolicy",
            "GetDelivery", "GetDeliveryDestination", "GetDeliveryDestinationPolicy", "GetDeliverySource",
            "GetIntegration", "GetLogAnomalyDetector", "GetLogEvents", "GetLogGroupFields", "GetLogRecord",
            "GetQueryResults", "GetTransformer", "ListAnomalies", "ListIntegrations", "ListLogAnomalyDetectors",
            "ListLogGroups", "ListLogGroupsForQuery", "ListTagsForResource", "ListTagsLogGroup", "PutAccountPolicy",
            "PutDataProtectionPolicy", "PutDeliveryDestination", "PutDeliveryDestinationPolicy", "PutDeliverySource",
            "PutDestination", "PutDestinationPolicy", "PutIndexPolicy", "PutIntegration", "PutMetricFilter",
            "PutQueryDefinition", "PutResourcePolicy", "PutRetentionPolicy", "PutSubscriptionFilter",
            "PutTransformer", "StartLiveTail", "StartQuery", "StopQuery", "TagResource", "TestMetricFilter",
            "TestTransformer", "UntagResource", "UpdateAnomaly", "UpdateDeliveryConfiguration",
            "UpdateLogAnomalyDetector",
        ),
        read_only_anchors={"DescribeLogGroups": True, "DeleteLogGroup": False},
    ),
    "ssm": Service(
        guide="https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-cloudtrail-logs.html",
        # Every control plane operation is a management event; these are the ones Floci serves
        # (tools/aws/regen_ssm_cloudtrail_shapes.py vendors the same list's shapes).
        management_events=(
            "AddTagsToResource", "CancelCommand", "CreateAssociation", "CreateDocument", "DeleteAssociation",
            "DeleteDocument", "DeleteParameter", "DeleteParameters", "DeleteResourcePolicy", "DescribeAssociation",
            "DescribeDocument", "DescribeDocumentPermission", "DescribeInstanceInformation",
            "DescribeMaintenanceWindows", "DescribeParameters", "DescribePatchBaselines", "DescribeSessions",
            "GetCommandInvocation", "GetConnectionStatus", "GetDefaultPatchBaseline", "GetDocument", "GetParameter",
            "GetParameterHistory", "GetParameters", "GetParametersByPath", "GetResourcePolicies", "GetServiceSetting",
            "LabelParameterVersion", "ListAssociations", "ListCommandInvocations", "ListCommands", "ListDocuments",
            "ListTagsForResource", "ModifyDocumentPermission", "PutParameter", "PutResourcePolicy",
            "RemoveTagsFromResource", "ResetServiceSetting", "ResumeSession", "SendCommand", "StartSession",
            "TerminateSession", "UnlabelParameterVersion", "UpdateAssociation", "UpdateDocument",
            "UpdateServiceSetting",
        ),
        read_only_anchors={"GetParameter": True, "GetCommandInvocation": True, "SendCommand": False,
                           "ModifyDocumentPermission": False},
    ),
    "rds": Service(
        guide="https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html",
        # Every operation of botocore's RDS model but DescribeServerlessV2PlatformVersions, which the
        # Service Reference does not publish, so no access level says whether it is read-only.
        management_events=(
            "AddRoleToDBCluster", "AddRoleToDBInstance", "AddSourceIdentifierToSubscription", "AddTagsToResource",
            "ApplyPendingMaintenanceAction", "AuthorizeDBSecurityGroupIngress", "BacktrackDBCluster",
            "CancelDBCapacityReservation", "CancelExportTask", "CopyDBClusterParameterGroup", "CopyDBClusterSnapshot",
            "CopyDBParameterGroup", "CopyDBSnapshot", "CopyOptionGroup", "CreateBlueGreenDeployment",
            "CreateCustomDBEngineVersion", "CreateDBCapacityReservation", "CreateDBCluster", "CreateDBClusterEndpoint",
            "CreateDBClusterParameterGroup", "CreateDBClusterSnapshot", "CreateDBInstance",
            "CreateDBInstanceReadReplica", "CreateDBParameterGroup", "CreateDBProxy", "CreateDBProxyEndpoint",
            "CreateDBSecurityGroup", "CreateDBShardGroup", "CreateDBSnapshot", "CreateDBSubnetGroup",
            "CreateEventSubscription", "CreateGlobalCluster", "CreateIntegration", "CreateOptionGroup",
            "CreateTenantDatabase", "DeleteBlueGreenDeployment", "DeleteCustomDBEngineVersion", "DeleteDBCluster",
            "DeleteDBClusterAutomatedBackup", "DeleteDBClusterEndpoint", "DeleteDBClusterParameterGroup",
            "DeleteDBClusterSnapshot", "DeleteDBInstance", "DeleteDBInstanceAutomatedBackup", "DeleteDBParameterGroup",
            "DeleteDBProxy", "DeleteDBProxyEndpoint", "DeleteDBSecurityGroup", "DeleteDBShardGroup", "DeleteDBSnapshot",
            "DeleteDBSubnetGroup", "DeleteEventSubscription", "DeleteGlobalCluster", "DeleteIntegration",
            "DeleteOptionGroup", "DeleteTenantDatabase", "DeregisterDBProxyTargets", "DescribeAccountAttributes",
            "DescribeBlueGreenDeployments", "DescribeCertificates", "DescribeDBCapacityReservations",
            "DescribeDBClusterAutomatedBackups", "DescribeDBClusterBacktracks", "DescribeDBClusterEndpoints",
            "DescribeDBClusterParameterGroups", "DescribeDBClusterParameters", "DescribeDBClusterSnapshotAttributes",
            "DescribeDBClusterSnapshots", "DescribeDBClusters", "DescribeDBEngineVersions",
            "DescribeDBInstanceAutomatedBackups", "DescribeDBInstances", "DescribeDBLogFiles",
            "DescribeDBMajorEngineVersions", "DescribeDBParameterGroups", "DescribeDBParameters", "DescribeDBProxies",
            "DescribeDBProxyEndpoints", "DescribeDBProxyTargetGroups", "DescribeDBProxyTargets",
            "DescribeDBRecommendations", "DescribeDBSecurityGroups", "DescribeDBShardGroups",
            "DescribeDBSnapshotAttributes", "DescribeDBSnapshotTenantDatabases", "DescribeDBSnapshots",
            "DescribeDBSubnetGroups", "DescribeEngineDefaultClusterParameters", "DescribeEngineDefaultParameters",
            "DescribeEventCategories", "DescribeEventSubscriptions", "DescribeEvents", "DescribeExportTasks",
            "DescribeGlobalClusters", "DescribeIntegrations", "DescribeOptionGroupOptions", "DescribeOptionGroups",
            "DescribeOrderableDBInstanceOptions", "DescribePendingMaintenanceActions", "DescribeReservedDBInstances",
            "DescribeReservedDBInstancesOfferings", "DescribeSourceRegions", "DescribeTenantDatabases",
            "DescribeValidDBInstanceModifications", "DisableHttpEndpoint", "DownloadDBLogFilePortion",
            "EnableHttpEndpoint", "FailoverDBCluster", "FailoverGlobalCluster", "ListTagsForResource",
            "ModifyActivityStream", "ModifyCertificates", "ModifyCurrentDBClusterCapacity",
            "ModifyCustomDBEngineVersion", "ModifyDBCapacityReservation", "ModifyDBCluster", "ModifyDBClusterEndpoint",
            "ModifyDBClusterParameterGroup", "ModifyDBClusterSnapshotAttribute", "ModifyDBInstance",
            "ModifyDBParameterGroup", "ModifyDBProxy", "ModifyDBProxyEndpoint", "ModifyDBProxyTargetGroup",
            "ModifyDBRecommendation", "ModifyDBShardGroup", "ModifyDBSnapshot", "ModifyDBSnapshotAttribute",
            "ModifyDBSubnetGroup", "ModifyEventSubscription", "ModifyGlobalCluster", "ModifyIntegration",
            "ModifyOptionGroup", "ModifyTenantDatabase", "PromoteReadReplica", "PromoteReadReplicaDBCluster",
            "PurchaseReservedDBInstancesOffering", "RebootDBCluster", "RebootDBInstance", "RebootDBShardGroup",
            "RegisterDBProxyTargets", "RemoveFromGlobalCluster", "RemoveRoleFromDBCluster", "RemoveRoleFromDBInstance",
            "RemoveSourceIdentifierFromSubscription", "RemoveTagsFromResource", "ResetDBClusterParameterGroup",
            "ResetDBParameterGroup", "RestoreDBClusterFromS3", "RestoreDBClusterFromSnapshot",
            "RestoreDBClusterToPointInTime", "RestoreDBInstanceFromDBSnapshot", "RestoreDBInstanceFromS3",
            "RestoreDBInstanceToPointInTime", "RevokeDBSecurityGroupIngress", "StartActivityStream", "StartDBCluster",
            "StartDBInstance", "StartDBInstanceAutomatedBackupsReplication", "StartExportTask", "StopActivityStream",
            "StopDBCluster", "StopDBInstance", "StopDBInstanceAutomatedBackupsReplication",
            "SwitchoverBlueGreenDeployment", "SwitchoverGlobalCluster", "SwitchoverReadReplica",
        ),
        read_only_anchors={"DescribeDBInstances": True, "DownloadDBLogFilePortion": True, "DeleteDBInstance": False},
    ),
    "sso": Service(
        guide="https://docs.aws.amazon.com/singlesignon/latest/userguide/sso-info-in-cloudtrail.html",
        # The guide's list for the public IAM Identity Center operations, and the operations Floci serves that
        # it does not name (AddRegion, DescribeRegion, ListRegions, RemoveRegion and the application session
        # configuration pair): "CloudTrail captures API calls for IAM Identity Center as events"
        # (https://docs.aws.amazon.com/singlesignon/latest/userguide/logging-using-cloudtrail.html). A 2025
        # record of CreateAccountAssignment shows it as "readOnly": false.
        management_events=(
            "AddRegion", "DescribeRegion", "GetApplicationSessionConfiguration", "ListRegions",
            "PutApplicationSessionConfiguration", "RemoveRegion",
            "AttachCustomerManagedPolicyReferenceToPermissionSet", "AttachManagedPolicyToPermissionSet",
            "CreateAccountAssignment", "CreateApplication", "CreateApplicationAssignment", "CreateInstance",
            "CreateInstanceAccessControlAttributeConfiguration", "CreatePermissionSet", "CreateTrustedTokenIssuer",
            "DeleteAccountAssignment", "DeleteApplication", "DeleteApplicationAccessScope",
            "DeleteApplicationAssignment", "DeleteApplicationAuthenticationMethod", "DeleteApplicationGrant",
            "DeleteInlinePolicyFromPermissionSet", "DeleteInstance", "DeleteInstanceAccessControlAttributeConfiguration",
            "DeletePermissionSet", "DeletePermissionsBoundaryFromPermissionSet", "DeleteTrustedTokenIssuer",
            "DescribeAccountAssignmentCreationStatus", "DescribeAccountAssignmentDeletionStatus",
            "DescribeApplication", "DescribeApplicationAssignment", "DescribeApplicationProvider", "DescribeInstance",
            "DescribeInstanceAccessControlAttributeConfiguration", "DescribePermissionSet",
            "DescribePermissionSetProvisioningStatus", "DescribeTrustedTokenIssuer",
            "DetachCustomerManagedPolicyReferenceFromPermissionSet", "DetachManagedPolicyFromPermissionSet",
            "GetApplicationAccessScope", "GetApplicationAssignmentConfiguration", "GetApplicationAuthenticationMethod",
            "GetApplicationGrant", "GetInlinePolicyForPermissionSet", "GetPermissionsBoundaryForPermissionSet",
            "ListAccountAssignmentCreationStatus", "ListAccountAssignmentDeletionStatus", "ListAccountAssignments",
            "ListAccountAssignmentsForPrincipal", "ListAccountsForProvisionedPermissionSet",
            "ListApplicationAccessScopes", "ListApplicationAssignments", "ListApplicationAssignmentsForPrincipal",
            "ListApplicationAuthenticationMethods", "ListApplicationGrants", "ListApplicationProviders",
            "ListApplications", "ListCustomerManagedPolicyReferencesInPermissionSet", "ListInstances",
            "ListManagedPoliciesInPermissionSet", "ListPermissionSetProvisioningStatus", "ListPermissionSets",
            "ListPermissionSetsProvisionedToAccount", "ListTagsForResource", "ListTrustedTokenIssuers",
            "ProvisionPermissionSet", "PutApplicationAccessScope", "PutApplicationAssignmentConfiguration",
            "PutApplicationAuthenticationMethod", "PutApplicationGrant", "PutInlinePolicyToPermissionSet",
            "PutPermissionsBoundaryToPermissionSet", "TagResource", "UntagResource", "UpdateApplication",
            "UpdateInstance", "UpdateInstanceAccessControlAttributeConfiguration", "UpdatePermissionSet",
            "UpdateTrustedTokenIssuer",
        ),
        read_only_anchors={"DescribePermissionSet": True, "ListInstances": True, "CreateAccountAssignment": False},
    ),
    "identitystore": Service(
        guide="https://docs.aws.amazon.com/singlesignon/latest/userguide/sso-info-in-cloudtrail.html",
        # The guide's list for the public Identity Store operations.
        management_events=(
            "CreateGroup", "CreateGroupMembership", "CreateUser", "DeleteGroup", "DeleteGroupMembership",
            "DeleteUser", "DescribeGroup", "DescribeGroupMembership", "DescribeUser", "GetGroupId",
            "GetGroupMembershipId", "GetUserId", "IsMemberInGroups", "ListGroupMemberships",
            "ListGroupMembershipsForMember", "ListGroups", "ListUsers", "UpdateGroup", "UpdateUser",
        ),
        read_only_anchors={"DescribeUser": True, "CreateUser": False},
    ),
    "route53": Service(
        guide="https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/logging-using-cloudtrail.html",
        # Every Route 53 call is a management event; these are the ones Floci serves. Records since 2024 name
        # each by its own name (CreateHostedZone, ChangeResourceRecordSets, ListHostedZones).
        management_events=(
            "AssociateVPCWithHostedZone", "ChangeResourceRecordSets", "ChangeTagsForResource", "CreateHealthCheck",
            "CreateHostedZone", "CreateReusableDelegationSet", "CreateVPCAssociationAuthorization",
            "DeleteHealthCheck", "DeleteHostedZone", "DeleteReusableDelegationSet",
            "DeleteVPCAssociationAuthorization", "DisassociateVPCFromHostedZone", "GetAccountLimit", "GetChange",
            "GetDNSSEC", "GetHealthCheck", "GetHealthCheckStatus", "GetHostedZone", "GetHostedZoneCount",
            "GetHostedZoneLimit", "GetReusableDelegationSet", "ListHealthChecks", "ListHostedZones",
            "ListHostedZonesByName", "ListHostedZonesByVPC", "ListResourceRecordSets", "ListReusableDelegationSets",
            "ListTagsForResource", "ListVPCAssociationAuthorizations", "UpdateHealthCheck",
            "UpdateHostedZoneComment",
        ),
        read_only_anchors={"ListHostedZones": True, "GetChange": True, "ChangeResourceRecordSets": False},
    ),
    "route53resolver": Service(
        guide="https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/logging-using-cloudtrail.html",
        # Every Route 53 Resolver call is a management event; these are the ones Floci serves. Records since
        # 2024 name each by its own name (DeleteResolverQueryLogConfig).
        management_events=(
            "AssociateFirewallRuleGroup", "AssociateResolverQueryLogConfig", "AssociateResolverRule",
            "CreateFirewallDomainList", "CreateFirewallRule", "CreateFirewallRuleGroup", "CreateResolverEndpoint",
            "CreateResolverQueryLogConfig", "CreateResolverRule", "DeleteFirewallDomainList", "DeleteFirewallRule",
            "DeleteFirewallRuleGroup", "DeleteResolverEndpoint", "DeleteResolverQueryLogConfig", "DeleteResolverRule",
            "DisassociateFirewallRuleGroup", "DisassociateResolverQueryLogConfig", "DisassociateResolverRule",
            "GetFirewallDomainList", "GetFirewallRuleGroup", "GetFirewallRuleGroupAssociation",
            "GetResolverDnssecConfig", "GetResolverEndpoint", "GetResolverQueryLogConfig",
            "GetResolverQueryLogConfigAssociation", "GetResolverRule", "GetResolverRuleAssociation",
            "ListFirewallDomainLists", "ListFirewallRuleGroupAssociations", "ListFirewallRuleGroups",
            "ListFirewallRules", "ListResolverDnssecConfigs", "ListResolverEndpointIpAddresses",
            "ListResolverEndpoints", "ListResolverQueryLogConfigAssociations", "ListResolverQueryLogConfigs",
            "ListResolverRuleAssociations", "ListResolverRules", "ListTagsForResource", "TagResource", "UntagResource",
            "UpdateFirewallRule", "UpdateFirewallRuleGroupAssociation", "UpdateResolverDnssecConfig",
            "UpdateResolverEndpoint", "UpdateResolverRule",
        ),
        read_only_anchors={"GetFirewallDomainList": True, "ListResolverRules": True,
                           "DeleteFirewallDomainList": False},
    ),
    "secretsmanager": Service(
        guide="https://docs.aws.amazon.com/secretsmanager/latest/userguide/cloudtrail_log_entries.html",
        management_events=(
            "BatchGetSecretValue",
            "CancelRotateSecret",
            "CreateSecret",
            "DeleteResourcePolicy",
            "DeleteSecret",
            "DescribeSecret",
            "GetRandomPassword",
            "GetResourcePolicy",
            "GetSecretValue",
            "ListSecretVersionIds",
            "ListSecrets",
            "PutResourcePolicy",
            "PutSecretValue",
            "RemoveRegionsFromReplication",
            "ReplicateSecretToRegions",
            "RestoreSecret",
            "RotateSecret",
            "StopReplicationToReplica",
            "TagResource",
            "UntagResource",
            "UpdateSecret",
            "UpdateSecretVersionStage",
            "ValidateResourcePolicy",
        ),
        read_only_anchors={"GetSecretValue": True, "DeleteSecret": False},
    ),
    "sns": Service(
        guide="https://docs.aws.amazon.com/sns/latest/dg/logging-using-cloudtrail.html",
        management_events=(
            "AddPermission", "CheckIfPhoneNumberIsOptedOut", "ConfirmSubscription", "CreatePlatformApplication",
            "CreatePlatformEndpoint", "CreateSMSSandboxPhoneNumber", "CreateTopic", "DeleteEndpoint",
            "DeletePlatformApplication", "DeleteSMSSandboxPhoneNumber", "DeleteTopic", "GetDataProtectionPolicy",
            "GetEndpointAttributes", "GetPlatformApplicationAttributes", "GetSMSAttributes",
            "GetSMSSandboxAccountStatus", "GetSubscriptionAttributes", "GetTopicAttributes",
            "ListEndpointsByPlatformApplication", "ListOriginationNumbers", "ListPhoneNumbersOptedOut",
            "ListPlatformApplications", "ListSMSSandboxPhoneNumbers", "ListSubscriptions",
            "ListSubscriptionsByTopic", "ListTagsForResource", "ListTopics", "OptInPhoneNumber",
            "PutDataProtectionPolicy", "RemovePermission", "SetEndpointAttributes",
            "SetPlatformApplicationAttributes", "SetSMSAttributes", "SetSubscriptionAttributes",
            "SetTopicAttributes", "Subscribe", "TagResource", "Unsubscribe", "UntagResource",
            "VerifySMSSandboxPhoneNumber",
        ),
        read_only_anchors={"ListTopics": True, "DeleteTopic": False},
        data_events=("Publish", "PublishBatch"),
        # PublishBatch is authorized as sns:Publish.
        reference_actions={"PublishBatch": ("Publish",)},
    ),
}


def output_for(service: str) -> Path:
    return RESOURCES / f"{service}-cloudtrail-events.json"


def fetch_reference(service: str, source: Path | None) -> tuple[dict, str]:
    """AWS's service reference for `service` and a provenance label for where it came from."""
    if source is not None:
        return json.loads(source.read_text(encoding="utf-8")), f"--source {source}"
    url = REFERENCE_URL.format(service=service)
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT_SECONDS) as response:
        payload = response.read().decode("utf-8")
    return json.loads(payload), url


def reference_actions(spec: Service, name: str) -> tuple[str, ...]:
    """The actions the reference authorizes a call under: its own name, the names SERVICES gives it, or, for a
    service authorized by method, the methods its routes take."""
    if name in spec.reference_actions:
        return spec.reference_actions[name]
    if not spec.route_models:
        return (name,)
    models = json.loads(REST_ROUTES.read_text(encoding="utf-8"))["models"]
    methods = {models[model]["operations"][name]["method"] for model in spec.route_models
               if name in models[model]["operations"]}
    if not methods:
        raise ValueError(f"no route of {spec.route_models} serves {name}")
    return tuple(sorted(methods))


def is_read_only(spec: Service, name: str, read_only: set[str]) -> bool:
    if name in spec.read_only_operations:
        return True
    if spec.route_models:
        return all(action in read_only for action in reference_actions(spec, name))
    return name in read_only


def model_operations(model: str) -> set[str]:
    """Every operation of the botocore model `model` (`ec2/2016-11-15`), as request_shapes locates it."""
    data, _ = resolve_botocore_data(None)
    return set(load_model(data, Path(model))["operations"])


def management_events(service: str, reference: dict | None = None, listed: list | None = None) -> list[str]:
    """The service's management events, sorted: the guide's list, or the model's operations the reference
    publishes (with no reference, those of `listed` the model defines)."""
    spec = SERVICES[service]
    if spec.model is None:
        return sorted(spec.management_events)
    operations = model_operations(spec.model)
    if reference is None:
        return sorted({name for name in listed or () if name in operations})
    published = {action.get("Name") for action in reference.get("Actions", [])}
    return sorted(operations & published)


def build(service: str, reference: dict, provenance: str) -> dict:
    spec = SERVICES[service]
    read_only = set(read_only_actions_from(reference)) | set(spec.read_only_operations)
    read_only |= {name for name, actions in spec.reference_actions.items() if set(actions) <= read_only}
    events = management_events(service, reference)
    recorded = (*spec.management_events, *spec.data_events)
    return {
        "_source": {
            "generator": "tools/aws/regen_cloudtrail_events.py",
            "managementEvents": spec.guide,
            "reference": provenance,
            "retrieved": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        },
        "managementEvents": events,
        **({"dataEvents": sorted(spec.data_events)} if spec.data_events else {}),
        "readOnlyActions": sorted(name for name in (*events, *spec.data_events) if is_read_only(spec, name, read_only)),
        **({"eventNames": dict(sorted(spec.event_names.items()))} if spec.event_names else {}),
    }


def render(document: dict) -> str:
    return json.dumps(document, indent=2) + "\n"


def validate(service: str, document: dict) -> list[str]:
    """Problems that make the vendored file unusable, rather than merely out of date."""
    spec = SERVICES[service]
    problems: list[str] = []
    events = document.get("managementEvents")
    expected = management_events(service, listed=events if isinstance(events, list) else [])
    if events != expected or not events:
        problems.append("managementEvents is not the guide's list, sorted" if spec.model is None
                        else f"managementEvents is not sorted or names a call {spec.model} does not define")
        events = expected
    data_events = document.get("dataEvents", [])
    if data_events != sorted(spec.data_events):
        problems.append("dataEvents is not the guide's list, sorted")
    for action in set(data_events) & set(events):
        problems.append(f"{action!r} is listed as both a management event and a data event")
    read_only = document.get("readOnlyActions")
    if not isinstance(read_only, list):
        return problems + ["readOnlyActions is missing"]
    if read_only != sorted(set(read_only)):
        problems.append("readOnlyActions is not sorted or lists an action twice")
    for action in read_only:
        if action not in events and action not in data_events:
            problems.append(f"readOnlyActions names {action!r}, which is not a management event or a data event")
    for action, expected in spec.read_only_anchors.items():
        if (action in read_only) != expected:
            problems.append(f"{action!r} should {'' if expected else 'not '}be read-only")
    names = document.get("eventNames", {})
    if names != dict(sorted(spec.event_names.items())):
        problems.append("eventNames is not SERVICES' list, sorted")
    for action in names:
        if action not in events:
            problems.append(f"eventNames names {action!r}, which is not a management event")
    return problems


def verify_against(service: str, document: dict, reference: dict) -> list[str]:
    """What the vendored file claims and the reference does not say."""
    published = {action.get("Name") for action in reference.get("Actions", [])}
    spec = SERVICES[service]
    problems = [f"{name!r} is not a {service} action AWS publishes"
                for name in (*management_events(service, listed=document.get("managementEvents")), *spec.data_events)
                if not any(action in published for action in reference_actions(spec, name))]
    if spec.model is not None and document.get("managementEvents") != management_events(service, reference):
        problems.append(f"managementEvents is not every operation of {spec.model} the reference publishes")
    expected = build(service, reference, "")["readOnlyActions"]
    if document.get("readOnlyActions") != expected:
        problems.append(f"readOnlyActions is {document.get('readOnlyActions')}, the reference gives {expected}")
    return problems


def check(service: str, output: Path, online: bool, source: Path | None) -> int:
    document = json.loads(output.read_text(encoding="utf-8"))
    problems = validate(service, document)
    if online and not problems:
        try:
            reference, _ = fetch_reference(service, source)
        except (OSError, ValueError) as e:
            # An unreachable reference, or an answer that is not JSON, verifies nothing.
            print(f"could not read the {service} service reference: {e}", file=sys.stderr)
            return 2
        problems = verify_against(service, document, reference)
    for problem in problems:
        print(f"{output.name}: {problem}", file=sys.stderr)
    return 1 if problems else 0


def regenerate(service: str, output: Path, source: Path | None) -> int:
    reference, provenance = fetch_reference(service, source)
    document = build(service, reference, provenance)
    problems = validate(service, document)
    if problems:
        for problem in problems:
            print(f"error: {service}: {problem}", file=sys.stderr)
        return 1
    output.write_text(render(document), encoding="utf-8")
    shown = output.relative_to(REPO_ROOT) if output.is_relative_to(REPO_ROOT) else output
    print(f"wrote {shown} from {provenance}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="offline: exit 1 when a vendored file is unusable")
    parser.add_argument("--verify", action="store_true", help="online: exit 1 when a vendored file is not AWS's")
    parser.add_argument("--service", choices=sorted(SERVICES), default=None, help="only this service")
    parser.add_argument("--source", type=Path, default=None,
                        help="read the service reference from this file (with --service)")
    parser.add_argument("--output", type=Path, default=None, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if (args.source is not None or args.output is not None) and args.service is None:
        parser.error("--source and --output need --service")

    status = 0
    for service in [args.service] if args.service else sorted(SERVICES):
        output = args.output if args.output is not None else output_for(service)
        if args.check or args.verify:
            result = check(service, output, args.verify, args.source)
        else:
            result = regenerate(service, output, args.source)
        # An unreachable reference (2) outranks a mismatch (1): nothing was verified.
        status = max(status, result)
    return status


if __name__ == "__main__":
    sys.exit(main())
