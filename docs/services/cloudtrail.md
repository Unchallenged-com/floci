# CloudTrail

**Protocol:** JSON 1.1 (`X-Amz-Target: com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.*`)
**Endpoint:** `POST http://localhost:4566/`

Floci emulates a CloudTrail trail's full life cycle and emits S3, SQS, DynamoDB, Lambda, SNS and EventBridge data
events, IAM API calls, SQS control plane calls, Secrets Manager, KMS, CloudWatch Logs, Lambda, CloudWatch, SNS,
EventBridge and EventBridge V2 API calls, DynamoDB control plane calls and some EC2 calls to the trail's destination
bucket as gzipped JSON log files at the AWS-shaped key path:

```
${prefix}AWSLogs/${accountId}/CloudTrail/${region}/yyyy/MM/dd/${accountId}_CloudTrail_${region}_${YYYYMMDDTHHMMZ}_${rand12}.json.gz
```

## Supported Actions

<!-- floci:actions:start -->
| Action | Description |
| --- | --- |
| `CreateTrail` | Creates a trail, optionally tagged via `TagsList`, and returns its ARN |
| `DescribeTrails` | Returns the settings for one or more trails |
| `GetTrail` | Returns the settings of one trail, named by name or by ARN |
| `DeleteTrail` | Deletes a trail |
| `UpdateTrail` | Updates the settings of an existing trail |
| `PutEventSelectors` | Configures the event selectors for a trail |
| `GetEventSelectors` | - |
| `StartLogging` | Starts logging for a trail |
| `StopLogging` | Stops logging for a trail |
| `GetTrailStatus` | Returns the logging status of a trail |
| `LookupEvents` | Returns the management events in the account's event history, newest first |
| `ListTrails` | - |
| `AddTags` | Adds or overwrites tags on a trail, identified by ARN |
| `RemoveTags` | Removes the given tag keys from a trail, identified by ARN |
| `ListTags` | Returns the tags for one or more trails, identified by ARN |
<!-- floci:actions:end -->

Basic event selectors honor `ReadWriteType` (`All`, `ReadOnly`, `WriteOnly`) and the data resource types
[`DataResource`](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DataResource.html) allows that Floci
records: `AWS::S3::Object` ARNs in any of these forms:

- `arn:aws:s3:::` — every bucket
- `arn:aws:s3:::bucket/` — every key in the bucket
- `arn:aws:s3:::bucket/prefix` — keys with the given prefix
- `arn:aws:s3:::bucket/prefix/key` — exact key match

and `AWS::DynamoDB::Table` ARNs: `arn:aws:dynamodb` for every table, a table's ARN for that table, each with its
stream; and `AWS::Lambda::Function` ARNs: `arn:aws:lambda` for every function, a function's ARN for that function
only ("Lambda function ARNs are exact"). SQS, SNS and EventBridge data events need advanced event selectors.

Advanced event selectors for data events evaluate the fields the
[`AdvancedFieldSelector`](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_AdvancedFieldSelector.html)
reference lists for data events, against the values the event's record carries: `eventCategory` (`Data`),
`eventSource` (`s3.amazonaws.com`, `sqs.amazonaws.com`, `dynamodb.amazonaws.com`, `lambda.amazonaws.com`,
`sns.amazonaws.com`, `events.amazonaws.com`), `eventName`, `eventType` (`AwsApiCall`), `readOnly` (`true` or `false`),
`resources.type` (`AWS::S3::Object`, `AWS::SQS::Queue`, `AWS::DynamoDB::Table`, `AWS::DynamoDB::Stream`,
`AWS::Lambda::Function`, `AWS::SNS::Topic`, `AWS::Events::EventBus`), `resources.ARN` and `userIdentity.arn`, with
every operator. A selector's `resources.ARN` is matched against the ARN of the resource of its `resources.type`: a
DynamoDB Streams read names both its table and its stream, so an `AWS::DynamoDB::Table` selector selects it too. Floci
has no console sessions, so `sessionCredentialFromConsole` is never `true`: `NotEquals true` matches every event,
`Equals true` none.

## Source address

`sourceIPAddress` is "the IP address that the request was made from"
([CloudTrail record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)):
the address of the connection Floci received the request on. An `X-Forwarded-For` header is not read on its own,
since any client can send one. Behind a reverse proxy, Quarkus's own proxy settings make the address it forwards
the source address, from the proxies they name only:

```bash
QUARKUS_HTTP_PROXY_PROXY_ADDRESS_FORWARDING=true
QUARKUS_HTTP_PROXY_ALLOW_X_FORWARDED=true
QUARKUS_HTTP_PROXY_TRUSTED_PROXIES=10.0.0.5   # the proxy's address or range
```

Quarkus takes the first address in `X-Forwarded-For`, so the proxy must set the header to the address its own
connection came from, replacing any the client sent (nginx's `proxy_set_header X-Forwarded-For $remote_addr`). A
proxy that appends to the client's header (nginx's `$proxy_add_x_forwarded_for`) leaves the client's choice first,
and that is what gets recorded.

With `floci.tls.enabled`, Floci's own TCP proxy relays every connection to Quarkus, so the source address is the
loopback address.

## Caller identity

Each record's `userIdentity` describes the caller as CloudTrail's
[userIdentity element](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html)
types it:

- `Root` for the account's own credentials (the `test` credential, or an access key ID that is the account ID), and
  for the credentials the root's `GetSessionToken` issued: `principalId` is the account ID, `arn` the account's
  `root` ARN, and `userName` the account's alias, absent when it has none, since "the userName field can't contain
  Root".
- `IAMUser` for a user's access key, and for the credentials a user's `GetSessionToken` issued, with `userName`.
- `AssumedRole` for a role session: `principalId` is the role ID and the session name, `arn` the session's
  `assumed-role` ARN, and `sessionContext.sessionIssuer` the role (`type: Role`). A session opened with
  `AssumeRoleWithWebIdentity` names its identity provider in `sessionContext.webIdFederationData.federatedProvider`:
  the IAM OIDC identity provider's ARN when the role's account has one for the token's issuer, the issuer's name
  otherwise.
- `FederatedUser` for a federation token, with the root or the IAM user that called `GetFederationToken` as its
  `sessionContext.sessionIssuer`.

Temporary credentials carry a `sessionContext` with the session's `attributes`: `creationDate`, when they were
issued, and `mfaAuthenticated`, `true` for a `GetSessionToken` session opened with an MFA code. A session opened with a source
identity names it in `sessionContext.sourceIdentity`. A long-term key carries no `sessionContext`.

A request IAM enforcement refuses names the same caller in its `errorMessage`.

## Encryption and CloudWatch Logs settings

`CreateTrail` and `UpdateTrail` record `KmsKeyId`, `CloudWatchLogsLogGroupArn` and `CloudWatchLogsRoleArn`, and `DescribeTrails` returns them, so a Terraform `aws_cloudtrail` with encryption or log delivery reads back what it declared. `UpdateTrail` with an empty value clears one, as on AWS. A log group without a role is refused with `InvalidCloudWatchLogsRoleArnException`, and a role without a log group with `InvalidCloudWatchLogsLogGroupArnException`. Log files are not encrypted, and `KmsKeyId` is stored as sent (an alias is not resolved to the key ARN, and an unknown key is not refused); the log group and the topic receive what the trail delivers ([CloudWatch Logs and SNS delivery](#cloudwatch-logs-and-sns-delivery)).

## S3 Hook Coverage

Floci emits a CloudTrail data event whenever any of these S3 ops runs
against a bucket matched by an active trail's selectors:

- `PutObject`, `GetObject`, `HeadObject`, `DeleteObject`, `ListObjects`,
  `GetObjectAcl`

Both success and `AwsException` paths emit; the latter populates
`errorCode` / `errorMessage` (`NoSuchKey`, `NoSuchBucketPolicy`, etc.).

If `floci.services.iam.enforcement-enabled` is set, IAM-deny responses also
emit records with `errorCode: "AccessDenied"`, for every operation CloudTrail
records as a data event on an object of a general purpose bucket, named as
CloudTrail names it and marked `readOnly` as it does. The operations, their
names and their flags come from `src/main/resources/aws/cloudtrail-s3-data-events.json`,
which `make cloudtrail-s3-data-events-sync` generates from botocore's S3 model,
the S3 user guide's [data events table](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
(vendored by `tools/aws/fetch_cloudtrail_s3_data_events.py`) and AWS's S3 service
reference. A request is named after the operation it matched, so `HeadBucket`,
`CopyObject`, `UploadPart` and `CreateMultipartUpload` are recorded as themselves
although they are checked as `s3:ListBucket` or `s3:PutObject`. `ListObjectsV2`
is recorded as `ListObjects`, the only name the guide lists for a general
purpose bucket, and `PutObjectRetention` as `PutObjectLockRetention`, as the
guide says. A request refused for a permission it needs besides its own, such
as `s3:PutObjectTagging` for an upload that sets tags, is recorded as the
operation. An operation CloudTrail records as a management event, such as
`ListBuckets` or `GetBucketPolicy`, is not recorded as a data event. A browser
`POST` upload, whose credential is in its form fields, is recorded as
`PostObject` when IAM refuses it.

## IAM Coverage

Every IAM API call is recorded as a management event, as CloudTrail
["logs all authenticated API requests to IAM"](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html):
one IAM ran, one IAM answered with an error, and, with `floci.services.iam.enforcement-enabled`, one IAM enforcement
refused.

- `eventSource` is `iam.amazonaws.com` and `awsRegion` the Region IAM signs for in the request's partition
  (`us-east-1` in `aws`). IAM is a global service, so only a trail with `IncludeGlobalServiceEvents` (the default)
  records its calls, and only a multi-Region trail or one whose home Region is that Region.
- `readOnly` is `true` for the actions AWS's service reference
  ([`iam.json`](https://servicereference.us-east-1.amazonaws.com/v1/iam/iam.json)) gives the Read or List access
  level, vendored as `readOnlyActions` in `iam-action-resources.json` by `make iam-action-resources-sync`.
- `requestParameters` holds the request's members, named with a lower first letter (`userName`, `policyArn`,
  `tags: [{"key": ..., "value": ...}]`), numbers and booleans typed as botocore's IAM model types them. A member the
  model marks sensitive (a password, a private key) is left out, and a request whose only members are sensitive
  (`ChangePassword`) has `"requestParameters": null`.
- `responseElements` is `null` for a failed call and for a read-only one, as CloudTrail
  "redacts the responseElements information" of a read-only event. Otherwise it holds the call's result
  (`{"accessKey": {...}}` for `CreateAccessKey`), numbers, booleans and timestamps typed as the model types them,
  timestamps written as CloudTrail writes them (`Oct 29, 2024 2:43:20 PM`), and without the members the model marks
  sensitive (`secretAccessKey`, a service-specific credential's password or secret, a virtual MFA device's seed).
- An error IAM models is recorded under its error shape's name: `NoSuchEntity` as `NoSuchEntityException`,
  `DeleteConflict` as `DeleteConflictException`, with IAM's message. A call IAM enforcement refuses, on its
  policies or because a `GetSessionToken` session without MFA cannot make it, is recorded as
  `errorCode: "AccessDenied"` and `"requestParameters": null`, with the message and the request ID the refusal
  answered with.
- `sourceIPAddress` is the address the request came from and `userAgent` its `User-Agent`; `requestID` is the one
  IAM answered with. `userIdentity` is the caller as it was before the call ran, so a key that deletes itself is
  still recorded as its user's.
- Like every management event, an IAM call also reaches the account's event history, which `LookupEvents` reads,
  whether or not a trail records it.

How each member is typed, which members are sensitive and each error's shape name are read from
`iam-cloudtrail-shapes.json`, which `make aws-data-sync` generates from the pinned botocore.

## SQS Coverage

The SQS calls CloudTrail records as management events are recorded, as the SQS Developer Guide
[lists them](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/logging-using-cloudtrail.html):
`AddPermission`, `CancelMessageMoveTask`, `CreateQueue`, `DeleteQueue`, `ListMessageMoveTasks`, `PurgeQueue`,
`RemovePermission`, `SetQueueAttributes`, `StartMessageMoveTask`, `TagQueue` and `UntagQueue`: one SQS ran, one SQS
answered with an error, and, with `floci.services.iam.enforcement-enabled`, one IAM enforcement refused. Each
reaches the account's event history whether or not a trail records it.

- `eventSource` is `sqs.amazonaws.com` and `awsRegion` the queue's Region.
- `readOnly` is `true` for `ListMessageMoveTasks` only, the one of them AWS's service reference
  ([`sqs.json`](https://servicereference.us-east-1.amazonaws.com/v1/sqs/sqs.json)) gives no Write, Permissions
  management or Tagging access level, vendored in `sqs-cloudtrail-events.json` by `make cloudtrail-events-sync`.
- `requestParameters` and `responseElements` hold the request's and the result's members, named with a lower first
  letter as the guide's event example names them (`queueUrl`, `mD5OfMessageBody`), a map's keys as sent
  (`"attributes": {"Policy": ...}`, `"tags": {"team": ...}`), typed as botocore's SQS model types them
  (`sqs-cloudtrail-shapes.json`). `responseElements` is `{"queueUrl": ...}` for `CreateQueue`,
  `{"taskHandle": ...}` for `StartMessageMoveTask`, and `null` for a call that answers nothing, for
  `ListMessageMoveTasks` and for a failed call.
- An error is recorded under its shape's name (`QueueDoesNotExist`), with SQS's message. A call IAM enforcement
  refuses is recorded as `AccessDenied` with `"requestParameters": null` and the message its refusal
  answers with.
- `resources` names the queue a `CreateQueue` created, as
  `[{"accountId": ..., "type": "AWS::SQS::Queue", "ARN": ...}]`, as a 2025 record of that call does. The other
  records carry none: no record of them shows any.

The guide's data events (`SendMessage`, `ReceiveMessage`, `DeleteMessage`, `ChangeMessageVisibility`, their batches,
`GetQueueAttributes`, `GetQueueUrl`, `ListQueues`, `ListQueueTags`, `ListDeadLetterSourceQueues`) are recorded for a
trail whose advanced event selectors select them, with `"eventCategory": "Data"` and `"managementEvent": false`, and
never reach the event history:

- `readOnly` is the service reference's access level, as for a management event (`ReceiveMessage` is read-only).
- A message's body is `"HIDDEN_DUE_TO_SECURITY_REASONS"` and its `messageAttributes` `{}`, a batch entry's too; a
  `ReceiveMessage`'s `messageAttributeNames` are each `"HIDDEN_DUE_TO_SECURITY_REASONS"`.
- `responseElements` is the result as for a management event: `null` for a read-only call and a call that answers
  nothing, a batch's `successful` and `failed` entries otherwise. A batch whose entries fail records no `errorCode`.
- `resources` names the queue, `ListQueues` every queue of the account (`arn:aws:sqs:<region>:<account>:*`).

Not recorded:

- A data event IAM enforcement refuses.
- A call made over SQS's Query protocol (`Action=CreateQueue` in a form body): botocore's SQS model no longer
  carries that protocol's member names, so its request cannot be read as the model's members. A call IAM enforcement
  refuses is recorded whichever protocol it uses.
- A call another service makes for the caller, such as a Step Functions task or an API Gateway integration.

## Secrets Manager Coverage

Every Secrets Manager call is recorded as a management event, as CloudTrail
["writes entries to your AWS CloudTrail log for all Secrets Manager operations"](https://docs.aws.amazon.com/secretsmanager/latest/userguide/cloudtrail_log_entries.html):
one Secrets Manager ran, one it answered with an error, and, with `floci.services.iam.enforcement-enabled`, one IAM
enforcement refused.

- `eventSource` is `secretsmanager.amazonaws.com` and `awsRegion` the request's Region.
- `readOnly` is `true` for the calls AWS's service reference
  ([`secretsmanager.json`](https://servicereference.us-east-1.amazonaws.com/v1/secretsmanager/secretsmanager.json))
  gives no Write, Permissions management or Tagging access level: `BatchGetSecretValue`, `DescribeSecret`,
  `GetRandomPassword`, `GetResourcePolicy`, `GetSecretValue`, `ListSecretVersionIds` and `ListSecrets`, vendored in
  `secretsmanager-cloudtrail-events.json` by `make cloudtrail-events-sync`.
- `requestParameters` and `responseElements` hold the request's and the result's members, named with a lower first
  letter (`secretId`, `filters: [{"key": ..., "values": [...]}]`), typed as botocore's Secrets Manager model types
  them (`"maxResults": 100`, `secretsmanager-cloudtrail-shapes.json`). The members the model marks sensitive are left
  out, as the API Reference says of `SecretString` and `SecretBinary`: "the service does not include it in AWS
  CloudTrail log entries". The secret's ARN is `arn`, as CloudTrail has written it since February 2024 (it was
  `aRN` before). `responseElements` is `null` for a read-only call, for a call that answers nothing and for a failed
  one.
- `BatchGetSecretValue` is recorded as one `BatchGetSecretValue` event, not one `GetSecretValue` event per secret.
- `resources` names the secret as `[{"accountId": ..., "type": "AWS::SecretsManager::Secret", "ARN": ...}]` when the
  request names it by its full ARN, on `DeleteSecret`, `DescribeSecret`, `GetResourcePolicy`, `GetSecretValue` and
  `PutSecretValue`, and on a `DescribeSecret` that failed with `ResourceNotFoundException`, as records of those calls
  from July 2026 do. Every one of those records names the secret by its full ARN, so a call that names it by its name
  carries none, nor does any other call (`CreateSecret`, `ListSecrets` and `BatchGetSecretValue` records carry none).
- An error is recorded under its code (`ResourceNotFoundException`), with Secrets Manager's message. A call IAM
  enforcement refuses is recorded as `AccessDenied` with `"requestParameters": null` and the message its refusal
  answers with.

Its records reach EventBridge as every other record does ([EventBridge delivery](#eventbridge-delivery)).

A call another service makes to Secrets Manager for the caller, such as an API Gateway integration or a Step Functions
task, is recorded too, without the `invokedBy` that names that service on AWS. A timestamp in `responseElements`
(`deletionDate`) is written in epoch seconds, as Secrets Manager answers it.

Not recorded: the service events Secrets Manager logs for rotation, replication and version deletion
(`RotationSucceeded`, `StartSecretVersionDelete`, ...).

## KMS Coverage

Every KMS call is recorded as a management event, as CloudTrail
["logs all AWS KMS operations, including read-only operations, ... operations that manage KMS keys, ... and cryptographic operations"](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html):
one KMS ran, one it answered with an error, and, with `floci.services.iam.enforcement-enabled`, one IAM enforcement
refused. Each record follows the guide's examples of that operation (`ct-<operation>.html`).

- `eventSource` is `kms.amazonaws.com`. `readOnly` is `true` for the reads AWS's service reference
  ([`kms.json`](https://servicereference.us-east-1.amazonaws.com/v1/kms/kms.json)) gives no mutating access level and for
  the [cryptographic operations](https://docs.aws.amazon.com/kms/latest/developerguide/kms-cryptography.html#cryptographic-operations)
  (`Encrypt`, `Decrypt`, `ReEncrypt`, `GenerateDataKey*`, `Sign`, `Verify`, `GenerateMac`, `VerifyMac`,
  `GenerateRandom`, `DeriveSharedSecret`), which the guide's examples record read-only
  (`kms-cloudtrail-events.json`, `make cloudtrail-events-sync`).
- `requestParameters` and `responseElements` hold the members with a lower first letter, typed as botocore's KMS
  model types them (`kms-cloudtrail-shapes.json`), without plaintext and without any binary member ("The ciphertext in
  the request and the plaintext in the response are omitted"), and a timestamp is written as the guide's examples write
  one (`"creationDate": "Aug 10, 2022, 10:38:27 PM"`). A `Decrypt` record always carries the key it used as `keyId`
  and its `encryptionAlgorithm`.
- `responseElements` is `null` for a read-only call, the cryptographic operations included, and carries the key's ARN
  as `keyId` for `CreateAlias`, `CreateGrant`, `DeleteAlias`, `DisableKey`, `EnableKey`, `EnableKeyRotation`,
  `ImportKeyMaterial`, `TagResource`, `UntagResource`, `UpdateAlias` and `UpdatePrimaryRegion`, as KMS does "even when
  the AWS KMS API operation doesn't return the key ARN". A `CreateGrant` record carries the grant's ID, not its token.
- `resources` lists the keys the call used as `AWS::KMS::Key`: the source and then the destination key of a
  `ReEncrypt`, the key then its alias for `CreateAlias`, the alias then its key for `UpdateAlias` and `DeleteAlias`,
  the primary key (not the replica) for `ReplicateKey`, and none (`[]`) for a call that uses no key, such as
  `ListAliases` or `GenerateRandom`.
- An error is recorded under its `__type` (`NotFoundException`); a call IAM enforcement refuses as `AccessDenied`
  with `"requestParameters": null` and the message its refusal answers with. A call
  another service makes to KMS through its API for the caller is recorded too, without `invokedBy`.

Not recorded: the `keyMaterialId` of a cryptographic operation's `additionalEventData`, the `CreateKey` entry a
`ReplicateKey` request also results in, the `DeleteKey` and `RotateKey`
events KMS logs when it deletes or rotates a key on its own (Floci does neither), and KMS calls other services make
internally for their own encryption (S3, Secrets Manager).

## CloudWatch Logs Coverage

The CloudWatch Logs calls CloudTrail records are recorded as management events, as the CloudWatch Logs guide
[lists them](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/logging_cw_api_calls_cwl.html) (`CreateLogGroup`,
`DeleteLogGroup`, `PutRetentionPolicy`, `PutSubscriptionFilter`, `DeleteSubscriptionFilter`, `CreateExportTask`,
`PutResourcePolicy`, `GetLogEvents`, `FilterLogEvents`, `StartQuery` and the rest): one CloudWatch Logs ran, one it
answered with an error, and, with `floci.services.iam.enforcement-enabled`, one IAM enforcement refused. A call the list
leaves out, such as `PutLogEvents`, is not recorded.

- `eventSource` is `logs.amazonaws.com`, and the record carries `"apiVersion": "20140328"`, as the guide's
  `CreateExportTask` example does.
- `readOnly` is `true` for the calls AWS's service reference
  ([`logs.json`](https://servicereference.us-east-1.amazonaws.com/v1/logs/logs.json)) gives no mutating access level
  (`logs-cloudtrail-events.json`, `make cloudtrail-events-sync`).
- `requestParameters` and `responseElements` hold the members as botocore's model names and types them
  (`logGroupName`, `"retentionInDays": 1`, `"taskId"`, `logs-cloudtrail-shapes.json`); `responseElements` is `null`
  for a read-only call, for a call that answers nothing and for a failed one.
- `resources` names the log group a `FilterLogEvents` names by `logGroupName`, as
  `[{"accountId": ..., "type": "AWS::Logs::LogGroup", "ARN": ...}]` with the log group's ARN without `:*`, as a 2026
  record of that call does. The other records carry none, as the 2024 to 2026 records of `CreateLogStream`,
  `DeleteLogGroup` and `DeleteLogStream` do.
- An error is recorded under its `__type` (`ResourceNotFoundException`); a call IAM enforcement refuses as `AccessDenied`
  with `"requestParameters": null` and the message its refusal answers with. A call an
  API Gateway integration makes is recorded too, without `invokedBy`.

## EC2 Coverage

"All Amazon EC2 API actions are logged as management events"
([Amazon EC2 API Reference](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/using-cloudtrail.html)), but an EC2
record writes a call's members in EC2's own schema rather than botocore's, which no published source carries. Floci
records the EC2 calls a record shows, as it shows them, a record from 2024 or later first, then an AWS guide's example,
then an older record (`ec2-cloudtrail-events.json`):

- instances: `RunInstances`, `StartInstances`, `StopInstances`, `TerminateInstances`, `ModifyInstanceAttribute`,
  `GetPasswordData`;
- security groups: `CreateSecurityGroup`, `DeleteSecurityGroup`, `AuthorizeSecurityGroupIngress`,
  `AuthorizeSecurityGroupEgress`, `RevokeSecurityGroupIngress`, `RevokeSecurityGroupEgress`,
  `ModifySecurityGroupRules`;
- volumes and snapshots: `CreateVolume`, `DeleteVolume`, `AttachVolume`, `DetachVolume`, `CreateSnapshot`,
  `CopySnapshot`, `DeleteSnapshot`, `ModifySnapshotAttribute`;
- images and key pairs: `CreateImage`, `CopyImage`, `DeregisterImage`, `ModifyImageAttribute`, `CreateKeyPair`,
  `ImportKeyPair`;
- network ACLs and flow logs: `CreateNetworkAcl`, `DeleteNetworkAcl`, `CreateNetworkAclEntry`,
  `ReplaceNetworkAclEntry`, `DeleteNetworkAclEntry`, `CreateFlowLogs`, `DeleteFlowLogs`.

Other EC2 calls are not recorded yet.

- `requestParameters` follow those records: a list is `{"items": [...]}` and an empty one `{}`
  (`"instancesSet": {"items": [{"instanceId": ...}]}`, `"ipPermissions": {"items": [{"ipRanges": {"items": [{"cidrIp": ...}]}, "groups": {}}]}`),
  tags are `"tagSpecificationSet": {"items": [{"resourceType": ..., "tags": [{"key": ..., "value": ...}]}]}`, and a
  member is named and typed as its record shows it rather than as the request sends it (`CreateVolume`'s `zone` and its
  `size` as text, `CreateSecurityGroup`'s `groupDescription`, a network ACL entry's `aclProtocol`). Defaults the records
  show are written when the request leaves them out: `RunInstances`'s `blockDeviceMapping`, `disableApiStop`,
  `disableApiTermination` and `monitoring`, `DeleteSnapshot`'s and `DetachVolume`'s `force`, `DeleteVolume`'s
  `reportVolumeFailure`, `AttachVolume`'s `deleteOnTermination`, `CreateKeyPair`'s `keyType` (`rsa`) and `keyFormat`
  (`pem`), and a network ACL entry's empty `icmpTypeCode` and `portRange`. `ModifyInstanceAttribute` writes user data as
  `"<sensitiveDataRemoved>"` and `ModifySnapshotAttribute` names its attribute `CREATE_VOLUME_PERMISSION`.
  `CreateFlowLogs`, `DeleteFlowLogs` and `ModifySecurityGroupRules` write their request and answer as their XML
  (`{"DeleteFlowLogsRequest": {"FlowLogId": {"content": ..., "tag": 1}}}`). A member no record shows (a key pair,
  security groups or an instance profile on `RunInstances`, another attribute on `ModifyInstanceAttribute`, a
  snapshot's or a copied image's description, an ICMP type on a network ACL entry) is left out.
- `responseElements` is the call's answer with its XML names (`instancesSet`, `securityGroupRuleSet`), lists in `items`,
  the answer's `requestId`, a boolean result as `_return`, timestamps in epoch milliseconds and key material as
  `"<sensitiveDataRemoved>"` (`ec2-cloudtrail-shapes.json`), and where a record shows otherwise, as it shows it:
  `CreateVolume`'s `zone` and `size` and `CreateSnapshot`'s `volumeSize` as text, a network ACL's `isDefault` and its
  entries' `aclProtocol`, and only the members their records show for `CreateVolume`, `CreateSnapshot`, `AttachVolume`
  and `DetachVolume`; `null` for a read-only call (`GetPasswordData`) and a failed one.
- An error is recorded as `Client.<code>` (`Client.InvalidNetworkAclID.NotFound`); a call IAM enforcement refuses as
  `Client.UnauthorizedOperation` with EC2's message and its members, as AWS keeps them for a refused EC2 call.
- No record carries `resources`, as none of the records of these calls from 2024 on shows any.

## Lambda Coverage

"Lambda supports logging the following actions as management events in CloudTrail log files"
([Lambda Developer Guide](https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html)). Floci records
those calls (`lambda-cloudtrail-events.json`) under the name a record gives each: most carry the API version they are
served under (`CreateFunction20150331`, `UpdateFunctionCode20150331v2`, `PublishLayerVersion20181031`), the newer ones
their own (`CreateFunctionUrlConfig`). Floci also records the calls the guide leaves out that real logs record as
management events: `GetAccountSettings20160819`, `GetEventSourceMapping20150331`, `GetFunctionCodeSigningConfig`,
`GetFunctionEventInvokeConfig`, `ListAliases20150331`, `ListLayers20181031`, `ListTags20170331` and
`ListVersionsByFunction20150331`. `GetLayerVersionPolicy` is not recorded: no record shows its event name, which the
guide gives without a version where records of its neighbors carry one.

- `requestParameters` are the call's members from its path, its query and its body, with a lower first letter and
  typed as botocore's Lambda model types them (`"functionName"`, `"maxItems": 10000`). The members the model marks
  sensitive are left out, as the guide says of `Environment` and `ZipFile`: `"code": {}`, `"environment": {}`.
  `CreateFunction` and `UpdateFunctionConfiguration` always write `"environment": {}`. `UpdateFunctionCode` names the
  function by its ARN, adds its `fullyQualifiedArn`, and writes `"dryRun": false` when the request leaves it out.
- `responseElements` is the answer in the same form, with `"environment": {}` in a function's configuration; `null`
  for a read-only call, a call that answers nothing (`DeleteFunction`, `RemovePermission`) and a failed one.
  `PublishLayerVersion` carries `"additionalEventData": {"signatureStatus": "VALID"}`.
- A failed call keeps its members, under its error's type (`ResourceNotFoundException`); a call IAM enforcement refuses
  is recorded as `AccessDenied` with `"requestParameters": null`.
- No record carries `resources`, as the 2026 records of these calls made by a user show none. A `GetFunction`,
  `GetFunctionCodeSigningConfig` or `GetFunctionConfiguration` names the function (`"type": "function"`) only
  when a service makes it with the function's ARN, such as AWS Resource Explorer; such calls are not emulated.
- `Invoke`, a data event, is recorded for a trail whose selectors select the function, as 2026 records show it:
  `requestParameters` the function's ARN followed by the qualifier the call names (`"functionName"`), the
  `invocationType` when the call sends one, and its `qualifier`, never the payload; `"responseElements": null`;
  `additionalEventData` the version that ran (`"functionVersion": "...:function:name:$LATEST"`, an alias's version),
  with `"customerEniId": ""` for a synchronous invocation; and the unqualified function in `resources`. A call Lambda
  refuses or fails is not recorded, and neither is the `InvokeExecution` record AWS writes for an asynchronous
  invocation: no record of 2024 on shows the former but for a payload that is not JSON, which Floci accepts.

## DynamoDB Coverage

"CloudTrail captures all API calls for DynamoDB as events", and "The following API actions are logged by default as
events in CloudTrail files"
([DynamoDB Developer Guide](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/logging-using-cloudtrail.html)),
followed by the DynamoDB list (`CreateTable`, `UpdateTable`, `DeleteTable`, `CreateBackup`, `DeleteBackup`,
`RestoreTableFromBackup`, `RestoreTableToPointInTime`, `UpdateTimeToLive`, `TagResource`, the global table calls, the
`Describe*` and `List*` calls) and the DynamoDB Streams one (`DescribeStream`, `ListStreams`). Floci records those
calls, and the other calls it serves that the guide's data plane list leaves out (`UpdateContinuousBackups`,
`ExportTableToPointInTime`, `DescribeExport`, `ListExports`, `ImportTable`, `DescribeImport`, `ListImports`,
`PutResourcePolicy`, `GetResourcePolicy`, `DeleteResourcePolicy`, the Kinesis streaming destination and contributor
insights calls, `DescribeEndpoints`), made over DynamoDB's JSON protocol (`dynamodb-cloudtrail-events.json`): one
DynamoDB ran, one it answered with an error, and, with `floci.services.iam.enforcement-enabled`, one IAM enforcement
refused. The list's reserved capacity, Application Auto Scaling and DAX calls are not DynamoDB API calls. The item
calls, PartiQL, transactions and the Streams reads (`GetRecords`, `GetShardIterator`) are data events, recorded below.

- `eventSource` is `dynamodb.amazonaws.com`, a Streams call's too, and the record carries `"apiVersion": "2012-08-10"`,
  as the guide's [log entries](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/understanding-ddb-log-entries.html)
  do.
- `readOnly` is `true` for the calls AWS's service reference
  ([`dynamodb.json`](https://servicereference.us-east-1.amazonaws.com/v1/dynamodb/dynamodb.json)) gives no mutating
  access level (`make cloudtrail-events-sync`).
- `requestParameters` and `responseElements` hold the members as botocore's DynamoDB and DynamoDB Streams models name
  and type them (`"tableName"`, `"tableDescription"`, `dynamodb-cloudtrail-shapes.json`,
  `dynamodbstreams-cloudtrail-shapes.json`), timestamps in an answer written as the guide's `UpdateTable` entry writes
  them (`"creationDateTime": "May 3, 2015 11:34:14 PM"`); `responseElements` is `null` for a read-only call, for a call
  that answers nothing and for a failed one.
- `resources` names the table a `DescribeTable` names by its name, as
  `[{"accountId": ..., "type": "AWS::DynamoDB::Table", "ARN": ...}]`, as 2026 records of that call do. The other
  records carry none, as a 2026 `ListTables` record does; no record from 2024 on shows one on the others.
- An error is recorded under its shape's name (`ResourceNotFoundException`); a call IAM enforcement refuses as
  `AccessDenied` with `"requestParameters": null` and the message its refusal answers with.

The guide's data events are recorded for a trail whose selectors select their table or stream, with
`"eventCategory": "Data"` and `"managementEvent": false`, and never reach the event history. "Non key attribute values
will be redacted in the CloudTrail logs of actions using the PartiQL API, and will not appear in logs of actions using
the classic API" ([log entries](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/understanding-ddb-log-entries.html)):

- `responseElements` is always `null`.
- An item call records its `key`, each key value as a plain string in the table's key order
  (`"key": {"pk": "a", "sk": "1.25"}`, a number in its shortest form), a written item as the names of its attributes
  (`"items": ["pk", "sk", "secret"]`), and its other members as for a management event, `ReturnValues` as
  `returnValue`. `expressionAttributeValues` and the legacy members that carry values (`Expected`,
  `AttributeUpdates`, `KeyConditions`, `QueryFilter`, `ScanFilter`, `ExclusiveStartKey`) are left out. A `Query`
  records the partition key value its key condition names, in `key`.
- A batch or a transaction records its items as one `requestItems` list, each with its `operation` (`Put`,
  `Delete`, `Update`, `ConditionCheck`, `Get`) and `tableName`; a `BatchGetItem` each table's `keys`.
- A PartiQL call records its statements only, each value not compared with or given to a key attribute written
  `***(Redacted)`; a `BatchExecuteStatement` also its `returnConsumedCapacity` (`NONE` by default). PartiQL calls are
  never read-only, a `SELECT` included.
- `resources` names every table the call acts on; a Streams read names the table and its stream
  (`AWS::DynamoDB::Table`, `AWS::DynamoDB::Stream`).

Not recorded:

- `SearchVectors`: no entry or record shows what its record keeps of the vector it is given.
- A data event IAM enforcement refuses.
## CloudWatch Coverage

"CloudWatch supports logging the following actions as events in CloudTrail log files"
([CloudWatch User Guide](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/logging_cw_api_calls.html)).
Floci records those calls (`cloudwatch-cloudtrail-events.json`) under their own names, with `DeleteAlarms` for the
guide's `DeleteAlarmActions`, which is no CloudWatch action, whether they are made over the Query protocol, JSON or
CBOR. The metric calls (`PutMetricData`, `GetMetricData`, `GetMetricStatistics`, `ListMetrics`) are data events and are
not recorded here.

- `eventSource` is `monitoring.amazonaws.com`. `requestParameters` are the request's members with a lower first letter,
  typed as botocore's CloudWatch model types them, a list as a JSON array (`"alarmNames": ["cpu-mon"]`,
  `"threshold": 80.0`), read from a Query form or a JSON body alike.
- `responseElements` is the answer in the same form; `null` for a read-only call (`DescribeAlarms`), a call that answers
  nothing (`PutMetricAlarm`, `DeleteAlarms`, `SetAlarmState`) and a failed one.
- A failed call keeps its members, under the code it answered (`ResourceNotFound`); a call IAM enforcement refuses is
  recorded as `AccessDenied` with `"requestParameters": null`.
- No record carries `resources`, as `DescribeAlarms` (2025, 2026) and `DeleteAlarms` (2024) records show none. A
  `ListDashboards` AWS Resource Explorer makes names `AWS::CloudWatch::Metric`; such calls are not emulated.

## SNS Coverage

"AWS SNS logs the following SNS control plane operations to CloudTrail as management events"
([SNS Developer Guide](https://docs.aws.amazon.com/sns/latest/dg/logging-using-cloudtrail.html)). Floci records those
calls (`sns-cloudtrail-events.json`) under their own names, whether they are made over the Query protocol or JSON.
`Publish` and `PublishBatch`, data events, are recorded for a trail whose advanced selectors select the topic.

- `eventSource` is `sns.amazonaws.com`. `requestParameters` are the request's members with a lower first letter, typed
  as botocore's SNS model types them (`"name": "alerts"`, `"returnSubscriptionArn": true`), read from a Query form or a
  JSON body alike. The address an email subscription names is written `"endpoint": "REDACTED"`.
- `responseElements` is the answer in the same form (`"topicArn"`, `"subscriptionArn"`); `null` for a read-only call
  (`ListTopics`, `GetTopicAttributes`), a call that answers nothing (`DeleteTopic`, `SetTopicAttributes`) and a failed
  one.
- A failed call keeps its members, under the name of the error shape that answers its code (`NotFoundException`); a
  call IAM enforcement refuses is recorded as `AccessDenied` with `"requestParameters": null`.
- `resources` names the topic a `GetTopicAttributes` that failed with `NotFoundException` asked for, as
  `[{"accountId": ..., "type": "AWS::SNS::Topic", "ARN": ...}]`, as a 2026 record of that call does. The other
  records carry none, a successful `GetTopicAttributes` included, as 2024 and 2025 records of `GetTopicAttributes`,
  `CreateTopic`, `Subscribe` and `ListTopics` do.
- A `Publish` or `PublishBatch` record follows the guide's examples and 2026 records: the request's members, with
  `message`, `subject` and `messageAttributes` written `"HIDDEN_DUE_TO_SECURITY_REASONS"`, a batch entry's too; the
  answer's `messageId`, or a batch's `successful` and `failed` entries; and the topic in `resources`, a failed call's
  included. A publish to a phone number or an endpoint names no topic and is not recorded.
- "When you aren't logged in to Amazon Web Services (unauthenticated mode), CloudTrail does not log the
  `ConfirmSubscription` or `Unsubscribe` actions": following a confirmation or unsubscribe link without credentials
  leaves no record.
## EventBridge Coverage

"All Amazon EventBridge API operations except PutEvents and PutPartnerEvents are control plane operations"
([EventBridge User Guide](https://docs.aws.amazon.com/eventbridge/latest/userguide/logging-using-cloudtrail.html)), so
every other operation of botocore's EventBridge model is recorded as a management event (`PutRule`, `PutTargets`,
`DisableRule`, `DeleteRule`, `PutPermission`, `CreateConnection`, `DeleteEventBus` and the rest,
`events-cloudtrail-events.json`): one EventBridge ran, one it answered with an error, and, with
`floci.services.iam.enforcement-enabled`, one IAM enforcement refused. `PutEvents`, a data event, is recorded for a
trail whose advanced selectors select a bus it puts events on; `PutPartnerEvents`, which Floci does not serve, is not.

- `eventSource` is `events.amazonaws.com`, and the record carries `"apiVersion": "2015-10-07"`, as the guide's
  `PutRule` example does.
- `readOnly` is `true` for the calls AWS's service reference
  ([`events.json`](https://servicereference.us-east-1.amazonaws.com/v1/events/events.json)) gives no mutating access
  level (`Describe*`, `List*`, `TestEventPattern`).
- `requestParameters` and `responseElements` hold the members as botocore's model names and types them (`name`,
  `eventPattern`, `state`, `"ruleArn"`, `events-cloudtrail-shapes.json`). A timestamp is written as the guide's
  `PutPartnerEvents` example writes one (`"Mar 7, 2026, 12:51:07 AM"`). The members the model marks sensitive are left
  out: a connection's API key value, password and client secret, its sensitive header, query string and body values,
  a Redshift target's SQL and an AppSync target's GraphQL operation. `responseElements` is `null` for a read-only call,
  for a call that answers nothing and for a failed one.
- An error is recorded under its `__type` (`ResourceNotFoundException`); a call IAM enforcement refuses as
  `AccessDenied` with `"requestParameters": null`, the message its refusal answers with and no `apiVersion`. A call an
  API Gateway integration makes is recorded too, without `invokedBy`.
- No management event record carries `resources`, as none of the records of these calls from 2024 on shows any.
- A `PutEvents` record follows the guide's example and 2026 records: one record for each call, its entries with each
  `detail` written `"HIDDEN_DUE_TO_SECURITY_REASONS"`, the answer's `failedEntryCount` and entries (a failed entry's
  `errorCode` included, without a top-level error), and each bus the entries name once in `resources`, as
  `{"type": "AWS::Events::EventBus", "ARN": ...}` without `accountId`. A call that fails as a whole is not recorded.
- An EventBridge record a logging trail selects reaches the default bus as any other
  ([EventBridge delivery](#eventbridge-delivery)), as `aws.events`; that delivery is not a call, so it records nothing.

## EventBridge V2 Coverage

"CloudTrail records Custom Event Bus API calls with the event source `eventsv2.amazonaws.com`. `PutEvents` and
`PutRawEvents` publish events to a bus. Every other Custom Event Bus API operation is a management event"
([EventBridge User Guide](https://docs.aws.amazon.com/eventbridge/latest/userguide/logging-using-cloudtrail.html)), so
every [EventBridge V2](eventbridgev2.md) call Floci serves but those two is recorded as a management event
(`CreateEventBus`, `CreateSubscriber`, `RevokeResource`, `DeleteEventBus` and the rest,
`eventsv2-cloudtrail-events.json`): one EventBridge V2 ran, one it answered with an error, and, with
`floci.services.iam.enforcement-enabled`, one IAM enforcement refused.

- `eventSource` is `eventsv2.amazonaws.com`, and the record carries no `apiVersion`, as the guide's
  `PutResourcePolicy` example does.
- `readOnly` is `true` for the calls AWS's service reference
  ([`events.json`](https://servicereference.us-east-1.amazonaws.com/v1/events/events.json), where EventBridge V2's
  actions are) gives no mutating access level (`Describe*`, `List*`, `GetResourcePolicy`).
- `requestParameters` and `responseElements` hold the members as botocore's model names and types them
  (`eventBusArn`, `name`, `subscriberArn`, `eventsv2-cloudtrail-shapes.json`). A timestamp is written in ISO 8601 to
  the second, as eventVersion 1.11 records of 2026 write EventBridge's (`"2026-09-26T22:25:32Z"`). The members the
  model marks sensitive are left out: a filter's event pattern, a subscriber's target parameters and JSONata
  transformer, a webhook's URL and secret value. `responseElements` is `null`
  for a read-only call, for a call that answers nothing and for a failed one.
- An error is recorded under its type (`ResourceNotFoundException`); a call IAM enforcement refuses as
  `AccessDenied` with `"requestParameters": null` and the message its refusal answers with.
- No record carries `resources`. The guide's example shows the bus in a `PutResourcePolicy` record
  (`AWS::EventsV2::EventBus`), a call Floci does not serve.

## EventBridge delivery

"CloudTrail sends the following types of events to the default EventBridge event bus", the first of them
`AWS API Call via CloudTrail`, and "To record events with one of the CloudTrail `detail-type` values, you must enable
a CloudTrail trail with logging"
([EventBridge User Guide](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html)).
Every record a logging trail selects, management or data event, is also put on the default bus once, however many
trails select it:

- `source` is `aws.<service>` for the record's `<service>.amazonaws.com` (`aws.lambda`, `aws.iam`), `detail-type`
  follows the record's `eventType` (`AWS API Call via CloudTrail` for `AwsApiCall`), `account` and `region` are the
  record's, `resources` is `[]`, and `detail` is the record, as the Amazon EBS User Guide's `detachVolume` example
  (2024) shows one.
- A global service's record is logged in US East (N. Virginia), so an IAM call reaches the default bus there, whatever
  Region it was signed for.
- A record over 256 KB is not sent: "CloudTrail does not send these events to CloudWatch Logs or EventBridge".
- A rule in the default `ENABLED` state matches write management events and data events; a read-only management event
  is matched only by a rule in the `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS` state, on the default bus or on a
  bus a rule forwards it to.
- Delivery runs in the background on two workers with a bounded queue of 256 events, so a slow target never holds the
  call. It is best effort: a full queue drops the event, and an emulator reset discards queued events and waits up to
  30 seconds for active deliveries before storage is cleared.

## CloudWatch Logs and SNS delivery

Each log file a trail writes to its bucket is also sent to the trail's log group and its topic, when it names them:

- **CloudWatch Logs**
  ([CloudTrail User Guide](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/send-cloudtrail-events-to-cloudwatch-logs.html)):
  each record is one event of the stream `<account_ID>_CloudTrail_<trail_region>`, created when missing, which a
  multi-Region trail's records from every Region share. The event's message is the record and its timestamp the time
  of delivery. CloudTrail writes them as the trail's `CloudWatchLogsRoleArn`: with IAM enforcement on, the role must
  trust `cloudtrail.amazonaws.com` and allow `logs:CreateLogStream` and `logs:PutLogEvents` on the stream. A record over
  256 KB is not sent. The log group's metric filters and subscription filters see the events as any others.
- **SNS**
  ([CloudTrail User Guide](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/configure-sns-notifications-for-cloudtrail.html)):
  one notification for each log file, whose `Message` is `{"s3Bucket": "<bucket>", "s3ObjectKey": ["AWSLogs/..."]}`, to
  the topic `SnsTopicName` names, by its name in the trail's Region or by its ARN. With IAM enforcement on, the topic's
  policy must allow `cloudtrail.amazonaws.com` to publish.
- `GetTrailStatus` reports each one's latest delivery as `LatestCloudWatchLogsDeliveryTime` and
  `LatestNotificationTime`, and a delivery that failed or was refused as `LatestCloudWatchLogsDeliveryError` and
  `LatestNotificationError` (`AccessDeniedException: ...`, `AuthorizationError: ...`, or the error the service answered),
  until a delivery succeeds.

## Management events and selectors

New trails include management events by default. Basic selectors honor `IncludeManagementEvents`, `ReadWriteType`
(against each event's `readOnly`), and source exclusions. Advanced selectors evaluate `eventCategory`, `eventSource`,
`eventName`, `readOnly`, `eventType`, and `userIdentity.arn`; unsupported fields do not match these records.

Records have `eventCategory: Management` and `managementEvent: true`. Buffers and background S3 delivery retain the
originating account, including when different accounts use the same trail name. Multi-region trails cover regions
within their own partition.

## Event History

`LookupEvents` reads the event history: every management event Floci records, in the caller's
account and region, whether or not a trail is logging, as on AWS. Events come back newest first, at most 50 a page
with a `NextToken` for the rest (as on AWS, the token is accepted only with the same parameters), and can be narrowed by `StartTime`, `EndTime` and one
`LookupAttributes` entry (`EventId`, `EventName`, `EventSource`, `ReadOnly`, `Username` or
`AccessKeyId`). Each event carries `CloudTrailEvent`, the full record as a trail delivers it.

The history keeps 90 days and at most 10,000 events per account and region, in memory: it does not
survive a restart, and an emulator reset empties it. `LookupEvents` does not read the resources a record names (the
queue an SQS `CreateQueue` record names), so `Resources` is empty and a `ResourceType` or `ResourceName` attribute
matches nothing. Floci records no Insights events, so `EventCategory: insight`
returns an empty page; any other category is refused with `InvalidEventCategoryException`.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `FLOCI_SERVICES_CLOUDTRAIL_ENABLED` | `true` | Enable or disable the service |
| `FLOCI_SERVICES_CLOUDTRAIL_FLUSH_INTERVAL_SECONDS` | `60` | How often the writer flushes buffered records into the destination bucket. Real CloudTrail delivers with ~5 minute latency; the local default is shorter for fast feedback loops. |

## Example

```bash
export AWS_ENDPOINT_URL=http://localhost:4566
export AWS_DEFAULT_REGION=us-east-1
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test

aws s3 mb s3://my-source
aws s3 mb s3://my-trail-logs

aws cloudtrail create-trail \
    --name my-trail \
    --s3-bucket-name my-trail-logs

aws cloudtrail put-event-selectors \
    --trail-name my-trail \
    --event-selectors '[{
        "ReadWriteType": "All",
        "IncludeManagementEvents": false,
        "DataResources": [{
            "Type": "AWS::S3::Object",
            "Values": ["arn:aws:s3:::my-source/"]
        }]
    }]'

aws cloudtrail start-logging --name my-trail

# Drive some traffic
echo hello | aws s3 cp - s3://my-source/greeting.txt
aws s3 cp s3://my-source/greeting.txt -

# After ~60s, log files appear
aws s3 ls s3://my-trail-logs/AWSLogs/ --recursive
```
