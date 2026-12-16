# CloudTrail

**Protocol:** JSON 1.1 (`X-Amz-Target: com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.*`)
**Endpoint:** `POST http://localhost:4566/`

Floci emulates a CloudTrail trail's full life cycle and emits S3, SQS and DynamoDB data and management events, IAM and STS API calls, SQS
control plane calls, Secrets Manager, KMS, CloudWatch Logs, Lambda, Organizations, Account Management and ECS API
calls, DynamoDB control plane calls, Organizations service events, sign-in and IAM Identity Center token calls and some
EC2 calls to the trail's destination bucket as gzipped JSON log files at the
AWS-shaped key path:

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
stream. SQS data events need advanced event selectors.

Advanced event selectors for data events evaluate the fields the
[`AdvancedFieldSelector`](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_AdvancedFieldSelector.html)
reference lists for data events, against the values the event's record carries: `eventCategory` (`Data`),
`eventSource` (`s3.amazonaws.com`, `sqs.amazonaws.com`, `dynamodb.amazonaws.com`), `eventName`, `eventType`
(`AwsApiCall`), `readOnly` (`true` or `false`), `resources.type` (`AWS::S3::Object`, `AWS::SQS::Queue`,
`AWS::DynamoDB::Table`, `AWS::DynamoDB::Stream`), `resources.ARN` and `userIdentity.arn`, with every operator. A
selector's `resources.ARN` is matched against the ARN of the resource of its `resources.type`: a DynamoDB Streams
read names both its table and its stream, so an `AWS::DynamoDB::Table` selector selects it too. Floci has no console sessions, so
`sessionCredentialFromConsole` is never `true`: `NotEquals true` matches every event, `Equals true` none.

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

With `floci.tls.enabled`, Floci's own TCP proxy relays every connection to Quarkus; the source address is that of
the client the proxy accepted the connection from, not the proxy's loopback address. That client comes before an
address Quarkus's own proxy settings take from forwarding headers.

## Request ID

`requestID` is "the value that identifies the request. The service being called generates this value"
([CloudTrail record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)):
the request ID the call was answered with, so that a caller can find the record of a call it made, a failed one
included. The response carries it in `x-amz-request-id` and `x-amzn-RequestId`, and in its body where the protocol
has one: a Query response's `RequestId`, an S3 error's `RequestId`. S3's is 16 uppercase letters and digits, as in
the S3 records of the [S3 User Guide](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-understanding-s3-entries.html)
(`"requestID": "47B8E8D397DCE7A6"`) and those S3 writes since 2024 (`"requestID": "4XRNRGRFH6RES629"`); the other
services' a UUID. No AWS page names S3's alphabet: Floci draws from the characters its IDs show, digits and the
letters but `I`, `L`, `O` and `U`.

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
issued, and `mfaAuthenticated`, `true` for a `GetSessionToken` session opened with an MFA code and for a role session
assumed by a caller who authenticated with an MFA device (an `AssumeRole` with `SerialNumber` and `TokenCode`, or signed
with such a `GetSessionToken` session). The role session's own requests still publish `aws:MultiFactorAuthPresent` as
`false`: "CloudTrail logging is separate from what IAM requires when API calls are made with the assumed role's
credentials". A session opened with a source identity names it in `sessionContext.sourceIdentity`. An EC2 instance's role
credentials name the IMDS version that delivered them in `sessionContext.ec2RoleDelivery`, `1.0` for IMDSv1 and `2.0` for
IMDSv2. A long-term key carries no `sessionContext`.

A request IAM enforcement refuses names the same caller in its `errorMessage`.

## Multi-Region trails

`DescribeTrails` with no `trailNameList` returns the trails of the caller's Region and, as shadow trails, the multi-Region trails created in another Region. With `includeShadowTrails` set to false it returns only the trails whose home Region is the caller's, as on AWS, so a walk over every Region sees each trail once. A trail named by ARN is returned whatever the flag. Floci does not replicate organization trails into member accounts, so there are no organization shadow trails.

## Calls CloudFormation makes for a stack

"By default, CloudFormation uses a temporary session that it generates from your user credentials for stack
operations" ([CloudFormation service role](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-iam-servicerole.html)),
a forward access session. A call CloudFormation makes to provision, update or delete a stack's resources is recorded
as the call of the caller of the stack operation (`CreateStack`, `UpdateStack`, `ExecuteChangeSet`, `DeleteStack`,
`ContinueUpdateRollback`; each operation its own caller's, a rollback the caller of the operation that rolls back),
made through CloudFormation, as CloudTrail renders "requests made by services using forward access sessions (FAS)"
([userIdentity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html),
[record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)):

- `userIdentity` is the caller's, as its own call records it, with `"invokedBy": "cloudformation.amazonaws.com"` and
  no `accessKeyId`, as a 2025 record of a call CloudFormation made shows it.
- `sourceIPAddress` and `userAgent` are `cloudformation.amazonaws.com` ("For services in AWS, only the DNS name is
  displayed"; "if CloudTrail knows which AWS service made the call, this field is the event source of the calling
  service"), and there is no `tlsDetails` ("not present if the API call was made by an AWS service on your behalf").
- `requestParameters`, `responseElements` and errors are those of the call, as for a client's.

Recorded so far: the writes of the `AWS::Organizations::*` resources ([Organizations Coverage](#organizations-coverage)).
The calls of other resource types, the reads CloudFormation makes, and the calls of a stack with a `RoleARN` (which
Floci does not assume) are not recorded. StackSet instances are not covered.

## Calls a service makes with a role it assumes

A service that runs a call with a role it assumed, "service roles used by an AWS service"
([userIdentity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html)),
makes it as a session of that role, which Floci opens in IAM for the service and ends once its calls are made. The
call is recorded as that session's, made through the service:

- `userIdentity` is the session's, as a call signed with an `AssumeRole` session records it (`"type": "AssumedRole"`,
  the role as `sessionContext.sessionIssuer`, the session's `creationDate`, `"mfaAuthenticated": "false"`, its
  `ASIA` key as `accessKeyId`), with `invokedBy` the service, as 2026 records of an EventBridge rule's `RunTask` and
  `SendMessage` and of a Step Functions execution's calls show it.
- `sourceIPAddress` and `userAgent` are the service, and there is no `tlsDetails`, as for
  [the calls CloudFormation makes for a stack](#calls-cloudformation-makes-for-a-stack).

| Service | Role | `invokedBy` | Session | Recorded so far |
|---|---|---|---|---|
| EventBridge | a rule target's `RoleArn` | `events.amazonaws.com` | 32 hexadecimal digits, one name for each target, opened anew for each delivery | an ECS target's `RunTask`, an SQS target's `SendMessage` (a data event) |
| EventBridge Scheduler | a schedule target's `RoleArn` | none (below) | 32 hexadecimal digits, one name for each role, whatever the schedule, opened anew for each delivery, whatever the target | an ECS target's `RunTask`; the `SendMessage` (a data event) of an SQS target and of an `aws-sdk:sqs:sendMessage` universal target |
| Step Functions | the state machine's `roleArn` | `states.amazonaws.com` | 32 letters for a Standard execution, `step-functions-express-` and 8 hexadecimal digits for an Express one; one for all the calls of an execution | an `ecs:runTask` task's `RunTask`, and the `StopTask` of a `.sync` one it aborts; an `aws-sdk:ecs:*` task's call; an `aws-sdk:secretsmanager:describeSecret` task's `DescribeSecret` |

A role IAM does not hold opens no session: the call runs as before and is not recorded. A Step Functions task with
`Credentials` runs as before.

EventBridge Scheduler calls a schedule's target as a client of the target's Regional endpoint, so its calls are
recorded as the session's own, as 2026 records of a schedule's `SendMessage` write them: `userIdentity` has no
`invokedBy`; `sourceIPAddress` is `floci.services.scheduler.target-call-source-ip` (by default `192.0.2.10`, an
address reserved for documentation, where those records hold an address of AWS's); `userAgent` is
`AmazonEventBridgeScheduler aws-sdk-java/2.50.3`, the start of those records' agent; and `tlsDetails` are
`TLSv1.3`, `TLS_AES_128_GCM_SHA256` and the endpoint's host (`sqs.us-east-1.amazonaws.com`). No record of a
universal target's call has been published; an `aws-sdk:sqs:sendMessage` target's `SendMessage` is recorded the same
way, with the request as sent: the members its `Input` gives the call, a `BinaryValue` given as text sent and
recorded as the base64 of its bytes, as a client's `SendMessage` of the same bytes is. A `SendMessage` SQS refuses is
recorded as failed, and fails the delivery. A target whose call Floci does not record (a Lambda, SNS, Step
Functions or event bus target, an `aws-sdk:sns:publish` or Redshift Data API universal target) still opens its
session, and its `AssumeRole` is recorded: "An execution role is an IAM role that EventBridge Scheduler assumes in
order to interact with other AWS services on your behalf"
([Scheduler User Guide](https://docs.aws.amazon.com/scheduler/latest/UserGuide/setting-up.html#setting-up-execution-role)).

EventBridge's `AssumeRole` of each session is recorded in the role's account, before the calls the session makes, as
2026 records of a rule's deliveries write it:

- `userIdentity` is the service alone (`{"type": "AWSService", "invokedBy": "events.amazonaws.com"}`), which is also
  the `sourceIPAddress` and the `userAgent`; there is no `tlsDetails`.
- `requestParameters` are `roleArn`, `roleSessionName` and `"durationSeconds": 3600`; `responseElements` are the
  session's `credentials` (`accessKeyId`, `sessionToken` and an `expiration` an hour later, written as those records
  write it, `2026-09-15T21:18:26Z`), its `assumedRoleUser`, and `packedPolicySize`, `sessionTokenUtilization` and
  `sessionTokenSize`, measured as [STS](#sts-coverage) measures a token here.
- `additionalEventData` holds `ExtendedRequestId` alone, that of a Regional endpoint (`R`); `resources` is the role
  (`AWS::IAM::Role`); `readOnly` is `true`; and the record carries a `sharedEventID`.

Scheduler's `AssumeRole` of each session is recorded the same way, invoked by `scheduler.amazonaws.com`, without
`durationSeconds`, as 2026 records of its deliveries write it; its credentials expire an hour later, STS's default.
Scheduler also assumes a schedule's role when the schedule is created, which is not recorded.

Step Functions' `AssumeRole` of an execution's session, and the calls a `.sync` task makes while it waits, are not
recorded.

## Encryption and CloudWatch Logs settings

`CreateTrail` and `UpdateTrail` record `KmsKeyId`, `CloudWatchLogsLogGroupArn` and `CloudWatchLogsRoleArn`, and `DescribeTrails` returns them, so a Terraform `aws_cloudtrail` with encryption or log delivery reads back what it declared. `UpdateTrail` with an empty value clears one, as on AWS. A log group without a role is refused with `InvalidCloudWatchLogsRoleArnException`, and a role without a log group with `InvalidCloudWatchLogsLogGroupArnException`. The settings are recorded only: log files are not encrypted, events are not delivered to the log group, and `KmsKeyId` is stored as sent (an alias is not resolved to the key ARN, and an unknown key is not refused).

## S3 Coverage

S3 requests are recorded under the event names and categories the S3 User Guide gives them
([Amazon S3 CloudTrail events](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)),
which are not always the API's: `PutBucketLifecycleConfiguration` is `PutBucketLifecycle`,
`PutObjectLockConfiguration` is `PutBucketObjectLockConfiguration`, `PutPublicAccessBlock` is
`PutBucketPublicAccessBlock`, and `PutObjectRetention` is `PutObjectLockRetention`. The other Object Lock calls are
named the same way, as AWS's sample events and EventBridge schema for S3's CloudTrail events name them:
`GetObjectLockRetention`, `PutObjectLockLegalHold`, `GetObjectLockLegalHold`.

- **Data events**, matched by data event selectors: the object-level operations (`PutObject`, `GetObject`,
  `HeadObject`, `DeleteObject`, `CopyObject`, the object ACL, tagging, Object Lock, attributes and annotation
  operations, `CreateMultipartUpload`, `UploadPart`, `UploadPartCopy`, `CompleteMultipartUpload`,
  `AbortMultipartUpload`, `ListParts`, `RestoreObject`, `SelectObjectContent`), `ListObjects`, `ListObjectVersions`,
  `HeadBucket`, and `DeleteObjects`, followed by a `DeleteObject` for each object it deleted, as the guide says
  "the event record for an Amazon S3 DeleteObjects data event includes both the DeleteObjects event and a
  DeleteObject event for each object deleted". An Object Lock call carries the retention and legal hold it read or
  left in `additionalEventData.objectRetentionInfo`: `retentionInfo` (`retainUntilMode`, `retainUntilTime`,
  `lastModifiedTime`, in epoch milliseconds) for a retention call, `legalHoldInfo` (`isUnderLegalHold`,
  `lastModifiedTime`) for a legal hold call and for a retention a call sets on an object under one.
  `requestParameters` carries `bucketName`, `Host`, `key` and the request's query parameters (`"versionId": "..."`,
  `"list-type": "2"`, a sub-resource with an empty value, `"tagging": ""`), without a presigned URL's `X-Amz-*`
  signature, and the request headers S3 records, as sent, on success and failure alike: `x-amz-copy-source` for
  `CopyObject` and `UploadPartCopy`, `x-amz-copy-source-if-match` and `If-None-Match` for `CopyObject`; for `PutObject`
  `x-amz-server-side-encryption`, `x-amz-server-side-encryption-aws-kms-key-id`, `x-amz-server-side-encryption-context`,
  `x-amz-server-side-encryption-customer-algorithm`, `x-amz-acl`, `If-Match`, `x-amz-storage-class` and its
  `x-amz-grant-full-control` under `accessControlList`; `x-amz-server-side-encryption-customer-algorithm` for
  `GetObject` and `x-amz-acl` for `PutObjectAcl`. Other headers, such as `x-amz-expected-bucket-owner`, checksums and
  `x-amz-sdk-checksum-algorithm`, `x-amz-tagging`, `x-amz-meta-*`, the metadata and tagging directives, `Range` and an
  SSE-C key, are not recorded, as records captured from S3 in 2026 leave them out. A write that succeeded carries in
  `responseElements` the response headers that name the version it left, removed or copied and the encryption it applied
  (`x-amz-version-id`, `x-amz-delete-marker`, `x-amz-copy-source-version-id`, `x-amz-server-side-encryption`,
  `x-amz-server-side-encryption-aws-kms-key-id`, `x-amz-server-side-encryption-customer-algorithm`), for `PutObject`,
  `CopyObject`, `DeleteObject`, the object tagging writes and the multipart upload calls: a delete that left a delete
  marker is `{"x-amz-delete-marker": "true", "x-amz-version-id": "<the marker's>"}`, the removal of a version
  `{"x-amz-version-id": "<that version's>"}`. A retention or legal hold set on a version the request names carries that
  version as `x-amz-version-id`. `responseElements` is `null` for a read, a failed call, and a write that answered none
  of those headers, such as a delete in an unversioned bucket.
- **Management events**, matched by management event selectors: `ListBuckets`, `CreateBucket`, `DeleteBucket`,
  `ListMultipartUploads` (which the guide does not list, but S3 "logs all control plane operations as management
  events" and records it so) and the bucket configuration operations the guide lists (versioning, lifecycle, Object
  Lock, policy, tagging, ACL, CORS, encryption, public access block, ownership controls, logging, notification,
  replication, website, request payment, accelerate, and the analytics, inventory, metrics and Intelligent-Tiering
  configurations).
  `requestParameters` carries `bucketName`, `Host`, the request's query parameters (a sub-resource with an empty
  value, `"versioning": ""`), an XML configuration body as the guide's `PutBucketAcl` record writes one
  (`"VersioningConfiguration": {"Status": "Suspended", "xmlns": "..."}`, booleans and numbers such as `Days` typed;
  for `CreateBucket`, the `CreateBucketConfiguration` that names the bucket's Region),
  a bucket policy as its document under `bucketPolicy`, and the request headers S3 records: for `CreateBucket`
  `x-amz-acl`, `x-amz-object-ownership` and the `x-amz-grant-full-control`, `x-amz-grant-read` and `x-amz-grant-write`
  grants under `accessControlList`, `x-amz-acl` for `PutBucketAcl`, and `x-amz-request-payer` for `GetBucketAcl`,
  `GetBucketCors`, `GetBucketLocation`, `GetBucketLogging`, `GetBucketRequestPayment`, `GetBucketVersioning`,
  `GetBucketWebsite`, `ListMultipartUploads`, `PutBucketRequestPayment` and `PutBucketTagging`. The record carries the
  bucket in `resources` (except for `CreateBucket`) and `additionalEventData`, and `responseElements` is `null`.

Another request the guide lists no event for, such as a listing of analytics configurations, is not recorded. Both
success and error paths emit; an error populates `errorCode` and `errorMessage` (`NoSuchKey`, `NoSuchBucketPolicy`,
etc.), and a failure whose response carries no error code, such as a failed `HEAD`, is not recorded.

If `floci.services.iam.enforcement-enabled` is set, IAM-deny responses also
emit records with `errorCode: "AccessDenied"` and an `errorMessage` in the format S3's
[access denied messages](https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshoot-403-errors.html)
take, which "is also available in AWS CloudTrail logs": the message S3 answers with (`User: <caller> is not
authorized to perform: <action> on resource: "<resource>" because <the policy that refused it>`, or `Access Denied`
for a caller outside the bucket owner's organization). A refused data event is named as CloudTrail names the
operation the request matched and marked `readOnly` as it does, from
`src/main/resources/aws/cloudtrail-s3-data-events.json`, which `make cloudtrail-s3-data-events-sync` generates from
botocore's S3 model, the S3 user guide's [data events table](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
(vendored by `tools/aws/fetch_cloudtrail_s3_data_events.py`) and AWS's S3 service reference: `HeadBucket`,
`CopyObject`, `UploadPart` and `CreateMultipartUpload` are recorded as themselves although they are checked as
`s3:ListBucket` or `s3:PutObject`, `ListObjectsV2` as `ListObjects`, and `PutObjectRetention` as
`PutObjectLockRetention`. A refused management event, such as `ListBuckets` or `PutBucketVersioning`, is recorded
as a management event, under the name above. A request refused for a permission it needs besides its own, such as
`s3:PutObjectTagging` for an upload that sets tags, is recorded as the operation. A browser `POST` upload, whose
credential is in its form fields, is recorded as `PostObject` when IAM refuses it.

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
  timestamps written in ISO 8601 to the second (`"createDate": "2026-09-27T00:14:38Z"`), as records of
  `eventVersion` 1.11 write them (the guide's examples, `Jul 19, 2023 9:25:09 PM`, show an earlier format), and
  without the members the model marks sensitive (`secretAccessKey`, a service-specific credential's password or
  secret, a virtual MFA device's seed).
- An error IAM models is recorded under its error shape's name: `NoSuchEntity` as `NoSuchEntityException`,
  `DeleteConflict` as `DeleteConflictException`, with IAM's message. A call IAM enforcement refuses, on its
  policies or because a `GetSessionToken` session without MFA cannot make it, is recorded as
  `errorCode: "AccessDenied"` and `"requestParameters": null`, with the message and the request ID the refusal
  answered with, under the call the request names in `Action`, else in `Operation`.
- `sourceIPAddress` is the address the request came from and `userAgent` its `User-Agent`; `requestID` is the one
  IAM answered with. `userIdentity` is the caller as it was before the call ran, so a key that deletes itself is
  still recorded as its user's.
- Like every management event, an IAM call also reaches the account's event history, which `LookupEvents` reads,
  whether or not a trail records it.

How each member is typed, which members are sensitive and each error's shape name are read from
`iam-cloudtrail-shapes.json`, which `make aws-data-sync` generates from the pinned botocore.

## STS Coverage

Every STS API call is recorded as a management event, as CloudTrail
["logs all authenticated API requests to IAM and AWS STS API operations"](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html):
one STS ran, one STS refused, and, with `floci.services.iam.enforcement-enabled`, one IAM enforcement refused.

- `eventSource` is `sts.amazonaws.com`. A request to a Regional endpoint is recorded in the Region it was signed for,
  and reaches the trails of that Region whatever their `IncludeGlobalServiceEvents`. A request whose `Host` is the
  partition's global endpoint (`sts.amazonaws.com`) is recorded in that endpoint's signing Region (`us-east-1` in
  `aws`) as a global service event, which only a trail with `IncludeGlobalServiceEvents` records: "AWS CloudTrail
  logs for requests made to the AWS STS global endpoint will be sent to the US East (N. Virginia) Region".
- `readOnly` and `responseElements` follow the
  [IAM User Guide's table](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html#cloudtrail-integration_signin-tempcreds):
  `AssumeRole`, `AssumeRoleWithSAML` and `AssumeRoleWithWebIdentity` are read-only and carry the call's result;
  `AssumeRoot`, `GetFederationToken` and `GetSessionToken` are not read-only and carry it too. `GetWebIdentityToken`
  is not read-only. Any other call (`GetCallerIdentity`, `GetAccessKeyInfo`, `DecodeAuthorizationMessage`) is
  read-only with `"responseElements": null`.
- `requestParameters` and `responseElements` hold the request's members and the call's result, named with a lower
  first letter and typed as botocore's STS model types them (`"durationSeconds": 900`,
  `tags: [{"key": ..., "value": ...}]`, `"sessionTokenSize": 1428`). A member the model marks sensitive (the SAML
  assertion, the web identity token, a trade-in token, `secretAccessKey`) is left out, and so is the MFA code
  (`tokenCode`), which the guide's records leave out beside the `serialNumber` they keep. A credential's `expiration`
  is written in ISO 8601 to the second (`2026-09-15T21:18:26Z`), as records of `eventVersion` 1.11 write it; the
  guide's examples (`Feb 12, 2025, 11:16:48 PM`) show an earlier format.
- A successful call records `additionalEventData.RequestDetails`: `endpointType` (`global` for a request to the
  global endpoint, `regional` otherwise) and `awsServingRegion`. It also records `ExtendedRequestId` as current
  CloudTrail records carry it, which AWS does not document: the base64 of
  `1:<region>:S:<epoch milliseconds>:<R or G>:<8 letters or digits>`, `G` for the global endpoint.
  `AssumeRoleWithWebIdentity` adds `identityProviderConnectionVerificationMethod`, and `AssumeRoleWithSAML` records
  the assertion's `sAMLAssertionID` and the session's `roleSessionName` rather than the assertion.
- `AssumeRole`, `AssumeRoleWithSAML` and `AssumeRoleWithWebIdentity` carry the role in `resources`
  (`AWS::IAM::Role`), and `AssumeRoleWithSAML` the SAML provider too.
- `AssumeRoleWithSAML` and `AssumeRoleWithWebIdentity` name their caller as a `SAMLUser` or a `WebIdentityUser`, the
  latter under the ARN of the IAM OIDC identity provider of the role's account that vouched for the token, else under
  the issuer's name (`accounts.google.com`), as the
  [userIdentity reference](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html#STS-API-SAML-WIF)
  gives its `identityProvider` and `principalId`. They are recorded once STS accepted the assertion or the token; the guide says some non-authenticated STS requests "might
  not be logged". They are recorded in the account of the role, in its event history and its trails, as the guide's
  table gives the caller's account as "n/a" and its examples' `recipientAccountId` is the role's account.
- An `AssumeRole` of a role of another account is recorded in both accounts, as the guide says the call "is logged in
  the calling account and the account where the AWS STS operation is performed". The role's account records the
  caller as an `AWSAccount`, by its `accountId` and `principalId` ("Account number and principal ID (if a user)", the
  guide's table). The two records carry the same time, `requestID` and `sharedEventID`, each its own `eventID` and
  `recipientAccountId`; a call in one account carries no `sharedEventID`, but for
  [EventBridge's](#calls-a-service-makes-with-a-role-it-assumes). A refused one is recorded in the caller's
  account alone: "CloudTrail does not log denied AWS STS requests in the target account for cross-account role
  assumptions". `AssumeRoot` is recorded in the caller's account alone.
- An error is recorded under the code STS answered with. A refused call (`AccessDenied`) is recorded with its message
  and request ID, `"requestParameters": null` and no `resources`; any other error keeps the request's members.
- `sourceIPAddress` is the address the request came from and `userAgent` its `User-Agent`. Like every management
  event, an STS call also reaches the account's event history, whether or not a trail records it.
- Not recorded yet: a refused or invalid `AssumeRoleWithSAML` or `AssumeRoleWithWebIdentity`, a successful
  `GetWebIdentityToken` (its refusals are recorded), and `GetDelegatedAccessToken`.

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
- A call IAM enforcement refuses is recorded as `AccessDenied` with `"requestParameters": null`, the message its
  refusal answers with and the queue in `resources`.

Not recorded:

- A call made over SQS's Query protocol (`Action=CreateQueue` in a form body): botocore's SQS model no longer
  carries that protocol's member names, so its request cannot be read as the model's members. A control plane call
  IAM enforcement refuses is recorded whichever protocol it uses; a data plane call only over the JSON protocol.
- A call another service makes for the caller, such as a Step Functions task or an API Gateway integration, but for
  the `SendMessage` of an EventBridge rule or an EventBridge Scheduler schedule to a target with a role
  ([Calls a service makes with a role it assumes](#calls-a-service-makes-with-a-role-it-assumes)).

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
  the request and the plaintext in the response are omitted"), and a timestamp is written in ISO 8601 to the second, as
  records of `eventVersion` 1.11 write one (`"creationDate": "2026-09-24T06:29:24Z"`; the guide's examples,
  `Aug 10, 2022, 10:38:27 PM`, show an earlier format). A `Decrypt` record always carries the key it used as `keyId`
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
- `Invoke` is a data event, not recorded here.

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
- A call IAM enforcement refuses is recorded as `AccessDenied` with the message its refusal answers with, and with
  the `requestParameters` and `resources` it is recorded with when it runs, as records of refused `ExecuteStatement`
  calls keep their statement.

Not recorded:

- `SearchVectors`: no entry or record shows what its record keeps of the vector it is given.

## Organizations Coverage

"All AWS Organizations actions are logged by CloudTrail"
([Organizations User Guide](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_cloudtrail-integration.html)).
Floci records every Organizations call it serves (`organizations-cloudtrail-events.json`) under the call's own name:
the organization, organizational units, accounts (`CreateAccount`, `LeaveOrganization`,
`RemoveAccountFromOrganization`, `CloseAccount`), policies (`CreatePolicy`, `AttachPolicy`, `DetachPolicy`,
`DeletePolicy`, `EnablePolicyType`), trusted access, delegated administrators, the resource policy, handshakes and tags.

- `eventSource` is `organizations.amazonaws.com` and `awsRegion` the Region Organizations signs for in the request's
  partition (`us-east-1` in `aws`), whatever Region the caller named: "You can view all CloudTrail information for
  AWS Organizations only in the US East (N. Virginia) Region". As a global service's calls, only a trail with
  `IncludeGlobalServiceEvents` records them, and only a multi-Region trail or one whose home Region is that Region.
  A call is recorded in the account that made it: a member's `LeaveOrganization` in the member's account.
- `readOnly` is the access level AWS's service reference gives the action (`Describe*` and `List*` calls).
- `requestParameters` are the request's members with a lower first letter (`"accountId"`, `"parentId"`,
  `"target": {"type": ..., "id": ...}`), and `responseElements` the answer in the same form
  (`"organizationalUnit"`, `"createAccountStatus"`), `null` for a read-only call and for a call that answers nothing
  (`CloseAccount`, `DeleteOrganization`). A member botocore's model marks sensitive (`email`, `accountName`, a
  handshake's notes, party ID and resource value) is written `"****"`; a timestamp is written
  `"Jul 17, 2025, 2:53:40 PM"`.
- A failed call keeps its members and is recorded under its error's type (`OrganizationalUnitNotFoundException`) with its
  message; a call IAM enforcement refuses is recorded as `AccessDenied` with `"requestParameters": null`.
- Floci creates and closes an account within the call, so the call is followed by the service event AWS logs when
  its background work ends, in the Region the calls are recorded in and in the organization's management account:
  `CreateAccountResult` after `CreateAccount` and `CreateGovCloudAccount` ("Check the CloudTrail log for the
  `CreateAccountResult` event", their references), succeeded or failed, and `CloseAccountResult` after a
  `CloseAccount` that closed the account ("the `CloseAccountResult` event that gets published after the account
  closes successfully"). An account a CloudFormation stack's `AWS::Organizations::Account` creates ends with its
  `CreateAccountResult` too: CloudFormation "uses the `CreateAccount` operation to create accounts" and points to
  the same event (resource reference). As its resource handler does, the stack fails without creating an account,
  so without the event, when an account of the organization already has the email. Each is an `AwsServiceEvent` with `"requestParameters": null`, `"responseElements": null` and
  no `requestID`; its `userIdentity` is the account and `invokedBy`, also its `sourceIPAddress` and `userAgent`:
  `"AWS Internal"` for `CreateAccountResult`, `organizations.amazonaws.com` for `CloseAccountResult`, as the guide's
  examples. `serviceEventDetails` is the call's `createAccountStatus` (`accountName` written `"****"`), or
  `"closeAccountStatus": {"accountId", "state": "SUCCEEDED", "requestedTimestamp", "completedTimestamp"}`, their
  timestamps written `"Jun 9, 2026 8:51:38 AM"`, as 2026 records of both write them.
- The writes a CloudFormation stack's `AWS::Organizations::*` resources make are recorded as the Organizations calls
  AWS's resource handlers make (`CreateOrganization`, `CreateOrganizationalUnit`, `UpdateOrganizationalUnit`,
  `CreateAccount`, `MoveAccount`, `CreatePolicy`, `UpdatePolicy`, `AttachPolicy`, `DetachPolicy`,
  `PutResourcePolicy`, `TagResource`, `UntagResource` and the deletes), by the stack operation's caller through
  CloudFormation ([Calls CloudFormation makes for a stack](#calls-cloudformation-makes-for-a-stack)). Their reads are
  not recorded.
- `EffectivePolicyValidation` is not recorded: Floci does not validate effective policies, so no update makes one
  invalid, or valid again.
- An account joining or departing from the organization is also recorded as the membership event the references
  describe, "available only in the management account's event history": in the management account, whichever
  account made the call (a member's `LeaveOrganization` included), in the Region the calls are recorded in. Each is
  an `AwsServiceEvent` invoked by `organizations.amazonaws.com`, written as `CloseAccountResult` is, with
  `serviceEventDetails` naming the account and how and when it joined or departed, as 2026 records show them:
  - `AccountJoinedOrganization`, `{"accountId", "joinedTime", "joinedMethod"}`: `CREATED` for `CreateAccount` and
    `CreateGovCloudAccount` (its account in the commercial Region), `INVITED` for an invitation accepted with
    `AcceptHandshake`, and for the management account on `CreateOrganization`.
  - `AccountDepartedOrganization`, `{"accountId", "departureTime", "departureMethod"}`: `REMOVED` for
    `RemoveAccountFromOrganization`, `LEFT` for `LeaveOrganization`, and for the management account on
    `DeleteOrganization`.

  The times are written `"May 29, 2026 2:39:31 PM"`. A closed account departs with `CLEANED` only "after the
  permanent termination of the account after the 90-day waiting period" (CloseAccount reference), which Floci does not
  reach, so `CloseAccount` records no membership event.

## Account Management Coverage

"AWS CloudTrail logs all Account Management API operations"
([Account Management Reference Guide](https://docs.aws.amazon.com/accounts/latest/reference/monitoring-cloudtrail.html)).
Floci records every Account call it serves (`account-cloudtrail-events.json`): `PutAlternateContact`,
`GetAlternateContact`, `DeleteAlternateContact`, `PutContactInformation`, `GetContactInformation`, `PutAccountName`
and `GetAccountInformation`.

- `eventSource` is `account.amazonaws.com` and `awsRegion` the Region Account signs for in the request's partition
  (`us-east-1` in `aws`), whatever Region the caller named, as a global service's call.
- `readOnly` is the access level AWS's service reference gives the action (the three `Get*` calls).
- `requestParameters` are the request's members with a lower first letter (`"alternateContactType"`), without the
  members botocore's model marks sensitive (a contact's address and phone number, the account name), but for
  `PutAlternateContact`, whose record keeps `name`, `emailAddress` and `title` and leaves out `phoneNumber`.
- `responseElements` is always `null`: "The values returned by the operation aren't included in the logged
  information".
- A failed call keeps its members and is recorded under its error's type (`ResourceNotFoundException`) with its
  message; a call IAM enforcement refuses is recorded as `AccessDenied` with `"requestParameters": null`.
- No record carries `resources`, as none of the records of these calls from 2024 on shows any.

## Sign-in and IAM Identity Center Coverage

The calls that issue credentials to a person are recorded, each under the event source AWS records it with. None
records a secret: a token, a client secret, an assertion or a credential is either left out or written
`HIDDEN_DUE_TO_SECURITY_REASONS`, as AWS writes it.

- **AWS Sign-In** (`aws login`), as the
  [IAM User Guide's records](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html#cloudtrail-integration_examples-signin)
  show: `AuthorizeOAuth2Access` when the consent page grants the code, with `scope`, `redirect_uri`,
  `code_challenge_method` and `client_id`, and `CreateOAuth2Token` when the CLI exchanges a code or a refresh token,
  with `client_id` alone. Both are `signin.amazonaws.com`, read-only, with `"responseElements": null` and
  `"additionalEventData": {"success": "true", "x-amzn-vpce-id": ""}`, and are the account root user's, whom Floci's
  sign-in grants.
  Neither carries `resources`, as the guide's records of them (2025) carry none.
- **OIDC**, as the
  [IAM Identity Center guide lists it](https://docs.aws.amazon.com/singlesignon/latest/userguide/sso-info-in-cloudtrail.html#cloudtrail-events-oidc-operations):
  `CreateToken` (`sso.amazonaws.com`) and `CreateTokenWithIAM` (`sso-oauth.amazonaws.com`); `RegisterClient` and
  `StartDeviceAuthorization` are not in the list and are not recorded. `CreateToken` is the user's
  (`"type": "IdentityCenterUser"`, below), keeps `clientId`, `grantType` and `deviceCode`, hides `clientSecret`, and
  answers `tokenType` and `expiresIn` with the tokens hidden, the Identity Store in `resources`
  ([example](https://docs.aws.amazon.com/singlesignon/latest/userguide/understanding-sso-entries.html)).
  `CreateTokenWithIAM` is its signer's, keeps the request's members with `code`, `assertion`, `subjectToken`,
  `refreshToken` and `codeVerifier` hidden
  ([example](https://docs.aws.amazon.com/singlesignon/latest/userguide/sso-cloudtrail-use-cases.html#identifying-user-background-session-details)),
  answers `tokenType`, `expiresIn` and `issuedTokenType` with the tokens hidden, names the application in `resources`,
  and the token's user in `additionalEventData` (`identitystore:UserId`, `identitystore:IdentityStoreArn`,
  `identitycenter:CredentialId`). A failed `CreateTokenWithIAM` is recorded under its exception name
  (`InvalidRequestException`) with its request; both are write events.
- **AWS access portal**, as the guide
  [lists it](https://docs.aws.amazon.com/singlesignon/latest/userguide/sso-info-in-cloudtrail.html#cloudtrail-events-access-portal-operations):
  `ListAccounts`, `ListAccountRoles` and `GetRoleCredentials`, `sso.amazonaws.com`, read-only, as
  `"eventType": "AwsServiceEvent"` with `"requestParameters": null` and `"responseElements": null`: the role
  credentials are never recorded. `ListAccountRoles` carries `"serviceEventDetails": {"account_id": ...}` and
  `GetRoleCredentials` `{"role_name": ..., "account_id": ...}`.
- The user behind an IAM Identity Center token is `"type": "IdentityCenterUser"` with the account, `onBehalfOf`
  (`userId`, `identityStoreArn`) and `credentialId`, as AWS
  [names it](https://docs.aws.amazon.com/singlesignon/latest/userguide/sso-cloudtrail-use-cases.html#user-session-iam-identity-center)
  since July 2025. `credentialId` is "the ID of the access token": Floci derives it from the token, one way, so
  the same token gives the same `credentialId` in `CreateToken` and in the portal calls made with it.

Not recorded yet: a failed sign-in, `CreateToken` or portal call, the consent page's cancellation, `Logout`, and a
`CreateTokenWithIAM` IAM enforcement refuses.

## ECS Coverage

"Amazon Elastic Container Service logs all Amazon ECS control plane operations as management events"
([Amazon ECS Developer Guide](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/logging-using-cloudtrail.html)).
Floci records every ECS call it serves (`ecs-cloudtrail-events.json`) under the call's own name: clusters, task
definitions, tasks, `ExecuteCommand`, services, task sets, container instances, capacity providers, service
deployments, tags, account settings and attributes, and the agent's state change calls. The data events the guide
lists (`Poll`, `StartTelemetrySession`, `PutSystemLogEvents`) are not calls Floci serves.

- `eventSource` is `ecs.amazonaws.com`, with no `apiVersion`, as in the guide's `CreateCluster` example. `readOnly` is
  `true` for the calls AWS's service reference ([`ecs.json`](https://servicereference.us-east-1.amazonaws.com/v1/ecs/ecs.json))
  gives no mutating access level (`Describe*`, `List*`, `GetTaskProtection`); `ExecuteCommand` is a write.
- `requestParameters` and `responseElements` hold the members as botocore's ECS model names and types them
  (`"clusterName"`, `"cluster": {"clusterArn", "status", ...}`, `ecs-cloudtrail-shapes.json`). A member the model marks
  sensitive is written `"HIDDEN_DUE_TO_SECURITY_REASONS"`: a container's or a container override's `environment`, a
  container's `repositoryCredentials`, and the `tokenValue` of the session `ExecuteCommand` opens, whose `sessionId` and
  `streamUrl` are kept. A timestamp in the answer is written with a comma after the year (`"Jun 20, 2023, 4:34:38 AM"`).
- `responseElements` is `null` for a read-only call, for a call that answers nothing and for a failed one.
- A failed call keeps its members, under its error's name (`ClusterNotFoundException`, `InvalidParameterException`);
  a call IAM enforcement refuses is recorded as `AccessDenied` with `"requestParameters": null` and the message its
  refusal answers with.
- No record carries `resources`.
- The `RunTask` of an EventBridge rule's ECS target and of a Step Functions `ecs:runTask` task, the `StopTask` of a
  `.sync` task's task when the task is aborted, and the call of an `aws-sdk:ecs:*` task are recorded as the call of the
  role session the service runs it with ([Calls a service makes with a role it assumes](#calls-a-service-makes-with-a-role-it-assumes)),
  with the members Floci sends; so is the `RunTask` of an EventBridge Scheduler ECS target, with the members Scheduler
  reports for its target. The `DescribeTasks` a `.sync` task polls with is not recorded.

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
