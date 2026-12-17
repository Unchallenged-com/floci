# CloudTrail

**Protocol:** JSON 1.1 (`X-Amz-Target: com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.*`)
**Endpoint:** `POST http://localhost:4566/`

Floci emulates a CloudTrail trail's full life cycle and emits S3, SQS, DynamoDB, Lambda, SNS, EventBridge, Kinesis and Cognito identity pools data events, S3 management events, IAM and STS API calls, SQS and DynamoDB control plane calls,
Secrets Manager, KMS, CloudWatch Logs, Lambda, Organizations, Account Management, ECS, CloudWatch, Systems Manager, EC2 Instance Connect, SNS, RDS, CloudFormation, AWS Config, IAM Identity Center, Identity Store, IAM Identity Center SCIM, Route 53, Route 53 Resolver, Amazon Bedrock, EventBridge, GuardDuty, AWS Backup, Elastic Load Balancing, OpenSearch Service configuration, EKS, ECR, Step Functions, EventBridge Scheduler, API Gateway, Auto Scaling, Application Auto Scaling and EC2 API calls, Organizations service events, and sign-in and IAM Identity Center token calls to the trail's destination bucket as gzipped JSON log files at the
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

In advanced event selectors, every S3 data event is of `resources.type` `AWS::S3::Object`, as the S3 User Guide lists
them: `ListObjects`, `ListObjectVersions`, `HeadBucket` and `DeleteObjects` included, matched on `resources.ARN` by
the object prefix their record names (`arn:aws:s3:::bucket/` and the listing's prefix), so the guide's selector
`resources.ARN` `StartsWith` `arn:aws:s3:::bucket/` captures them.

and `AWS::DynamoDB::Table` ARNs: `arn:aws:dynamodb` for every table, a table's ARN for that table, each with its
stream; and `AWS::Lambda::Function` ARNs: `arn:aws:lambda` for every function, a function's ARN for that function
only ("Lambda function ARNs are exact"). SQS, SNS, EventBridge and Kinesis data events need advanced event selectors.

Advanced event selectors for data events evaluate the fields the
[`AdvancedFieldSelector`](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_AdvancedFieldSelector.html)
reference lists for data events, against the values the event's record carries: `eventCategory` (`Data`),
`eventSource` (`s3.amazonaws.com`, `sqs.amazonaws.com`, `dynamodb.amazonaws.com`, `lambda.amazonaws.com`,
`sns.amazonaws.com`, `events.amazonaws.com`, `kinesis.amazonaws.com`), `eventName`, `eventType` (`AwsApiCall`), `readOnly` (`true` or `false`),
`resources.type` (`AWS::S3::Object`, `AWS::SQS::Queue`, `AWS::DynamoDB::Table`, `AWS::DynamoDB::Stream`,
`AWS::Lambda::Function`, `AWS::SNS::Topic`, `AWS::Events::EventBus`, `AWS::Kinesis::Stream`,
`AWS::Kinesis::StreamConsumer`), `resources.ARN` and `userIdentity.arn`, with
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

With `floci.tls.enabled`, Floci's own TCP proxy relays every connection to Quarkus; the source address is that of
the client the proxy accepted the connection from, not the proxy's loopback address. That client comes before an
address Quarkus's own proxy settings take from forwarding headers.

## Request ID

`requestID` is "the value that identifies the request. The service being called generates this value"
([CloudTrail record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)):
the request ID the call was answered with, so that a caller can find the record of a call it made, a failed one
included. The response carries it in `x-amz-request-id` and `x-amzn-RequestId`, and in its body where the protocol
has one: a Query response's `RequestId`, a Query error's `RequestId` beside its `Error` (as the
[SQS Developer Guide](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-api-responses.html)
shows it, not in a `ResponseMetadata`), an EC2 response's `requestId` and error's `RequestID`, EC2 Instance
Connect's `RequestId`, Route 53's and CloudFront's error `RequestId`, and an S3 error's `RequestId`. An S3 event
notification names the request that caused it in `responseElements.x-amz-request-id`, and its EventBridge event
in `request-id`. S3's is 16 uppercase letters and digits, as in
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

A service whose calls are recorded records every call IAM enforcement refuses, whichever permission is missing: the
operation's own action, a role it passes (`iam:PassRole`), the tagging action a create carrying tags also needs
(`logs:TagResource` for `CreateLogGroup`), a request the service makes to another as the caller (`kms:Decrypt` on a
snapshot's key), or one a role session needs of its own policies (`sts:SetSourceIdentity`). The record is the
operation's, as its service records a refused call, with the message the refusal answers with, which names the
permission that is missing, as
CloudTrail's `errorMessage` "includes messages for authorization failures"
([record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)).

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
| EventBridge Pipes | the pipe's `RoleArn` | `pipes.amazonaws.com` | `poller-platform-customer-role-session` for the poller of an SQS source, assumed for 900 seconds for each probe of the source and for an hour by each of its five pollers; 32 hexadecimal digits for the target, one name for each pipe, opened anew for each delivery | the source queue's `ReceiveMessage`, `DeleteMessage`, `DeleteMessageBatch` and `GetQueueAttributes`, an SQS target's `SendMessageBatch` (data events) ([Pipes, Calls in CloudTrail](pipes.md#calls-in-cloudtrail)) |
| EventBridge Scheduler | a schedule target's `RoleArn` | none (below) | 32 hexadecimal digits, one name for each role, whatever the schedule, opened anew for each delivery, whatever the target | the `RunTask` of an ECS target and of an `aws-sdk:ecs:runTask` universal target; the `SendMessage` (a data event) of an SQS target and of an `aws-sdk:sqs:sendMessage` universal target |
| SNS | a topic's `<ENDPOINT>SuccessFeedbackRoleArn` or `<ENDPOINT>FailureFeedbackRoleArn` | `sns.amazonaws.com` | `AWS-SNS`, opened anew for each delivery status log record | the `CreateLogGroup` and `CreateLogStream` of a [delivery status log](sns.md#delivery-status-logs) (`PutLogEvents` is not a management event) |
| Step Functions | the state machine's `roleArn` | `states.amazonaws.com` | 32 letters for a Standard execution, `step-functions-express-` and 8 hexadecimal digits for an Express one; one for all the calls of an execution | an `ecs:runTask` task's `RunTask`, and the `StopTask` of a `.sync` one it aborts; an `aws-sdk:ecs:*` task's call; an `aws-sdk:secretsmanager:describeSecret` task's `DescribeSecret` |

A role IAM does not hold opens no session: the call runs as before and is not recorded. A Step Functions task with
`Credentials` runs as before.

EventBridge Scheduler calls a schedule's target as a client of the target's Regional endpoint, so its calls are
recorded as the session's own, as 2026 records of a schedule's `SendMessage` write them: `userIdentity` has no
`invokedBy`; `sourceIPAddress` is `floci.services.scheduler.target-call-source-ip` (by default `192.0.2.10`, an
address reserved for documentation, where those records hold an address of AWS's); `userAgent` is
`AmazonEventBridgeScheduler aws-sdk-java/2.50.3`, the start of those records' agent; and `tlsDetails` are
`TLSv1.3`, `TLS_AES_128_GCM_SHA256` and the endpoint's host (`sqs.us-east-1.amazonaws.com`). No record of a
universal target's call has been published; an `aws-sdk:ecs:runTask` target's `RunTask` is recorded the same way, with
the members its `Input` gives the call, and so is an `aws-sdk:sqs:sendMessage` target's `SendMessage`, with the
request as sent: a `BinaryValue` given as text sent and recorded as the base64 of its bytes, as a client's
`SendMessage` of the same bytes is. A `SendMessage` SQS refuses is recorded as failed, and fails the delivery. A
target whose call Floci does not record (a Lambda, SNS, Step Functions or event bus target, an `aws-sdk:sns:publish`
or Redshift Data API universal target) still opens its session, and its `AssumeRole` is recorded: "An execution role is an IAM role that EventBridge Scheduler assumes in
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

Pipes' `AssumeRole` of each session is recorded the same way, invoked by `pipes.amazonaws.com`, with the
`durationSeconds` it asks for (900 or 3600), as 2026 records of a pipe from an SQS queue to an SQS queue write it.

Scheduler's `AssumeRole` of each session is recorded the same way, invoked by `scheduler.amazonaws.com`, without
`durationSeconds`, as 2026 records of its deliveries write it; its credentials expire an hour later, STS's default.
Scheduler also assumes a schedule's role when the schedule is created, which is not recorded.

SNS's `AssumeRole` of a feedback role's session is recorded the same way, with `sns.amazonaws.com`, but its
`requestParameters` are `roleArn` and `roleSessionName` alone, without `durationSeconds`, for a session of STS's
default hour, as 2026 records of a topic's delivery status logging write it. A feedback role that does not trust SNS
under IAM enforcement is not assumed and leaves no record, and a `CreateLogGroup` or `CreateLogStream` the role's
policy refuses is not recorded.

Step Functions' `AssumeRole` of an execution's session, and the calls a `.sync` task makes while it waits, are not
recorded.

## Encryption and CloudWatch Logs settings

`CreateTrail` and `UpdateTrail` record `KmsKeyId`, `CloudWatchLogsLogGroupArn` and `CloudWatchLogsRoleArn`, and `DescribeTrails` returns them, so a Terraform `aws_cloudtrail` with encryption or log delivery reads back what it declared. `UpdateTrail` with an empty value clears one, as on AWS. A log group without a role is refused with `InvalidCloudWatchLogsRoleArnException`, and a role without a log group with `InvalidCloudWatchLogsLogGroupArnException`. Log files are not encrypted, and `KmsKeyId` is stored as sent (an alias is not resolved to the key ARN, and an unknown key is not refused); the log group and the topic receive what the trail delivers ([CloudWatch Logs and SNS delivery](#cloudwatch-logs-and-sns-delivery)).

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

Every S3 record, data or management event, also carries what records captured from S3 in 2024 and since carry:

- `userAgent` is the caller's `User-Agent` in brackets (`[aws-cli/2.43.7 ...]`), as S3 writes it and no other
  service does.
- `ListObjects`, `ListObjectVersions`, `HeadBucket` and `DeleteObjects` name the objects they cover after the
  bucket in `resources`, as `{"type": "AWS::S3::Object", "ARNPrefix": "arn:aws:s3:::<bucket>/<prefix>"}`: the
  listing's `prefix`, or none.
- `additionalEventData` carries, beside `SignatureVersion`, `CipherSuite`, `AuthenticationMethod` and the bytes
  transferred (none out for a successful `HeadObject`, which sends headers alone: `"bytesTransferredOut": 0`; out,
  for a failed call, the size of the error document it is answered with, a `HEAD`'s too, as S3 counts the document a
  `GET` would be sent), the request's `startTime` and `endTime` in epoch milliseconds, the `x-amz-id-2` it was answered with
  (96 base64 characters, the same as the response header) and its `httpStatusCode`, for a refusal too. The events
  S3's records give a `turnAroundTime` carry one, the milliseconds between the two times: on success, the object
  reads and writes (`GetObject`, `PutObject`, `CopyObject`, `GetObjectTagging`, `GetObjectAttributes`,
  `RestoreObject`), the multipart upload calls, the listings, `HeadBucket`, `ListBuckets`, and the bucket tagging,
  CORS, website, ownership controls, replication and lifecycle calls that S3's records show with one; on failure,
  `CompleteMultipartUpload`, `GetObjectAttributes`, `GetBucketLifecycle` and `GetBucketOwnershipControls` alone.
- A request sent over plain HTTP carries only `clientProvidedHostHeader` in `tlsDetails`, and no `CipherSuite` in
  `additionalEventData`, as S3's records of such requests do ("CloudTrail still logs partial TLS details if expected
  information is missing or empty"). Behind a proxy that terminates TLS, the request was sent over TLS when Quarkus
  trusts the proxy and it forwards `X-Forwarded-Proto: https`.
- A successful call's `additionalEventData` also carries, as S3's records do:
  - `objectSize`, the size of the object the call read or wrote (the whole object's, for a ranged read; the part's,
    for `UploadPart` and `UploadPartCopy`): `GetObject`, `HeadObject`, `PutObject`, `CopyObject`,
    `CompleteMultipartUpload`, `UploadPart`, `UploadPartCopy`, `RestoreObject`, `GetObjectLockLegalHold`,
    `GetObjectLockRetention` and `PutObjectLockLegalHold`.
  - `SSEApplied`, for `PutObject`, `CopyObject` and `CreateMultipartUpload`: `SSE_S3` or `SSE_KMS` for the
    `x-amz-server-side-encryption` the request sent, `SSE_C` for a customer key, and `Default_SSE_S3` for a write the
    bucket's default SSE-S3 encrypted. A write the bucket's default SSE-KMS encrypted, and a dual-layer SSE-KMS one,
    carry none.
  - `aclRequired: "Yes"` for a request that grants an ACL: `PutObjectAcl`, `PutBucketAcl`, and a `PutObject` that
    sends an ACL other than `bucket-owner-full-control`, as the S3 User Guide's `aclRequired` table gives them.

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
credential is in its form fields, is recorded as `PostObject` when IAM refuses it. A refused call records, as any
failed call does, the size of the `AccessDenied` document it is answered with as `bytesTransferredOut`, a `HEAD`'s
too.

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

## CloudTrail API Coverage

CloudTrail's own calls are management events like any other service's: `CreateTrail`, `UpdateTrail`, `DeleteTrail`,
`StartLogging`, `StopLogging`, `PutEventSelectors` and the rest reach the trails that select them.

- `eventSource` is `cloudtrail.amazonaws.com` and `awsRegion` the request's Region.
- `requestParameters` holds the request's members with a lower first letter (`{"name": "myTrail"}`,
  `{"trailName": ..., "eventSelectors": [...]}`), as the guide's
  [`StartLogging` event](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-events.html) shows.
- `readOnly` is `true` for `Describe*`, `Get*`, `List*` and `Lookup*`, whose `responseElements` is `null`. A call that
  answers nothing (`StartLogging`, `StopLogging`, `DeleteTrail`) has `"responseElements": null`; one that answers the
  trail or its selectors (`CreateTrail`, `UpdateTrail`, `PutEventSelectors`) records that answer the same way.
- A failed call carries CloudTrail's error code and message (`TrailNotFoundException`), its `requestParameters`, and
  `"responseElements": null`, as the guide's
  [failed `UpdateTrail`](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html)
  shows. A call IAM enforcement refuses is recorded as `AccessDenied` with `"requestParameters": null`.
- A trail receives a CloudTrail call when its logging had started before the call and had not stopped before it: a
  `StopLogging` reaches the trail it stops, as on AWS, while the `CreateTrail` and the `StartLogging` that start a
  trail do not reach it. `StartLogging`, `StopLogging` and `DeleteTrail` carry the trail in `resources`
  (`AWS::CloudTrail::Trail`, its ARN and account). Recording begins a
  little after `StartLogging` (50 seconds by default) and stops shortly after `StopLogging`: events in the following
  two minutes are still delivered, later ones are not, and events that occurred before the stop are delivered too.
  Calls made while a trail is stopped are never delivered to it. A stop within the first minute after a start is not
  reproduced as AWS behaves (AWS then delivers almost nothing). A deleted trail receives neither its `DeleteTrail` nor
  any later event, and the events it had not delivered yet are lost.
- `sourceIPAddress` is the address the request came from and `userAgent` its `User-Agent`. Like every management
  event, a CloudTrail call also reaches the account's event history, whether or not a trail records it.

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

## Anonymous and presigned S3 requests

`SignatureVersion` and `AuthenticationMethod` say how the request authenticated, as S3's server access log does
([Amazon S3 server access log format](https://docs.aws.amazon.com/AmazonS3/latest/userguide/LogFormat.html)):
`AuthHeader` for a signature in the `Authorization` header, `QueryString` for one in the query string (a presigned
URL), whose signer is the caller; `SigV4`, or `SigV2` for a header or query of that version. A request IAM
enforcement refuses is recorded with the same two fields.

An S3 request with neither an `Authorization` header nor a credential in its query is unauthenticated, whether or not
Floci checks credentials, and is recorded with the caller CloudTrail names for it,
`"userIdentity": {"type": "AWSAccount", "principalId": "", "accountId": "anonymous"}`, without an ARN, as the S3
User Guide's query for anonymous requests reads it (`userIdentity.accountId = 'anonymous'`,
[Identifying Amazon S3 requests using CloudTrail](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-request-identification.html)).
Its record, a data or a management event (a bucket's configuration read), answered or refused (`NoSuchKey`,
`AccessDenied`), carries a `sharedEventID`, and its `additionalEventData` no `SignatureVersion` or
`AuthenticationMethod`, since the request carries no signature.

A trail's delivery of its log files, which a trail logging data events for its own bucket records as a `PutObject`
([Logging data events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)),
is recorded as the service that wrote it, as S3 records the calls CloudTrail makes to a trail's bucket:
`"userIdentity": {"type": "AWSService", "invokedBy": "cloudtrail.amazonaws.com"}`, with `cloudtrail.amazonaws.com` as
`sourceIPAddress` and `userAgent`, a `sharedEventID`, and
`"SignatureVersion": "SigV4"` and `"AuthenticationMethod": "AuthHeader"`. A trail created or updated with
`"RecursiveLogging": false` records none of these deliveries, its own or another trail's
([Suppressing recursive events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-trail-recursive-logging.html));
`RecursiveLogging` is `true` by default, and `CreateTrail`, `UpdateTrail`, `GetTrail` and `DescribeTrails` return it.
An `AWS::CloudTrail::Trail` in a CloudFormation stack applies its
[`RecursiveLogging`](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudtrail-trail.html)
on create and on update; an update whose template no longer declares it leaves the trail's setting as it is.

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
  letter (`secretId`, `filters: [{"key": ..., "values": [...]}]`), typed as botocore's Secrets Manager model types them
  (`"maxResults": 100`, `secretsmanager-cloudtrail-shapes.json`), a timestamp in ISO 8601 to the second, as 2026
  `DeleteSecret` records write `"deletionDate": "2026-09-24T06:32:38Z"`. The members the model marks sensitive are left
  out, as the API Reference says of `SecretString` and `SecretBinary`: "the service does not include it in AWS
  CloudTrail log entries". The secret's ARN is `arn`, as CloudTrail has written it since February 2024 (it was `aRN`
  before). `responseElements` is `null` for a read-only call, for a call that answers nothing and for a failed one.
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
([Amazon EC2 API Reference](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/using-cloudtrail.html)), so Floci
records every EC2 call it serves, reads (`Describe*`, `Get*`) as read-only (`ec2-cloudtrail-events.json`: every
operation of botocore's EC2 model that AWS's Service Reference publishes, read-only by its access level). A call Floci
answers `UnsupportedOperation` because it does not serve it is not recorded.

A record writes a call's members in one of two forms, as every EC2 record from 2024 on does:

- A call the [EC2 WSDL](https://s3.amazonaws.com/ec2-downloads/ec2.wsdl) defines (`CreateVpc`, `CreateSubnet`,
  `DescribeInstances`, `DescribeInstanceAttribute`...) in EC2's own schema, its request type's names: `InstanceId.1`
  as `"instancesSet": {"items": [{"instanceId": ...}]}`, `Filter.1.Name` and `Filter.1.Value.1` as
  `"filterSet": {"items": [{"name": ..., "valueSet": {"items": [{"value": ...}]}}]}`, each member typed as the WSDL
  types it, and a member the API gained since under its Query name in lower camel case (`maxResults`, `attribute`)
  (`ec2-cloudtrail-requests.json`). The lists a record shows `{}` when the request leaves them out are written so
  (`DescribeInstances`'s `instancesSet` and `filterSet`). A list or structure the WSDL does not name, and `DryRun`,
  are left out unless a record shows them.
- Any other call as its request and answer XML (`{"DescribeVpcEndpointsRequest": {"MaxResults": 1000}}`,
  `{"DeleteFlowLogsRequest": {"FlowLogId": {"content": ..., "tag": 1}}}`, `{"DescribeLaunchTemplatesRequest": ""}`
  without members). A launch template's user data is written `"<sensitiveDataRemoved>"`, in the request
  (`"LaunchTemplateData": {"UserData": ...}`) and in the answer (`"launchTemplateData": {"userData": ...}`), as
  records of `CreateLaunchTemplate` and `CreateLaunchTemplateVersion` from 2026 write it.

These calls are written as their records from 2024 on show them, where they show more than the WSDL says, then as
an AWS guide's example, then as an older record:

- instances: `RunInstances`, `StartInstances`, `StopInstances`, `TerminateInstances`, `ModifyInstanceAttribute`,
  `GetPasswordData`;
- security groups: `CreateSecurityGroup`, `DeleteSecurityGroup`, `AuthorizeSecurityGroupIngress`,
  `AuthorizeSecurityGroupEgress`, `RevokeSecurityGroupIngress`, `RevokeSecurityGroupEgress`,
  `ModifySecurityGroupRules`;
- volumes and snapshots: `CreateVolume`, `DeleteVolume`, `AttachVolume`, `DetachVolume`, `CreateSnapshot`,
  `CopySnapshot`, `DeleteSnapshot`, `ModifySnapshotAttribute`, `DescribeSnapshotAttribute`, `ResetSnapshotAttribute`;
- images and key pairs: `CreateImage`, `CopyImage`, `DeregisterImage`, `ModifyImageAttribute`,
  `DescribeImageAttribute`, `ResetImageAttribute`, `CreateKeyPair`, `ImportKeyPair`;
- network ACLs and flow logs: `CreateNetworkAcl`, `DeleteNetworkAcl`, `CreateNetworkAclEntry`,
  `ReplaceNetworkAclEntry`, `DeleteNetworkAclEntry`, `CreateFlowLogs`, `DeleteFlowLogs`.

- For those calls, `requestParameters` follow their records: a list is `{"items": [...]}` and an empty one `{}`
  (`"instancesSet": {"items": [{"instanceId": ...}]}`, `"ipPermissions": {"items": [{"ipRanges": {"items": [{"cidrIp": ...}]}, "groups": {}}]}`),
  tags are `"tagSpecificationSet": {"items": [{"resourceType": ..., "tags": [{"key": ..., "value": ...}]}]}`, and a
  member is named and typed as its record shows it rather than as the request sends it (`CreateVolume`'s `zone` and its
  `size` as text, `CreateSecurityGroup`'s `groupDescription`, a network ACL entry's `aclProtocol`). Defaults the records
  show are written when the request leaves them out: `RunInstances`'s `blockDeviceMapping`, `disableApiStop`,
  `disableApiTermination` and `monitoring`, `DeleteSnapshot`'s and `DetachVolume`'s `force`, `DeleteVolume`'s
  `reportVolumeFailure`, `AttachVolume`'s `deleteOnTermination`, `CreateKeyPair`'s `keyType` (`rsa`) and `keyFormat`
  (`pem`), and a network ACL entry's empty `icmpTypeCode` and `portRange`. `ModifyInstanceAttribute` writes user data as
  `"<sensitiveDataRemoved>"`, the snapshot attribute calls write their attribute as `attributeType` in upper snake
  case (`CREATE_VOLUME_PERMISSION`, `PRODUCT_CODES`), and `ModifyImageAttribute` and `DescribeImageAttribute` as
  `attributeType` as sent (`launchPermission`); `ResetImageAttribute`, which no record shows, is written as
  `DescribeImageAttribute`, as `ResetSnapshotAttribute` is written as `DescribeSnapshotAttribute`.
  `CreateFlowLogs`, `DeleteFlowLogs` and `ModifySecurityGroupRules` write their request and answer as their XML
  (`{"DeleteFlowLogsRequest": {"FlowLogId": {"content": ..., "tag": 1}}}`). A member no record shows (a key pair,
  security groups or an instance profile on `RunInstances`, another attribute on `ModifyInstanceAttribute`, a
  snapshot's or a copied image's description, an ICMP type on a network ACL entry) is left out.
- `responseElements` is the call's answer with its XML names (`instancesSet`, `securityGroupRuleSet`), lists in `items`,
  the answer's `requestId`, a boolean result as `_return`, timestamps in epoch milliseconds and key material as
  `"<sensitiveDataRemoved>"` (`ec2-cloudtrail-shapes.json`), and where a record shows otherwise, as it shows it:
  `CreateVolume`'s `zone` and `size` and `CreateSnapshot`'s `volumeSize` as text, a network ACL's `isDefault` and its
  entries' `aclProtocol`, and only the members their records show for `CreateVolume`, `CreateSnapshot`, `AttachVolume`
  and `DetachVolume`; the answer XML for a call the WSDL does not define
  (`{"CreateLaunchTemplateResponse": {..., "xmlns": ...}}`); `null` for a read-only call and a failed one.
- An error is recorded as `Client.<code>` (`Client.InvalidNetworkAclID.NotFound`); a call IAM enforcement refuses as
  `Client.UnauthorizedOperation` with EC2's message and its members, as AWS keeps them for a refused EC2 call.
- No record carries `resources`, as none of the EC2 records from 2024 on shows any.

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
  `PublishLayerVersion` carries `"additionalEventData": {"signatureStatus": "VALID"}`. A member the model types as a
  timestamp, which Lambda answers in epoch seconds, is written with a comma after the year, as 2026 records write an
  event source mapping's `"lastModified": "Sep 15, 2026, 2:09:01 PM"`; the dates Lambda answers as text (a function's
  `lastModified`, a layer version's `createdDate`, a function URL's `creationTime`) are written as answered.
- A failed call keeps its members, under its error's type (`ResourceNotFoundException`); a call IAM enforcement refuses
  is recorded as `AccessDenied` with `"requestParameters": null`.
- No record carries `resources`, as the 2026 records of these calls made by a user show none. A `GetFunction`,
  `GetFunctionCodeSigningConfig` or `GetFunctionConfiguration` names the function (`"type": "function"`) only
  when a service makes it with the function's ARN, such as AWS Resource Explorer; such calls are not emulated.
- `Invoke`, a data event, is recorded for a trail whose selectors select the function, as 2026 records show it:
  `requestParameters` the function's ARN followed by the qualifier the call names (`"functionName"`), the
  `invocationType` when the call sends one, and its `qualifier`, never the payload; `"responseElements": null`;
  `additionalEventData` the version that ran (`"functionVersion": "...:function:name:$LATEST"`, an alias's version),
  with `"customerEniId": ""` for a synchronous invocation; the unqualified function in `resources`; and the request
  ID the call was answered with. A call Lambda refuses or fails is not recorded: no record of 2024 on shows one but
  for a payload that is not JSON, which Floci accepts.
- The invocations Lambda makes itself are recorded as Lambda's, as 2026 records show them: `"userIdentity":
  {"type": "AWSService", "invokedBy": "lambda.amazonaws.com"}`, `lambda.amazonaws.com` for `sourceIPAddress` and
  `userAgent`, no `tlsDetails`, a `sharedEventID`, and in `requestParameters` the source of the invocation
  (`sourceArn`), `"logType": "None"`, `"contentType": "application/json"` and the account (`sourceAccount`).
  `additionalEventData` carries the version that ran, and `"customerEniId": ""` when the function ran.
  - Each attempt to run an asynchronous invocation, retries included, is an `InvokeExecution` with the request ID
    of the `Invoke` that queued it, naming the function as that call named it, alias or version included, in
    `functionName` and `sourceArn` both. An attempt that finds the function's reserved concurrency in use is
    recorded without `customerEniId`, as each of the throttled attempts of 2026 records is.
  - Each batch an SQS event source mapping delivers is an `Invoke` of type `RequestResponse`, its `sourceArn` the
    mapping's ARN and its `functionName` the function the mapping names.
  - Not recorded, as no record of 2024 on shows them: the `Invoke` of a Kinesis or DynamoDB Streams mapping, a
    mapping's throttled `Invoke`, an event a reserved concurrency of zero turns away, and an attempt of an
    event whose alias was deleted after it was queued.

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
  handshake's notes, party ID and resource value) is written `"****"`; a timestamp is written in ISO 8601 to the
  second (`"requestedTimestamp": "2026-11-18T21:51:28Z"`), as the guide's eventVersion 1.11 `AcceptHandshake`
  example writes it.
- A failed call keeps its members and is recorded under its error's type (`OrganizationalUnitNotFoundException`) with its
  message; a call IAM enforcement refuses is recorded as `AccessDenied` with `"requestParameters": null`.
- Floci creates and closes an account within the call, so the call is followed by the service event AWS logs when
  its background work ends, in the Region the calls are recorded in and in the organization's management account:
  `CreateAccountResult` after `CreateAccount` and `CreateGovCloudAccount` ("Check the CloudTrail log for the
  `CreateAccountResult` event", their references), succeeded or failed, and `CloseAccountResult` after a
  `CloseAccount` that closed the account ("the `CloseAccountResult` event that gets published after the account
  closes successfully"). An account a CloudFormation stack's `AWS::Organizations::Account` creates ends with its
  `CreateAccountResult` too: CloudFormation "uses the `CreateAccount` operation to create accounts" and points to
  the same event (resource reference), and a stack deleted under `DeletionPolicy: Delete` closes it with its
  `CloseAccountResult`; under the type's default, `Retain`, the account stays and nothing is recorded. As its resource handler does, the stack fails without creating an account,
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
  `streamUrl` are kept. A timestamp is written in ISO 8601 to the second, as 2026 records write a task definition's
  `registeredAt` (`"2026-09-27T04:31:42Z"`).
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

## Systems Manager Coverage

"Systems Manager logs all control plane operations to CloudTrail as management events"
([Systems Manager User Guide](https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-cloudtrail-logs.html)),
so every Systems Manager operation Floci serves is recorded (`ssm-cloudtrail-events.json`): one Systems Manager ran, one
it answered with an error, and, with `floci.services.iam.enforcement-enabled`, one IAM enforcement refused.

- `eventSource` is `ssm.amazonaws.com`. `readOnly` is `true` for the calls AWS's service reference
  ([`ssm.json`](https://servicereference.us-east-1.amazonaws.com/v1/ssm/ssm.json)) gives no Write, Permissions
  management or Tagging access level (`GetParameter`, `GetParameters`, `DescribeParameters`, `GetCommandInvocation`,
  ...).
- `requestParameters` and `responseElements` hold the request's and the result's members with a lower first letter,
  typed as botocore's SSM model types them (`"instanceIds": [...]`, `"withDecryption": true`,
  `ssm-cloudtrail-shapes.json`). A member the model marks sensitive is written `"HIDDEN_DUE_TO_SECURITY_REASONS"`, as
  `SendCommand` records write its `parameters`: neither the commands a `SendCommand` runs nor the value a
  `PutParameter` stores reaches a record. A timestamp is written in ISO 8601 to the second, as
  2026 records write one (`"expiresAfter": "2026-09-27T00:48:44Z"`).
- Session Manager's calls are recorded as the others: `StartSession`, `ResumeSession` and `TerminateSession` as writes,
  `DescribeSessions` and `GetConnectionStatus` as reads. The token a `StartSession` or `ResumeSession` answers, which
  opens the session's data channel, is written `"Value hidden due to security reasons."`, as `StartSession` records
  write its `tokenValue`; its `sessionId` and `streamUrl` are recorded as answered.
- `responseElements` is `null` for a read-only call, so no value a `GetParameter` or `GetParameters` decrypts is
  recorded, for a call that answers nothing (`ModifyDocumentPermission`) and for a failed one.
- A `GetParameters` record lists the parameters it read in `resources`, each by its `ARN` and `accountId`.
- An error is recorded under its code (`ParameterNotFound`), with Systems Manager's message. A call IAM enforcement
  refuses is recorded as `AccessDenied` with `"requestParameters": null` and the message its refusal answers with.

Not recorded: the data events (`CreateControlChannel`, `OpenControlChannel`, `RequestManagedInstanceRoleToken`), the
calls of the agent's own endpoints (`UpdateInstanceInformation`, `ec2messages`), and the members a record carries that
the model does not (`SendCommand`'s `interactive`).

## EC2 Instance Connect Coverage

"The page displays the events that correspond to the SendSSHPublicKey API calls"
([Amazon EC2 User Guide](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html#ec2-instance-connect-cloudtrail)):
Floci records `SendSSHPublicKey` and `SendSerialConsoleSSHPublicKey` (`ec2-instance-connect-cloudtrail-events.json`),
neither read-only, whether they succeed, fail (a serial console key always fails, with
`SerialConsoleSessionUnsupportedException`) or are refused by IAM enforcement.

- `eventSource` is `ec2-instance-connect.amazonaws.com`. `requestParameters` carry "the destination instance ID, OS
  username, and public key", named as botocore's model names them with a lower first letter, as records since 2024 do
  (`"instanceId"`, `"instanceOSUser"`, `"sSHPublicKey"`), rather than as the guide's 2018 example does.
- `responseElements` is the answer (`"requestId"`, `"success": true`), whose `requestId` is the record's `requestID`;
  `null` for a failed call.
- A call IAM enforcement refuses is recorded as `AccessDenied` with `"requestParameters": null` and the message its
  refusal answers with.

Not recorded: `OpenTunnel`, the connection an EC2 Instance Connect Endpoint logs.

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

## RDS Coverage

"All Amazon RDS actions are logged by CloudTrail"
([Amazon RDS User Guide](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html)).
Floci records every call of the RDS API (`rds-cloudtrail-events.json`) under its own name, and Neptune and DocumentDB
calls with them, since they are "logged as calls made to the Amazon RDS API"
([Neptune](https://docs.aws.amazon.com/neptune/latest/userguide/cloudtrail.html),
[DocumentDB](https://docs.aws.amazon.com/documentdb/latest/developerguide/logging-with-cloudtrail.html)).
The RDS Data API is a service of its own, not recorded here.

- `eventSource` is `rds.amazonaws.com`. `requestParameters` are the request's members with a lower first letter,
  typed as botocore's RDS model types them, a list as a JSON array (`"valuesToAdd": ["123456789012"]`,
  `"allocatedStorage": 20`).
- `responseElements` is the answer in the same form, its one structure written as its own members
  (`"dBInstanceArn"` at the top, not under `"dBInstance"`), a timestamp as `"Oct 10, 2024 3:17:35 PM"`; `null` for a
  read-only call (`Describe*`, `ListTagsForResource`, `DownloadDBLogFilePortion`) and a failed one.
- A member botocore's model marks sensitive (`masterUserPassword`, `tdeCredentialPassword`, `preSignedUrl`) is written
  `"HIDDEN_DUE_TO_SECURITY_REASONS"`, in the request and in the answer's `pendingModifiedValues` alike.
- A failed call keeps its members, under the name of the error shape botocore's RDS model gives the code it answered
  (`DBInstanceNotFound` is recorded as `DBInstanceNotFoundFault`); a code the model does not declare is kept as
  answered. A call IAM enforcement refuses is recorded as `AccessDenied` with `"requestParameters": null`.
- No record carries `resources`, as none of the records of these calls from 2024 on shows any.

## CloudFormation Coverage

"All CloudFormation actions are logged by CloudTrail and are documented in the AWS CloudFormation API Reference"
([CloudFormation User Guide](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-api-logging-cloudtrail.html)).
Floci records every call of the CloudFormation API it serves (`cloudformation-cloudtrail-events.json`) under its own
name, as the caller's call. The calls CloudFormation makes to other services while it provisions a stack are not
recorded here.

- `eventSource` is `cloudformation.amazonaws.com`. `requestParameters` are the request's members with a lower first
  letter, typed as botocore's CloudFormation model types them (`"stackName"`, `"disableRollback": true`,
  `"tags": [{"key": "test", "value": "tag"}]`, `"capabilities": ["CAPABILITY_IAM"]`).
- "Only the input parameter key names are logged. Parameter values aren't logged": `parameters` and
  `parameterOverrides` keep each parameter's `parameterKey` alone.
- The template body is not written (`templateBody`), as records of `CreateStack` and `CreateStackSet` show; a
  `templateURL` is.
- `responseElements` is the answer in the same form (`"stackId"` for `CreateStack` and `UpdateStack`, `"stackSetId"`
  for `CreateStackSet`, `"id"` and `"stackId"` for `CreateChangeSet`); `null` for a read-only call (`Describe*`,
  `List*`, `GetTemplate`), a call that answers nothing (`DeleteStack`, `ExecuteChangeSet`) and a failed one.
- A failed call keeps its members, under the code it answered (`AlreadyExistsException`, `ValidationError`); a call
  IAM enforcement refuses is recorded as `AccessDenied` with `"requestParameters": null`.
- No record carries `resources`, as none of the records of these calls from 2024 on shows any.

## AWS Config Coverage

"All AWS Config operations are logged by CloudTrail"
([AWS Config Developer Guide](https://docs.aws.amazon.com/config/latest/developerguide/log-api-calls.html)). Floci
records every AWS Config call it serves (`config-cloudtrail-events.json`) under the call's own name: rules,
evaluations and compliance, conformance packs, configuration recorders, delivery channels, retention configurations,
aggregators and aggregation authorizations, and tags. A call it does not serve is not recorded.

- `eventSource` is `config.amazonaws.com`, and the record carries no `apiVersion`, as the guide's examples and a
  `StopConfigurationRecorder` record of 2024 show.
- `readOnly` is `true` for the calls AWS's service reference
  ([`config.json`](https://servicereference.us-east-1.amazonaws.com/v1/config/config.json)) gives no mutating access
  level (`Describe*`, `Get*`, `ListTagsForResource`).
- `requestParameters` and `responseElements` hold the members as botocore's model names and types them, with a lower
  first letter (`"configurationRecorderName"`, `"deliveryChannel": {"s3BucketName": ...}`,
  `"configurationRecorder": {"roleARN": ...}`, `config-cloudtrail-shapes.json`). A timestamp is written as the guide's
  `GetResourceConfigHistory` example writes one (`"Dec 11, 2014 12:58:42 AM"`). `requestParameters` is `null` for a
  call that sends nothing (`DescribeConfigurationRecorderStatus`); `responseElements` is `null` for a read-only call,
  for a call that answers nothing (`PutConfigurationRecorder`, `StopConfigurationRecorder`, `DeleteDeliveryChannel`)
  and for a failed one.
- A failed call keeps its members, under its error's type (`NoSuchDeliveryChannelException`); a call IAM enforcement
  refuses is recorded as `AccessDenied` with `"requestParameters": null` and the message its refusal answers with.

## IAM Identity Center Administration and Identity Store Coverage

The public IAM Identity Center operations and the public Identity Store operations the
[IAM Identity Center guide lists](https://docs.aws.amazon.com/singlesignon/latest/userguide/sso-info-in-cloudtrail.html)
are recorded as management events: the 73 IAM Identity Center ones under `sso.amazonaws.com` (permission sets,
account and application assignments, applications, trusted token issuers, instances, tags) and the 19 Identity
Store ones under `identitystore.amazonaws.com` (users, groups, memberships). The six IAM Identity Center operations
Floci serves that the list does not name (`AddRegion`, `RemoveRegion`, `DescribeRegion`, `ListRegions`,
`GetApplicationSessionConfiguration`, `PutApplicationSessionConfiguration`) are recorded too, under
`sso.amazonaws.com`: "CloudTrail captures API calls for IAM Identity Center as events"
([guide](https://docs.aws.amazon.com/singlesignon/latest/userguide/logging-using-cloudtrail.html)). The lists are vendored in
`aws/sso-cloudtrail-events.json` and `aws/identitystore-cloudtrail-events.json`, read-only as AWS's Service
Reference gives each action's access level, and the members are read through botocore's `sso-admin` and
`identitystore` models (`aws/sso-admin-cloudtrail-shapes.json`, `aws/identitystore-cloudtrail-shapes.json`).

- A call is its signer's, in the Region it was signed for. `requestParameters` are the request's members with a
  lower first letter and `responseElements` the answer in the same form (`accountAssignmentCreationStatus`), null
  for a read-only call and for a call that answers nothing, as a 2025 record of `CreateAccountAssignment` shows.
- A timestamp in an IAM Identity Center answer (`permissionSet.createdDate`) is written `May 24, 2025, 2:51:14 PM`,
  with a narrow no-break space before `PM`, as IAM Identity Center's 2025 directory records write theirs. An
  `actorPolicy` document is written as sent.
- In Identity Store records, every member botocore's model marks sensitive is written
  `HIDDEN_DUE_TO_SECURITY_REASONS`: the user name and attributes (`displayName`, `name.givenName`,
  `emails[].value`, ...), a group's `displayName` and `description`, and external IDs. So is every
  `attributeValue` (`UpdateUser`, `UpdateGroup`, `GetUserId`, `GetGroupId`), which carries one of those
  attributes. AWS writes a group's display name so in `CreateGroup` and `UpdateGroup` since July 14, 2025
  ([AWS Security Blog](https://aws.amazon.com/blogs/security/modifications-to-aws-cloudtrail-event-data-of-iam-identity-center/)),
  and the user's names and attributes in the SCIM `CreateUser` event
  ([example](https://docs.aws.amazon.com/singlesignon/latest/userguide/scim-logging-using-cloudtrail.html)).
- A failed call keeps its members under its error's type (`ResourceNotFoundException`), with its message and
  `"responseElements": null`; a call IAM enforcement refuses is `AccessDenied` with `"requestParameters": null`.

Not recorded: the console's `sso-directory.amazonaws.com` events, which have no public API.

## IAM Identity Center SCIM Coverage

The 15 SCIM operations the
[IAM Identity Center guide lists](https://docs.aws.amazon.com/singlesignon/latest/userguide/scim-logging-using-cloudtrail.html)
(`CreateUser`, `PatchUser`, `PutUser`, `DeleteUser`, `CreateGroup`, `PatchGroup`, `DeleteGroup`, their `Get` and
`List` calls, `GetSchema`, `ListSchemas`, `ListResourceTypes` and `ServiceProviderConfig`) are recorded as
management events under `identitystore-scim.amazonaws.com`, as the guide's examples show them:

- The caller is the identity provider holding the SCIM bearer token: `"type": "WebIdentityUser"` and the account
  for a call that succeeds, `"type": "Unknown"` for one that fails. The examples redact the caller's
  `accessKeyId`, so the record leaves it out. A call whose bearer token or tenant is refused is not recorded.
- `requestParameters` carries the `tenantId`, the `id` of the user or group the path names, and the request body
  as `httpBody`. In a user or group, every value is written `HIDDEN_DUE_TO_SECURITY_REASONS` except `schemas`,
  `active`, `id` and `meta`. A patch's `Operations` are written `operations`, each with its `op` in capitals, its
  `path` as sent and its `value` hidden whole, and its `schemas` hidden.
- `responseElements` is the answered user or group in the same form, with `meta.created` and `meta.lastModified`
  written `Oct 10, 2024, 1:23:45 PM`; null for a read-only call (`Get`, `List`, `ServiceProviderConfig`), for a
  call that answers nothing (`PatchGroup`, `Delete`) and for a failed one, which is recorded under its error's type
  (`ConflictException`, `ValidationException`) and message.

## Route 53 Coverage

"All Route 53 actions are logged by CloudTrail"
([Route 53 Developer Guide](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/logging-using-cloudtrail.html)),
so the 31 Route 53 calls Floci serves are recorded (`route53-cloudtrail-events.json`), under their own names: one
Route 53 ran, one it answered with an error, and, with `floci.services.iam.enforcement-enabled`, one IAM enforcement
refused. Each reaches the account's event history whether or not a trail records it.

- `eventSource` is `route53.amazonaws.com`. Route 53 is a global service: a call is recorded in the Region its
  endpoint signs for in the caller's partition (`us-east-1` in `aws`), whatever Region the caller named, and only a
  trail that includes global service events records it. A call Route 53 answered carries
  `"apiVersion": "2013-04-01"`.
- `readOnly` is AWS's service reference's access level
  ([`route53.json`](https://servicereference.us-east-1.amazonaws.com/v1/route53/route53.json)): the `Get*` and
  `List*` calls are read-only.
- `requestParameters` are the call's members from its path, its query and its XML body, with a lower first letter
  and typed as botocore's Route 53 model types them (`"hostedZoneId"`, `"tTL": 300`, `"iPAddress"`,
  `route53-cloudtrail-shapes.json`); `null` for a call that carries none (`ListHostedZones`).
- `responseElements` is the answer in the same form, the `Location` header of a created resource as `"location"`
  and a timestamp written `May 1, 2025 11:46:14 AM` (`"changeInfo": {"submittedAt": ...}`); `null` for a read-only
  call and a failed one. `ChangeResourceRecordSets` carries
  `"additionalEventData": {"Note": "Do not use to reconstruct hosted zone"}`.
- A failed call keeps its members, under its error's code (`NoSuchHostedZone`) and with its message. A call IAM
  enforcement refuses is recorded as `AccessDenied` with `"requestParameters": null`, the message its refusal answers
  with, and no `apiVersion`.
- No record carries `resources`, as none of the records of these calls from 2024 on shows any.

## Route 53 Resolver Coverage

Resolver's calls are among Route 53's
([Route 53 Developer Guide](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/logging-using-cloudtrail.html)),
so the 46 Resolver calls Floci serves are recorded (`route53resolver-cloudtrail-events.json`), under their own names,
as Route 53's are: answered, failed and refused.

- `eventSource` is `route53resolver.amazonaws.com` and `awsRegion` the Region the call was made in: Resolver is a
  Regional service, so a trail that leaves global service events out records it. Its records carry no `apiVersion`.
- `readOnly` is AWS's service reference's access level
  ([`route53resolver.json`](https://servicereference.us-east-1.amazonaws.com/v1/route53resolver/route53resolver.json)).
- `requestParameters` and `responseElements` hold the request's and the result's members with a lower first letter,
  typed as botocore's Resolver model types them (`"creatorRequestId"`, `"ipAddresses": [{"subnetId": ...}]`,
  `"resolverEndpoint": {...}`, `route53resolver-cloudtrail-shapes.json`). `responseElements` is `null` for a
  read-only call and a failed one.
- A `DeleteResolverQueryLogConfig` record's `requestParameters` also carry `"originSequenceNumber": 0`, a member
  neither the API reference nor botocore's model has, which every record of that call from 2024 carries, whatever
  client made it, beside `"resolverQueryLogConfigId"`; its `responseElements` are the configuration it deleted,
  `"status": "DELETING"`.
- A failed call keeps its members, under its error's type (`ResourceNotFoundException`); a call IAM enforcement
  refuses is recorded as `AccessDenied` with `"requestParameters": null`. A DNS Firewall call refused for its
  state, such as a disassociation mutation protection refuses, is recorded as `ConflictException`.
- The DNS Firewall rule group, rule and association calls are recorded as the other calls are
  (`"firewallRuleGroupId"`, `"firewallDomainListId"`, `"mutationProtection"`, `"firewallRuleGroupAssociation": {...}`).
- No record carries `resources`, as none of the records of these calls from 2024 on shows any.
- The query logging and rule group policy calls are not served by Floci, so not recorded. The query logs and the
  DNS Firewall's own logs are not written ([Route 53 Resolver](route53resolver.md#dns-firewall-rule-groups)).

## Amazon Bedrock Coverage

"Amazon Bedrock logs Amazon Bedrock Runtime API operations (`InvokeModel`, `InvokeModelWithResponseStream`,
`Converse`, and `ConverseStream`) as management events" and "the remainder of Amazon Bedrock API operations as
management events" ([Amazon Bedrock User Guide](https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html)).
Floci records every Amazon Bedrock call it serves (`bedrock-cloudtrail-events.json`) under the call's own name:
`InvokeModel`, `Converse` and `ConverseStream`; guardrails, the enforced guardrail configuration, foundation models,
inference profiles, resource policies and tags. `InvokeModelWithResponseStream`, which Floci answers as unsupported,
is not recorded.

- `eventSource` is `bedrock.amazonaws.com`, the runtime's calls included.
- `readOnly` is `true` for the calls AWS's service reference
  ([`bedrock.json`](https://servicereference.us-east-1.amazonaws.com/v1/bedrock/bedrock.json)) gives no mutating
  access level, and for `Converse` and `ConverseStream`, which are authorized as `bedrock:InvokeModel` and
  `bedrock:InvokeModelWithResponseStream`; `InvokeModel`'s records since 2024 carry `"readOnly": true`.
- A runtime call's `requestParameters` are the model it names, as sent (`"modelId"`: a model ID or an inference
  profile's ARN), and nothing of its prompt, as records of `InvokeModel` (2024) and `ConverseStream` (2025) show.
- A control plane call's `requestParameters` are its members from its path, its query and its body, named and typed as
  botocore's Amazon Bedrock model names and types them (`"guardrailIdentifier"`, `"maxResults": 1000`,
  `bedrock-cloudtrail-shapes.json`); a member the model marks sensitive is written
  `"HIDDEN_DUE_TO_SECURITY_REASONS"`, as an `UpdateGuardrail` record of 2025 writes its `"name"`.
- `responseElements` is the answer in the same form, timestamps as answered (`UpdateGuardrail`'s `"updatedAt"`);
  `null` for a read-only call, the runtime's included, for an answer that carries nothing (`DeleteGuardrail`) and for
  a failed call.
- A failed call keeps its members and is recorded under its error's type, with its message (`ValidationException`, as
  a failed `InvokeModel`'s record of 2024 shows). A call IAM enforcement refuses keeps its members and is recorded as
  `AccessDenied` with the refusal's message.
- A call is answered in the Region it is made in, so its record carries no `additionalEventData`: an
  `inferenceRegion` is written only for a request re-routed to another Region, which Floci does not emulate.
- No record carries `resources`, as none of the records of these calls from 2024 on shows any.
- The stream-completion event `ConverseStream` adds once its answer is consumed (`"eventType": "AwsServiceEvent"`),
  and the calls the guide lists as data events (`ApplyGuardrail`, the asynchronous invocations, the agents' calls),
  are not recorded.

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
  `eventPattern`, `state`, `"ruleArn"`, `events-cloudtrail-shapes.json`). A timestamp is written in ISO 8601 to
  the second, as 2026 records write a connection's `creationTime` (`"2026-09-26T22:25:32Z"`). The members the model
  marks sensitive are left out: a connection's API key value, password and client secret, its sensitive header, query
  string and body values, a Redshift target's SQL and an AppSync target's GraphQL operation. `responseElements` is
  `null` for a read-only call, for a call that answers nothing and for a failed one.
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

## GuardDuty Coverage

"By default, CloudTrail logs all the GuardDuty API operations provided in the Amazon GuardDuty API Reference"
([GuardDuty User Guide](https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html)). Floci records
every GuardDuty call it serves (`guardduty-cloudtrail-events.json`) under the call's own name: detectors, members,
publishing destinations, organization configuration and admin account, Malware Protection plans and tags.

- `requestParameters` are the call's members from its path, its query and its body, named as GuardDuty's JSON names
  them (`"detectorId"`, `"findingPublishingFrequency"`, `"accountIds"`) and typed as botocore's GuardDuty model types
  them (`"maxResults": 5`). The members the model marks sensitive, a member's `email`, are left out.
- `responseElements` is the answer in the same form (`CreateDetector`'s `"detectorId"`); `null` for a read-only call
  and for an answer that carries nothing (`UpdateDetector`, `DeleteDetector`).
- A call IAM enforcement refuses is recorded as `AccessDenied` with its members and no `errorMessage`: a write carries
  the refusal's message as `"responseElements": {"message": "..."}`, a read-only call `"responseElements": null`.
- No record carries `resources`, as none of the records of these calls from 2024 on shows any.
- A call that fails otherwise is not recorded yet.

## AWS Backup Coverage

"CloudTrail captures all API calls for AWS Backup as events"
([AWS Backup Developer Guide](https://docs.aws.amazon.com/aws-backup/latest/devguide/logging-using-cloudtrail.html)).
Floci records every AWS Backup call it serves (`backup-cloudtrail-events.json`) under its own name, as the guide's
examples record `StartBackupJob` and `DeleteRecoveryPoint`: vault, access policy, notification and lock changes,
backup plans and selections, backup jobs, recovery points and tags.

- `requestParameters` are the call's members from its path, its query and its body, with a lower first letter and
  typed as botocore's AWS Backup model types them (`"backupVaultName"`, `"recoveryPointArn"`, `"maxResults": 10`).
  The members the model marks sensitive, the tags (`backupVaultTags`, `backupPlanTags`, `tags`, `tagKeyList`), are
  left out.
- `responseElements` is the answer in the same form, its timestamps written in ISO 8601 to the second, as the
  guide's examples write them (`"creationDate": "2019-01-10T13:45:24Z"`); `null` for a read-only call, a call that
  answers nothing (`DeleteRecoveryPoint`, `DeleteBackupVault`) and a failed one.
- A failed call keeps its members, under its error's type (`ResourceNotFoundException`).
- No record carries `resources`, as none of the records of these calls from 2024 on shows any.
- The events AWS Backup logs on its own (`AwsServiceEvent`, such as `BackupJobCompleted` or `RecoveryPointCreated`)
  are not recorded.

## Elastic Load Balancing Coverage

"Elastic Load Balancing logs control plane operations as management events", the operations of the API reference
version 2015-12-01 for Application, Network and Gateway Load Balancers
([Elastic Load Balancing User Guide](https://docs.aws.amazon.com/elasticloadbalancing/latest/userguide/cloudtrail-logs.html)).
Floci records every call of that API it serves (`elasticloadbalancing-cloudtrail-events.json`) under its own name. A
call Floci does not serve is not recorded, since its `UnsupportedOperation` answer is Floci's own. Calls of the
Classic Load Balancer API (version 2012-06-01) are not recorded.

- `eventSource` is `elasticloadbalancing.amazonaws.com` and `apiVersion` is `2015-12-01`. `requestParameters` are the
  request's members with a lower first letter, typed as botocore's `elbv2` model types them, a list as a JSON array
  (`"subnets": ["subnet-..."]`, `"port": 8080`, `"tags": [{"key": "Owner", "value": "..."}]`).
- `responseElements` is the answer in the same form (`"loadBalancers": [{"dNSName": "...", ...}]`), a timestamp to
  the second (`"createdTime": "2026-09-27T03:08:49Z"`) and an empty string as `""`; `null` for a read-only call
  (`Describe*`, `GetResourcePolicy`, `GetTrustStore*`), a call that answers nothing (`RegisterTargets`, `AddTags`,
  `Delete*`) and a failed one.
- A failed call keeps its members, under the name of the error shape botocore's model gives the code it answered
  (`LoadBalancerNotFound` is recorded as `LoadBalancerNotFoundException`), and `ValidationError`, which the model does
  not declare, as `ValidationException`. A call IAM enforcement refuses is recorded as `AccessDenied` with
  `"requestParameters": null`.
- No record carries `resources`, as none of the records of these calls from 2024 on shows any.

## OpenSearch Service Coverage

"All OpenSearch Service configuration API actions are logged by CloudTrail", and "CloudTrail doesn't capture calls to
the OpenSearch APIs, such as `_search` and `_bulk`"
([OpenSearch Service Developer Guide](https://docs.aws.amazon.com/opensearch-service/latest/developerguide/managedomains-cloudtrailauditing.html)).
Floci records every configuration API call it serves (`es-cloudtrail-events.json`), of the OpenSearch API
(`/2021-01-01/`) and of the Elasticsearch API (`/2015-01-01/`), from `es.amazonaws.com` under the call's own name
(`CreateDomain`, `CreateElasticsearchDomain`): domains and their configuration, tags, versions, instance types,
upgrades, service software updates and VPC endpoints. Calls to a domain's endpoint are not recorded.

- `requestParameters` are the call's members from its path, its query and its body, each with a lower first letter
  and typed as botocore's model of its API types them (`"domainName"`, `"eBSOptions"`, `"tagList": [{"key", "value"}]`),
  as the guide's `CreateDomain` example writes them. The master user's name and password (in
  `advancedSecurityOptions.masterUserOptions` and `sAMLOptions`) are written `"HIDDEN_DUE_TO_SECURITY_REASONS"`.
- `responseElements` is the answer in the same form (`"domainStatus"`, its `"aRN"`); `null` for a read-only call, for
  an answer that carries nothing (`AddTags`, `RemoveTags`) and for a failed call. Timestamps are written as sent.
- A failed call keeps its members, under its error's type (`ResourceNotFoundException`) and message; a call IAM
  enforcement refuses is recorded as `AccessDenied` with the refusal's message and `"requestParameters": null`.
- No record carries `resources`, as the guide's example carries none.

## EKS Coverage

"CloudTrail captures all API calls for Amazon EKS as events"
([Amazon EKS User Guide](https://docs.aws.amazon.com/eks/latest/userguide/logging-using-cloudtrail.html)). Floci
records every EKS call it serves (`eks-cloudtrail-events.json`) under the call's own name, from `eks.amazonaws.com`:
clusters, node groups, Fargate profiles, add-ons, updates, access entries and policies, Pod Identity associations,
identity provider configs and tags. Read-only is the access level AWS's Service Reference gives each action.

- `requestParameters` are the call's members as it sent them, as the 2026 records of `CreateCluster`,
  `AssociateAccessPolicy`, `ListAccessPolicies` and the Pod Identity association calls write them: its path labels
  under the names its route gives them and as they were encoded (`"name"` for the cluster,
  `"principalArn": "arn%3Aaws%3Aiam%3A%3A..."`), its query parameters as text (`"maxResults": "2"`), and its body.
- `responseElements` is the answer as sent (`CreateCluster`'s `"cluster"`, with `"createdAt"` in epoch seconds);
  `null` for a read-only call.
- A call that fails is recorded under its error's type (`ResourceNotFoundException`), with no `errorMessage`: a write
  carries the error's members as `"responseElements": {"message": "..."}`, a read-only call `"responseElements": null`.
  A call IAM enforcement refuses is recorded the same way, as `AccessDenied`, with its members.
- No record carries `resources`, as none of the 2026 records of these calls shows any.
- Requests to a cluster's Kubernetes API are not EKS API calls: AWS logs them in the cluster's control plane audit
  log, not in CloudTrail, and Floci does not record them. Neither are the endpoints Floci serves a cluster (OIDC
  discovery, the token and Pod Identity webhooks, the Pod Identity credentials endpoint) recorded.

## ECR Coverage

"All Amazon ECR API actions are logged by CloudTrail"
([Amazon ECR User Guide](https://docs.aws.amazon.com/AmazonECR/latest/userguide/logging-using-cloudtrail.html)).
Floci records every ECR call it serves (`ecr-cloudtrail-events.json`) under the call's own name: repositories and
their policies, images and layer uploads, lifecycle policies, scanning and replication settings, the registry's
policy, pull through cache rules, creation templates, account settings, tags and `GetAuthorizationToken`.

- `eventSource` is `ecr.amazonaws.com`, with no `apiVersion`, as in the guide's examples. `readOnly` is `true` for the
  calls AWS's service reference ([`ecr.json`](https://servicereference.us-east-1.amazonaws.com/v1/ecr/ecr.json))
  gives no mutating access level (`Describe*`, `List*`, `Get*`, `BatchGetImage`, `BatchCheckLayerAvailability`).
- `requestParameters` and `responseElements` hold the members as botocore's ECR model names and types them, each with
  a lower first letter (`"repositoryName"`, a tag's `"key"` and `"value"`, `ecr-cloudtrail-shapes.json`).
  `UploadLayerPart` is recorded without the part's bytes (`layerPartBlob`), and a timestamp in the answer is written
  to the second (`"createdAt": "2026-09-26T14:42:36Z"`).
- `responseElements` is `null` for a read-only call, for a call that answers nothing (`TagResource`) and for a failed
  one.
- A failed call keeps its members, under its error's name (`RepositoryNotFoundException`); a call IAM enforcement
  refuses is recorded as `AccessDenied` with `"requestParameters": null` and the message its refusal answers with.
- The repository and image calls name the repositories the request names in `resources`, by `ARN` and `accountId`
  with no `type`, whether the call succeeds, fails or is refused: `CreateRepository`, `DeleteRepository`,
  `DescribeRepositories`, the repository policy, tag and scanning configuration calls, `PutImageTagMutability`,
  `PutImage`, the layer upload calls, `BatchGetImage`, `BatchDeleteImage`, `DescribeImages` and `ListImages`. The
  lifecycle policy calls, `GetDownloadUrlForLayer`, `GetAuthorizationToken` and the registry level calls carry none.

### Pushes and pulls through the registry

"When you push an image to a repository, InitiateLayerUpload, UploadLayerPart, CompleteLayerUpload, PutImage ...
sections are generated. When you pull an image, GetDownloadUrlForLayer and BatchGetImage sections are generated"
(the guide). With registry authentication on (`FLOCI_SERVICES_ECR_REGISTRY_AUTH_ENABLED`), the calls a Docker client
makes through Floci's registry endpoint are recorded under those names, in the account and Region of the caller whose
token the client sent:

- A blob `HEAD` is `BatchCheckLayerAvailability`, a blob `GET` `GetDownloadUrlForLayer`, an upload's `POST`, `PATCH`
  and `PUT` `InitiateLayerUpload`, `UploadLayerPart` and `CompleteLayerUpload`, a manifest `GET` `BatchGetImage`
  and a manifest `PUT` `PutImage`.
- `userIdentity` is the token's caller, with `"invokedBy": "ecr.amazonaws.com"`, and `sourceIPAddress` and
  `userAgent` are `ecr.amazonaws.com`, as a 2024 record of a `docker push`'s `PutImage` and the guide's pull example
  show them.
- `requestParameters` name `registryId` and `repositoryName`, with the members each call's records carry: the
  layer's digest, the upload's ID and the part's first and last bytes, the tag or digest and the media types a pull
  accepts, and a push's manifest, its media type and its tag. `responseElements` are those of the API's call, with
  the part size `InitiateLayerUpload` answers (10485760), and `null` for a read.
- A write is recorded once the registry takes it, and a read once the registry answers it, a missing image or layer
  included, as the API answers one among its `failures`.

These are not recorded: a request the registry refuses or fails, a manifest `HEAD`, a layer fetched by the URL
`GetDownloadUrlForLayer` answered, a request with registry authentication off (no caller to name), and the registry
owner's copy of a call from another account, a layer mounted from another repository (`MountLayer`) or sent whole
in its upload's `POST`. A layer sent whole in its upload's closing `PUT` is recorded as `InitiateLayerUpload` and
`CompleteLayerUpload`, with no `UploadLayerPart`.

### Lifecycle policies

The guide's "Image lifecycle policy action" example shows the event the lifecycle sweep records when it expires
images: a `PolicyExecutionEvent`, an `AwsServiceEvent` made by AWS (`userIdentity` is the account with
`"invokedBy": "AWS Internal"`, which is also `sourceIPAddress` and `userAgent`), read-only, with no `requestID`, the
repository in `resources` with its `type` (`AWS::ECR::Repository`), and the policy and the images in
`serviceEventDetails`:

- `lifecycleEventPolicy` holds the rules, `lastEvaluatedAt` (when the sweep last applied the policy, in epoch
  milliseconds, 0 the first time), `policyVersion` (1) and a `policyId` that is the same for the same policy on the
  same repository.
- `lifecycleEventImageActions` names each image the sweep expired, with its digest, tags (at most 100), `tagStatus`,
  `pushedAt` in epoch milliseconds, `storageClass` (`Standard`) and the priority of the rule that expired it.
- `lifecycleEventFailureDetails` names each image a rule selected that a manifest list keeps, as
  `ImageReferencedByManifestList`, "Requested image referenced by manifest list: [<digests>]".
- "For lifecycle policy actions where 10 or more images are expired Amazon ECR sends multiple events": each event
  names at most 9 images.

The event is recorded only for a sweep that expires an image, and only for a policy whose rules all expire images of
any tag status by count (`imageCountMoreThan`), the one form the guide and records show. Reference artifacts expired
with their subject are not named. `DryRunEvent`, the event of a lifecycle policy preview, is not recorded: Floci
does not serve `StartLifecyclePolicyPreview`.

## Step Functions Coverage

Floci records the Step Functions calls it serves that the
[Step Functions guide](https://docs.aws.amazon.com/step-functions/latest/dg/procedure-cloud-trail.html) lists as
management events (`states-cloudtrail-events.json`), under the call's own name: state machines, their versions and
aliases, executions (`StartExecution`, `StopExecution`, `DescribeExecution`, `ListExecutions`,
`GetExecutionHistory`), `DescribeMapRun`, activities, task tokens (`SendTaskSuccess`, `SendTaskFailure`,
`SendTaskHeartbeat`) and tags.

- `eventSource` is `states.amazonaws.com`, with no `apiVersion` and no `resources`, as in the guide's
  `CreateStateMachine` example. `readOnly` is `true` for the calls AWS's service reference
  ([`states.json`](https://servicereference.us-east-1.amazonaws.com/v1/states/states.json)) gives no mutating access
  level (`Describe*`, `List*`, `GetExecutionHistory`, `ValidateStateMachineDefinition`).
- `requestParameters` and `responseElements` hold the members as botocore's Step Functions model names and types them
  (`states-cloudtrail-shapes.json`). A member the model marks sensitive is written
  `"HIDDEN_DUE_TO_SECURITY_REASONS"`: a state machine's `definition`, an execution's `input`, a stop's `error` and
  `cause`, a task token, a version's or an alias's description. A timestamp in the answer is written to the second
  (`"creationDate": "2026-09-23T22:14:57Z"`).
- `responseElements` is `null` for a read-only call, for a call that answers nothing (`TagResource`) and for a failed
  one.
- A failed call keeps its members, under its error's name (`StateMachineDoesNotExist`); a call IAM enforcement
  refuses is recorded as `AccessDenied` with `"requestParameters": null` and the message its refusal answers with.
- `StartSyncExecution` and `GetActivityTask` are data events, not recorded here. Calls made through an API Gateway
  integration or a state machine's own tasks are not recorded either.

## EventBridge Scheduler Coverage

"All EventBridge Scheduler API actions are logged by CloudTrail"
([EventBridge Scheduler User Guide](https://docs.aws.amazon.com/scheduler/latest/UserGuide/logging-using-cloudtrail.html)).
Floci records every Scheduler call it serves (`scheduler-cloudtrail-events.json`) under the call's own name: schedules,
schedule groups and their tags.

- `eventSource` is `scheduler.amazonaws.com`, with no `apiVersion` and no `resources`. `readOnly` is `true` for the
  calls AWS's service reference ([`scheduler.json`](https://servicereference.us-east-1.amazonaws.com/v1/scheduler/scheduler.json))
  gives no mutating access level (`Get*`, `List*`).
- `requestParameters` hold the members the call carries in its path, its query and its body, as botocore's Scheduler
  model names and types them, each with a lower first letter (`"name"`, `"groupName"`, `"clientToken"`,
  `scheduler-cloudtrail-shapes.json`), and a timestamp to the second (`"startDate": "2026-09-27T18:52:43Z"`).
- Records leave out a target's `input`, the tags `CreateScheduleGroup` and `TagResource` set and the tag keys
  `UntagResource` removes. A `ListSchedules` that sends no `MaxResults` is recorded with `"maxResults": 100`.
- `responseElements` is the answer (`"scheduleArn"`, `"scheduleGroupArn"`), `null` for a read-only call, for a call
  that answers nothing (`TagResource`) and for a failed one.
- A failed call keeps its members, under its error's name (`ConflictException`); a call IAM enforcement refuses is
  recorded as `AccessDenied` with `"requestParameters": null` and the message its refusal answers with.
- The invocations of a schedule's target are not Scheduler calls, and are not recorded here.

## API Gateway Coverage

"Amazon API Gateway logs all API Gateway actions as management events, except for TestInvokeAuthorizer and
TestInvokeMethod" ([API Gateway Developer Guide](https://docs.aws.amazon.com/apigateway/latest/developerguide/cloudtrail.html)).
Floci records every API Gateway call it serves (`apigateway-cloudtrail-events.json`), those of REST APIs and of HTTP and
WebSocket APIs (V2) alike, under the call's own name.

- `eventSource` is `apigateway.amazonaws.com` for both, with no `apiVersion` and no `resources`. `readOnly` is `true`
  for the calls made with `GET`: AWS's service reference ([`apigateway.json`](https://servicereference.us-east-1.amazonaws.com/v1/apigateway/apigateway.json))
  authorizes API Gateway's calls by their HTTP method, and gives only `apigateway:GET` no mutating access level.
- A timestamp is written to the second (`"createdDate": "2026-09-24T20:16:07Z"`). `responseElements` is `null` for a
  read-only call and for a call that answers nothing (`DeleteRestApi`).
- A REST API call's `requestParameters` hold the members its path and its query carry (`"restApiId"`, `"resourceId"`,
  `"httpMethod"`), its body as sent under the call's name with a lower first letter (`"createRestApiInput"`,
  `"putIntegrationInput"`), and `"template": false`, as the guide's example and records of 2026 show. A
  `CreateRestApi` that sends no `disableExecuteApiEndpoint`, and a `PutMethod` that sends no `apiKeyRequired`, are
  recorded with it `false`. The body of `ImportRestApi`, `PutRestApi` and `ImportApiKeys`, a document rather than
  members, is not written.
- A REST API call's `responseElements` are its answer (`apigateway-cloudtrail-shapes.json`). Those of `CreateRestApi`,
  `CreateResource`, `PutMethod`, `PutIntegration`, `CreateDeployment` and `CreateAuthorizer` also carry the links
  records of 2026 show (`"self": {"restApiId": "...", "template": false}`, `"methodPut": {..., "template": true}`).
- A V2 call's `requestParameters` and `responseElements` hold its members by the names its JSON gives them
  (`"apiId"`, `"routeKey"`, `apigatewayv2-cloudtrail-shapes.json`), a member of its path as the path carried it,
  percent-encoded (`"stageName": "%24default"`), and a stage's variables in an answer as `"***"`.
- A failed call keeps its members, under its error's type (`NotFoundException`). A REST API call's record carries the
  error's message as `errorMessage`; a V2 call's carries none, and writes it as `responseElements`
  (`{"message": "..."}`) when the call is not read-only. A call IAM enforcement refuses is recorded as `AccessDenied`
  with `"requestParameters": null` and the message its refusal answers with.
- The calls an API's clients make to it (`execute-api`) are not API Gateway's API, and are not recorded here.

## Auto Scaling Coverage

Floci records the Amazon EC2 Auto Scaling calls it serves (`autoscaling-cloudtrail-events.json`): "Amazon EC2 Auto
Scaling logs all Auto Scaling control plane operations as management events"
([Auto Scaling guide](https://docs.aws.amazon.com/autoscaling/ec2/userguide/logging-using-cloudtrail.html)).

- `eventSource` is `autoscaling.amazonaws.com`, with no `apiVersion` and no `resources`, as in the guide's
  `CreateLaunchConfiguration` example. `readOnly` is `true` for the calls AWS's service reference
  ([`autoscaling.json`](https://servicereference.us-east-1.amazonaws.com/v1/autoscaling/autoscaling.json)) gives no
  mutating access level (the `Describe*` calls).
- `requestParameters` and `responseElements` hold the members as botocore's Auto Scaling model names and types them
  (`autoscaling-cloudtrail-shapes.json`): `"vPCZoneIdentifier"`, `"instanceIds": ["i-..."]`. A timestamp in the
  answer is written to the second (`"startTime": "2026-09-27T10:33:10Z"`).
- `CreateAutoScalingGroup`, `UpdateAutoScalingGroup` and `DeleteAutoScalingGroup` carry the group's ID, the UUID its
  ARN holds, as `"additionalEventData": {"GroupId": "..."}` when they succeed.
- `responseElements` is `null` for a read-only call, for a call that answers nothing and for a failed one.
- A failed call keeps its members, under its error's shape name (`AlreadyExistsFault`, `ResourceInUseFault`), and a
  `ValidationError` as `ValidationException`. A request the model's constraints refuse ("1 validation error
  detected: ...") is recorded with `"requestParameters": null`, as is a call IAM enforcement refuses, recorded as
  `AccessDenied` with the message its refusal answers with.
- A launch configuration's `userData` is left out of the record: no record shows how CloudTrail writes it.
- Application Auto Scaling's records share the event source
  ([Application Auto Scaling Coverage](#application-auto-scaling-coverage)).

## Application Auto Scaling Coverage

Floci records the Application Auto Scaling calls it serves (`application-autoscaling-cloudtrail-events.json`):
"Application Auto Scaling logs all Application Auto Scaling control plane operations as management events"
([Application Auto Scaling guide](https://docs.aws.amazon.com/autoscaling/application/userguide/logging-using-cloudtrail.html)).

- `eventSource` is `autoscaling.amazonaws.com`, Amazon EC2 Auto Scaling's, and every record of a call
  Application Auto Scaling runs carries `"additionalEventData": {"service": "application-autoscaling"}`, as in the
  guide's `DescribeScalableTargets` example; no `apiVersion` and no `resources`. `readOnly` is `true` for the
  calls AWS's service reference
  ([`application-autoscaling.json`](https://servicereference.us-east-1.amazonaws.com/v1/application-autoscaling/application-autoscaling.json))
  gives no mutating access level (`Describe*`, `ListTagsForResource`).
- `requestParameters` and `responseElements` hold the members as botocore's Application Auto Scaling model names
  and types them (`application-autoscaling-cloudtrail-shapes.json`): `"serviceNamespace"`, `"minCapacity": 2`,
  `"scalableTargetARN"`, a `PutScalingPolicy`'s `"policyARN"` and `"alarms"`.
- `responseElements` is `null` for a read-only call, for a call that answers nothing (`DeregisterScalableTarget`,
  `DeleteScalingPolicy`) and for a failed one. A failed call keeps its members and `additionalEventData`, under its
  error's name (`ObjectNotFoundException`, `ValidationException`). A call IAM enforcement refuses is recorded as
  `AccessDenied` with the message its refusal answers with, `"requestParameters": null` and no
  `additionalEventData`.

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
  `dynamodbstreams-cloudtrail-shapes.json`), timestamps in ISO 8601 to the second, as 2026 records write them
  (`"creationDateTime": "2026-09-17T08:49:08Z"`); `responseElements` is `null` for a read-only call, for a call that
  answers nothing and for a failed one.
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

## Kinesis Coverage

"CloudTrail captures all API calls for Kinesis Data Streams as events"
([Kinesis Data Streams Developer Guide](https://docs.aws.amazon.com/streams/latest/dev/logging-using-cloudtrail.html)).
Floci records the management calls it serves (`kinesis-cloudtrail-events.json`): the guide's list and the calls 2026
records show as management events beside it (`DescribeStreamSummary`, `ListShards`, `TagResource`, `UntagResource`,
`ListTagsForResource`, `UpdateMaxRecordSize`): one Kinesis ran, one it answered with an error, and, with
`floci.services.iam.enforcement-enabled`, one IAM enforcement refused. `GetRecords`, `GetShardIterator`, `PutRecord`,
`PutRecords` and `SubscribeToShard`, which those records write as data events, are recorded as data events, below.

- `eventSource` is `kinesis.amazonaws.com`, without `apiVersion`; `readOnly` is `true` for the calls AWS's service
  reference ([`kinesis.json`](https://servicereference.us-east-1.amazonaws.com/v1/kinesis/kinesis.json)) gives no
  mutating access level.
- `requestParameters` and `responseElements` hold the members as botocore's model names and types them
  (`"streamName"`, `"shardCount": 1`, `kinesis-cloudtrail-shapes.json`). A timestamp is written with a comma after the
  year in both, as records write `ListShards`'s `"shardFilter": {"timestamp": "Sep 19, 2026, 10:25:04 AM"}` and
  `RegisterStreamConsumer`'s `"consumerCreationTimestamp"`. `responseElements` is `null` for a read-only call, for a
  call that answers nothing (`CreateStream`, `AddTagsToStream`) and for a failed one.
- `resources` names the stream or the consumer the request names: by its ARN, with its `accountId`, as
  `AWS::Kinesis::Stream` or `AWS::Kinesis::StreamConsumer`; a consumer named by its stream's ARN and its name as
  `<stream ARN>/consumer/<name>`. A stream named by `StreamName` is written as 2026 records write it, the name in the
  account's place and no `accountId`: `{"type": "AWS::Kinesis::Stream", "ARN":
  "arn:aws:kinesis:us-east-1:my-stream:stream/null"}`. `ListStreams` carries none.
- An error is recorded under its `__type` (`ResourceNotFoundException`) with the request's members; a call IAM
  enforcement refuses as `AccessDenied` with `"requestParameters": null`, the stream or consumer named in `resources`
  when the request is JSON or CBOR, as the AWS SDK for Java sends it.

The data events are recorded for a trail whose advanced event selectors select their stream or consumer ("You can use
only advanced event selectors" for `AWS::Kinesis::Stream` and `AWS::Kinesis::StreamConsumer`,
[data events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)),
with `"eventCategory": "Data"` and `"managementEvent": false`, and never reach the event history. As 2026 records write
them:

- `readOnly` is `true`, `PutRecord` and `PutRecords` included, and `responseElements` is `null`.
- `PutRecord` and `PutRecords` record neither the records' data nor their keys: only `streamARN`, the ARN of the
  stream the request names by its name or its ARN, and `dryRun` when sent. For a stream that is not there, that ARN is
  `arn:aws:kinesis:us-east-1:null:stream/null`. `GetRecords`, `GetShardIterator` and `SubscribeToShard` record their
  members as a management event does (`"shardIterator"`, `"limit": 10`, `"startingPosition": {"type":
  "TRIM_HORIZON"}`).
- `resources` names what the request names, as for a management event, then the stream it resolves to when that is
  not the same ARN: a `PutRecords` naming `my-stream` by its name names
  `arn:aws:kinesis:us-east-1:my-stream:stream/null`, without `accountId`, then the stream's ARN, with it; one naming a
  stream that is not there, `arn:aws:kinesis:us-east-1:null:stream/null` in its place, without `accountId`. A
  `GetRecords` that sends its iterator alone names the iterator's stream as one named by its name: no record shows
  such a call answered, only refused, where it is named so.
- A dry run is recorded with `DryRunOperationException` and its message, an error under its `__type`.
- A data call IAM enforcement refuses is recorded as `AccessDenied` with the refusal's message,
  `"requestParameters": null` and what the request names alone in `resources`, unresolved, as 2026 records of refused
  `PutRecord`, `PutRecords`, `GetRecords`, `GetShardIterator` and `SubscribeToShard` calls write them.

## Cognito User Pools Coverage

"Amazon Cognito supports logging for all of the actions listed on the User pool actions page as events in CloudTrail
log files" and "logs user pool events to CloudTrail as management events"
([Amazon Cognito Developer Guide](https://docs.aws.amazon.com/cognito/latest/developerguide/logging-using-cloudtrail.html)).
Floci records the user pool calls it serves (`cognito-idp-cloudtrail-events.json`), the ones made without AWS
credentials (`InitiateAuth`, `SignUp`, `GetUser`) included, except the WebAuthn calls and `GetUserAuthFactors`, which
AWS's Service Reference does not publish.

- A call made without AWS credentials is recorded as `"userIdentity": {"type": "Unknown", "principalId":
  "Anonymous"}`.
- `requestParameters` and `responseElements` are the call's members with a lower first letter, as botocore's Cognito
  user pools model names and types them. "Amazon Cognito obscures some private fields in your CloudTrail events with
  the value `HIDDEN_DUE_TO_SECURITY_REASONS`": the members the model marks sensitive (`username`, `password`,
  `authParameters`, `session`, `accessToken`), a list or a map holding one (`userAttributes`), and
  `challengeParameters`, as 2026 records write them. `clientId`, which the model marks sensitive, is written as sent,
  as those records write it.
- A timestamp is written as those records write the structure holding it: with a comma after the year in a user and
  an app client (`"userCreateDate": "Sep 24, 2026, 1:49:57 PM"`), in ISO 8601 to the second in a group and a user pool
  (`"creationDate": "2026-09-24T17:28:26Z"`). No record shows the others (a device, an identity provider, a client
  secret, an authentication event, a managed login branding), which are written with a comma.
- "Amazon Cognito records `UserSub` but not `UserName` in CloudTrail logs for requests that are specific to a user":
  `"additionalEventData": {"sub": ...}` names the user a call names by its username and pool or app client, its access
  token, or a refresh token issued to its app client, when that user exists, failed calls included; an
  `AdminCreateUser`'s or a `SignUp`'s is the user it creates. A `RevokeToken`'s names it only when the call succeeds
  on a live token, the current token of a session not revoked yet: none for a token that rotation replaced, for one
  already revoked, or for a refused call, as 2026 records write them.
- On an app client that rotates refresh tokens, a `GetTokensFromRefreshToken` retried within the grace period adds
  `"refreshTokenRotationRetry": "true"` to `additionalEventData`, and one refused with `RefreshTokenReuseException`
  adds `"refreshTokenReuseDetected": "true"`, as 2026 records write them.
- `responseElements` is `null` for a read-only call, a call that answers nothing and a failed one. A failed call keeps
  its members, under its error's type (`UserNotFoundException`); a call IAM enforcement refuses is recorded as
  `AccessDenied` with `"requestParameters": null`. No record carries `resources`.
- The managed login, hosted UI and OAuth endpoints, which Cognito logs as `AwsServiceEvent`s, are not recorded.

## Cognito Identity Pools Coverage

"Amazon Cognito logs the following Amazon Cognito Identity events to CloudTrail as data events":
`GetCredentialsForIdentity`, `GetId`, `GetOpenIdToken`, `GetOpenIdTokenForDeveloperIdentity` and `UnlinkIdentity`,
which a trail logs when an advanced event selector selects the `AWS::Cognito::IdentityPool` resource type
([Amazon Cognito Developer Guide](https://docs.aws.amazon.com/cognito/latest/developerguide/logging-using-cloudtrail.html)).
Floci records the two of them it serves, `GetId` and `GetOpenIdTokenForDeveloperIdentity`, as the guide's
[examples](https://docs.aws.amazon.com/cognito/latest/developerguide/understanding-amazon-cognito-entries.html) write
them, whether they succeed or fail:

- A call made without AWS credentials (`GetId`) is recorded as `"userIdentity": {"type": "Unknown"}`.
- `requestParameters` are the request's members with a lower first letter, each login's token written as
  `HIDDEN_DUE_TO_SECURITY_REASONS`.
- `responseElements` carry the `identityId` the call answered, not the token
  `GetOpenIdTokenForDeveloperIdentity` answers, and are `null` for a failed call.
- `resources` names the identity pool, and the record is `"readOnly": false`.

The identity pools management calls, which the guide says Cognito logs as management events, are not recorded.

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
| `FLOCI_SERVICES_CLOUDTRAIL_START_LOGGING_DELAY_SECONDS` | `50` | How long after `StartLogging` a trail begins recording. |
| `FLOCI_SERVICES_CLOUDTRAIL_STOP_LOGGING_DELAY_SECONDS` | `120` | How long a trail keeps recording after `StopLogging`. |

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
