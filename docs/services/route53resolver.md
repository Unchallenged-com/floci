# Route 53 Resolver

## Supported Actions

<!-- floci:actions:start -->
| Action | Description |
| --- | --- |
| `ListFirewallDomainLists` | Lists all DNS Firewall domain lists, including the four AWS-managed lists computed per region. |
| `GetFirewallDomainList` | Returns a single DNS Firewall domain list by id, whether AWS-managed or custom. |
| `CreateFirewallDomainList` | Creates a custom DNS Firewall domain list with a random-suffix `rslvr-fdl-` id. |
| `DeleteFirewallDomainList` | Deletes a custom DNS Firewall domain list; AWS-managed lists cannot be deleted. |
| `UpdateFirewallDomains` | Adds (`ADD`), removes (`REMOVE`) or replaces (`REPLACE`) a custom domain list's domains, each an optional leading `*` then letters, digits, hyphens and periods, 1 to 255 characters; anything else, or `DENY`, which only an AutoAllowlist rule's list takes, is `ValidationException`. Answered `UPDATING`; the list reads `COMPLETE` with its new `DomainCount` at once. |
| `ImportFirewallDomains` | Replaces (`REPLACE`, the only `Operation`) a custom domain list's domains with those of a text file in S3, one domain per line, each validated as `UpdateFirewallDomains` validates them; the file must be in a bucket of the list's Region. Answered `IMPORTING`; the list reads `COMPLETE` with its new `DomainCount` at once. See the design notes for what is not confirmed against AWS. |
| `ListFirewallDomains` | Lists a custom domain list's domains in name order, each with a trailing period, paginated by `MaxResults` (default 100, maximum 5000) and `NextToken`. |
| `GetFirewallConfig` | Returns the VPC's DNS Firewall configuration, derived rather than stored: `Id` comes from region plus VPC and `FirewallFailOpen` is AWS's default `DISABLED`. A missing `ResourceId` is `ValidationException` and a VPC EC2 does not know is `ResourceNotFoundException`, not the `AccessDeniedException` the DNSSEC reads answer there. |
| `CreateFirewallRuleGroup` | Creates an empty DNS Firewall rule group (`rslvr-frg-` id), returned immediately as `COMPLETE`; idempotent on `CreatorRequestId`. |
| `GetFirewallRuleGroup` | Returns a rule group by id, with its `RuleCount`. |
| `DeleteFirewallRuleGroup` | Deletes a rule group with its rules and VPC associations and returns it as `DELETING`; refused with `ConflictException` while one of its associations has mutation protection enabled. |
| `ListFirewallRuleGroups` | Lists the region's rule groups as `FirewallRuleGroupMetadata`, paginated by `MaxResults` (default and maximum 100) and `NextToken`. |
| `CreateFirewallRule` | Adds a rule matching a custom or AWS-managed domain list to a rule group; DNS Firewall Advanced rules are not served (see [DNS Firewall rule groups](#dns-firewall-rule-groups)). |
| `UpdateFirewallRule` | Changes a rule, named by its rule group and domain list; its match source cannot change. |
| `DeleteFirewallRule` | Removes a rule, named by its rule group and domain list (and `Qtype` where several rules use the list). |
| `ListFirewallRules` | Lists a rule group's rules by priority, filtered by `Priority` and `Action`, paginated as `ListFirewallRuleGroups`. |
| `AssociateFirewallRuleGroup` | Associates a rule group with a VPC (`rslvr-frgassoc-` id), returned immediately as `COMPLETE`; `Priority` is 100 to 9900 and unique per VPC. |
| `UpdateFirewallRuleGroupAssociation` | Changes an association's `Priority`, `Name` or `MutationProtection`; while protection is enabled only protection itself can change. |
| `DisassociateFirewallRuleGroup` | Removes an association and returns it as `DELETING`; refused with `ConflictException` while it has mutation protection enabled. |
| `GetFirewallRuleGroupAssociation` | Returns a rule group association by id. |
| `ListFirewallRuleGroupAssociations` | Lists the region's associations, filtered by `FirewallRuleGroupId`, `VpcId`, `Priority` and `Status`, paginated as `ListFirewallRuleGroups`. |
| `CreateResolverEndpoint` | Creates an inbound (`rslvr-in-`) or outbound (`rslvr-out-`) resolver endpoint, returned immediately as `OPERATIONAL`. `HostVPCId` is the VPC of its subnets. Each address in a subnet EC2 knows gets its own EC2 network interface, with the requested `Ip` or one EC2 picks and the endpoint's security groups, held `in-use` for the endpoint; an `Ip` already in use is refused with `InvalidRequestException`. |
| `DeleteResolverEndpoint` | Deletes a resolver endpoint and its network interfaces, and returns its final description. |
| `GetResolverEndpoint` | Returns a resolver endpoint by id. |
| `ListResolverEndpoints` | Lists the region's resolver endpoints, filtered by `Filters` (`CreatorRequestId`, `Direction`, `HostVPCId`, `IpAddressCount`, `Name`, `SecurityGroupIds`, `Status`) and paginated by `MaxResults` (default and maximum 100) and `NextToken`. A `SecurityGroupIds` value matches an endpoint that has that group. |
| `ListResolverEndpointIpAddresses` | Lists a resolver endpoint's IP addresses, each `ATTACHED`, with the address of the network interface behind it; an address in a subnet EC2 does not know keeps the requested `Ip`, or none. Not paginated. |
| `UpdateResolverEndpoint` | Updates a resolver endpoint's `Name` and `ResolverEndpointType`; `IpAddresses` changes are not modelled. |
| `CreateResolverRule` | Creates a resolver rule, returned immediately as `COMPLETE`; `ResolverEndpointId` is not validated against an existing endpoint. |
| `DeleteResolverRule` | Deletes a resolver rule and returns its final description. |
| `GetResolverRule` | Returns a resolver rule by id. |
| `ListResolverRules` | Lists the region's resolver rules, filtered by `Filters` and paginated by `MaxResults` (default and maximum 100) and `NextToken`. |
| `UpdateResolverRule` | Updates a resolver rule's mutable configuration. |
| `AssociateResolverRule` | Associates a resolver rule with a VPC, returned immediately as `COMPLETE`. |
| `DisassociateResolverRule` | Removes the association between a resolver rule and a VPC. |
| `GetResolverRuleAssociation` | Returns a resolver rule association by id. |
| `ListResolverRuleAssociations` | Lists the region's resolver rule associations, filtered by `Filters` (`Name`, `ResolverRuleId`, `Status`, `VPCId`) and paginated by `MaxResults` (default and maximum 100) and `NextToken`. |
| `UpdateResolverDnssecConfig` | Creates or updates a VPC's DNSSEC validation configuration and returns its terminal validation status. |
| `GetResolverDnssecConfig` | Returns a stable DNSSEC validation configuration for an existing VPC, defaulting to `DISABLED` before its first update. |
| `ListResolverDnssecConfigs` | Lists the region's DNSSEC validation configurations, leaving out disabled ones, filtered by `Filters` and paginated by `MaxResults` (default and maximum 100) and `NextToken`. |
| `CreateResolverQueryLogConfig` | Creates a query logging configuration (`rqlc-` id) for a `DestinationArn`, returned immediately as `CREATED`; idempotent on `CreatorRequestId`. No query log is written to the destination (see [Query logging](#query-logging)). |
| `GetResolverQueryLogConfig` | Returns a query logging configuration by id, with its `AssociationCount`. |
| `DeleteResolverQueryLogConfig` | Deletes a query logging configuration and returns it as `DELETING`; one still associated with a VPC is refused with `InvalidRequestException`. |
| `ListResolverQueryLogConfigs` | Lists the region's query logging configurations, filtered by `Filters`, sorted by `SortBy` and `SortOrder`, paginated by `MaxResults` (default and maximum 100) and `NextToken`, with `TotalCount` and `TotalFilteredCount`. |
| `AssociateResolverQueryLogConfig` | Associates a VPC with a query logging configuration (`rqlca-` id), returned immediately as `ACTIVE`; a VPC already associated with it is `ResourceExistsException`. |
| `DisassociateResolverQueryLogConfig` | Removes a VPC's association with a query logging configuration and returns it as `DELETING`. |
| `GetResolverQueryLogConfigAssociation` | Returns a query logging association by id. |
| `ListResolverQueryLogConfigAssociations` | Lists the region's query logging associations, filtered, sorted and paginated as `ListResolverQueryLogConfigs`. |
| `TagResource` | Adds or overwrites tags on a resolver endpoint, resolver rule, custom firewall domain list, query logging configuration, firewall rule group or rule group association, by ARN. |
| `UntagResource` | Removes tag keys from a resolver endpoint, resolver rule, custom firewall domain list, query logging configuration, firewall rule group or rule group association; absent keys are ignored. |
| `ListTagsForResource` | Lists a resource's tags, paginated by `MaxResults` (default and maximum 100) and `NextToken`. |
<!-- floci:actions:end -->

## Design notes

The four AWS-managed DNS Firewall domain lists (`AWSManagedDomainsAggregateThreatList`
and friends) are computed on every call from a fixed name list, with ids derived
deterministically from region+name (SHA-256 based) rather than stored — LZA's
`Custom::ResolverManagedDomainList` Lambda resolves a managed list's Id by Name and
needs it present and stable without any create call. This logic predates the rest of
this service and is untouched.

Everything else (custom firewall domain lists, resolver endpoints, resolver rules,
rule associations and DNSSEC configurations) is backed by real per-service storage,
added this session. Ids use the project's standard random-suffix convention
(`rslvr-fdl-...`, `rslvr-in-...` / `rslvr-out-...`, `rslvr-rr-...`,
`rslvr-rrassoc-...`, `rdsc-...`), distinct from the deterministic
managed-list ids. Resolver endpoint ids are direction-aware as in AWS: `rslvr-in-` for
`INBOUND` (and `INBOUND_DELEGATION`), `rslvr-out-` for `OUTBOUND`. Any other `Direction`
is rejected with `InvalidParameterException`.

Parameter rejections use the error code the operation actually models, which differs by
family: the resolver endpoint, rule and association operations model the singular
`InvalidParameterException`, while the DNS Firewall operations model `ValidationException`
and do not list `InvalidParameterException` at all.

`CreateFirewallDomainList`, `CreateResolverEndpoint` and `CreateResolverRule` are
idempotent on `CreatorRequestId`, as they are in real AWS: replaying a token returns the
resource it originally created instead of allocating a second one. The check runs after
the request's own validation, so a replayed token never excuses a malformed body. A
request without a `CreatorRequestId` opts out and always allocates a new resource.
Idempotency is scoped per account and per region, matching this regional service: the same
token replayed in another region creates that region's own resource rather than handing
back the first region's.

A token replayed with *different* parameters is a conflict, not a retry:
`CreateResolverEndpoint` and `CreateResolverRule` compare the retry against the stored
resource and raise `ResourceExistsException`, which both operations model.
`CreateFirewallDomainList` is the deliberate exception — it models no conflict error at
all, so a mismatched retry still returns the original list rather than an invented error
code. See `issues/route53resolver-firewall-domain-list-retry-conflict.md`.

For `CreateResolverEndpoint` the comparison covers the actual `IpAddresses` entries,
not just how many there are, so a retry that keeps the count but changes a subnet or
address is a conflict. The member is `IpAddresses`, as AWS names it; its list shape is
`IpAddressesRequest` and each element is an `IpAddressRequest`, which is the name earlier
builds of this service mistook for the wire name.
That spelling is still accepted so existing callers keep working, but it is not the
documented one, and a retry that switches between the two is not a conflict because the
comparison is on contents. Order is not significant. The modelled `ResolverEndpoint` shape has
`IpAddressCount` and no IP list, so the addresses are recorded in a side store rather than
on the resource and never reach the response. If that record is ever missing for a stored
endpoint, the retry is reported as a conflict rather than compared on count alone — with
nothing to compare against, sameness cannot be established, and a loud error is preferable
to a success that may not match the request.

## Resolver Rules and DNS Resolution

Resolver rules steer the DNS resolution Floci performs for containers wired to its embedded DNS
server, which is how cluster containers resolve (see
[Route 53](route53.md#private-hosted-zone-dns-resolution)). What each rule type does:

- **`FORWARD`** sends a matching query to the rule's `TargetIps` over UDP, each target on its own
  `Port` (default 53), in a random order with the next target tried when one does not answer, as in
  AWS. Only IPv4 targets are used, and a rule left with no usable target is ignored.
- **`SYSTEM`** carries no targets and hands the query back to Floci's own resolution, which is how
  AWS has it carve a subdomain out of a broader forwarding rule: a `FORWARD` rule for
  `corp.internal` plus a `SYSTEM` rule for `acme.corp.internal` forwards everything under
  `corp.internal` except that subtree.
- **`RECURSIVE`** means the same thing here. In AWS it is the autodefined `Internet Resolver` rule
  that resolves anything no other rule covers, which is what Floci resolving the name itself is.
- **`DELEGATE`** is stored and returned by the API but does not affect resolution.

**Matching** follows AWS: a rule matches a name that equals its `DomainName` or is a subdomain of it,
on label boundaries, and `.` matches everything. Where several rules match, the one with the most
labels in its domain name wins.

**Association, account and region** all have to line up. A rule does nothing in AWS until it is
associated with a VPC, and Route 53 Resolver is regional, so a rule created in one region governs
nothing in another. Floci reads all three from the query's source address: a cluster container's
address maps to the account that owns the cluster, the cluster's region, and its
`resourcesVpcConfig.vpcId`. Only that account's associations are consulted, and only rules from the
querying region among them. `AssociateResolverRule` stores whatever `VPCId` the caller names without
proving ownership of it, so scoping the lookup to the querying account's own partition is what stops
one account redirecting another account's cluster DNS by naming its VPC. The stores carry no region
in their keys, so a rule's region is read back from the ARN Floci minted for it. An address no
service claims, or a cluster with no resolvable VPC id, belongs to no VPC, so no rule applies and
resolution is unchanged; Floci logs a warning when it cannot determine a running cluster's container
addresses, because rules then silently do not reach it.

**Precedence over private hosted zones** matches AWS: when a private hosted zone and a resolver rule
both match a name, the rule wins and the query is forwarded instead of answered from the zone's
records. A name whose only match is the zone, or whose matching rule is not associated with the
querying VPC, still resolves from the zone.

**Names Floci owns are never forwarded.** The emulator's own suffixes (`localhost.floci.io`,
`localhost.localstack.cloud`, `floci.hostname`, `floci.dns.extra-suffixes`) and `ip-*.ec2.internal`
addresses resolve locally whatever the rules say, the way AWS autodefines system rules for its own
internal domains so a rule for `.` cannot break the platform.

**A rule whose targets are all unreachable fails that query with SERVFAIL** rather than falling back
to the upstream resolvers, which would answer with the wrong address for a name the rule placed
elsewhere. Every other name resolves as usual. This needs no switch of its own: it applies wherever
cluster DNS does, governed by `floci.services.eks.embedded-dns`.

## Query logging

A query logging configuration names where DNS query logs go (`DestinationArn`: an S3 bucket, a
CloudWatch Logs log group or a Firehose delivery stream), and each VPC whose queries it logs is
associated with it, one `AssociateResolverQueryLogConfig` call per VPC. What Floci keeps of AWS's
behavior:

- A configuration is `CREATED` and an association `ACTIVE` at once, the terminal statuses AWS
  reaches from `CREATING`; an association carries no `Error`, which the model leaves null unless
  the association `FAILED`.
- `CreateResolverQueryLogConfig` is idempotent on `CreatorRequestId` as the other creates are: a
  replay returns the configuration it created, and a replay with another `Name` or
  `DestinationArn` is `ResourceExistsException`.
- "Before you can delete a query logging configuration, you must first disassociate all VPCs from
  the configuration" (API reference): a configuration with associations is refused with
  `InvalidRequestException`, the error `DeleteResolverQueryLogConfig` models for a request it
  cannot run. Associating a VPC already associated with the configuration is
  `ResourceExistsException`.
- `AssociationCount` counts the configuration's VPCs. The two list calls take the filter names and
  `SortBy` values the model lists for them (the legacy upper-case form too), `Destination`
  (`S3`, `CloudWatchLogs`, `KinesisFirehose`) being read from the destination ARN's service; a
  name they do not list filters or sorts nothing. `ListResolverQueryLogConfigAssociations` models
  no `InvalidNextTokenException`, so a token it did not give is `InvalidParameterException`.

**No query is logged.** Floci stores the configurations and associations, but it writes nothing to
the destination: no log group stream, no S3 object, no Firehose
record. The destination is not checked to exist, nor the VPC id against EC2, as
`AssociateResolverRule` does not check it. The query logging policy calls
(`PutResolverQueryLogConfigPolicy`, `GetResolverQueryLogConfigPolicy`) share a configuration with
other accounts, which Floci does not model, and are not served.

## DNS Firewall rule groups

A rule group holds DNS Firewall rules, each matching a domain list with an action (`ALLOW`,
`BLOCK`, `ALERT`), and filters the queries of each VPC it is associated with. What Floci keeps of
AWS's behavior, from the Route 53 Resolver API reference and the DNS Firewall developer guide:

- A rule group is `COMPLETE` and an association `COMPLETE` at once, the status AWS reports "When the
  association is complete". `CreateFirewallRuleGroup`, `CreateFirewallRule` (within its group) and
  `AssociateFirewallRuleGroup` are idempotent on `CreatorRequestId`; none models a conflict error,
  so a replay returns what the first call created.
- A rule matches a custom domain list of the region or an AWS-managed one (`ResourceNotFoundException`
  otherwise). Refused with `ValidationException`, as the reference requires: a rule with no match
  source, a `BLOCK` rule without `BlockResponse` ("This setting is required if the rule action
  setting is BLOCK"), an `OVERRIDE` without `BlockOverrideDomain`, `BlockOverrideDnsType` and
  `BlockOverrideTtl`, a `Qtype` that is neither a listed type nor `TYPE1` to `TYPE65534`, and a
  priority another rule of the group has ("You must specify a unique priority for each rule in a
  rule group"). `FirewallDomainRedirectionAction` defaults to `INSPECT_REDIRECTION_DOMAIN`.
- A rule has no id: `UpdateFirewallRule` and `DeleteFirewallRule` name it by its rule group and
  domain list, with `DeleteFirewallRule`'s `Qtype` ("The DNS query type that the rule you are
  deleting evaluates"); so a second rule of a group with the same domain list and `Qtype` is
  refused with `ValidationException`. `ListFirewallRules` returns rules in the order DNS Firewall
  processes them, "starting from the lowest" priority. `RuleCount` counts a group's rules.
- An association's `Priority` is "between 100 and 9900" and unique among the rule groups
  associated with the VPC, else `ValidationException`. `MutationProtection` "disallows modification
  or removal of the association" and defaults to `DISABLED`: while it is `ENABLED`,
  `DisassociateFirewallRuleGroup`, an `UpdateFirewallRuleGroupAssociation` changing `Priority` or
  `Name`, and the deletion of its rule group are refused with `ConflictException` ("The requested
  state transition isn't valid"); turning protection off is allowed.
- "If you delete a rule group that's associated with a VPC, DNS Firewall removes the association"
  (developer guide): `DeleteFirewallRuleGroup` removes the group's associations and rules with it.
  A disassociation and a deletion answer `DELETING`.
- Rule groups and associations are tagged, read by `aws:ResourceTag`, and their tags go with them.
  The VPC id is not checked against EC2, as `AssociateResolverRule` does not check it.

**Filtering.** Floci's embedded DNS server filters the queries of the containers wired to it (see
[Resolver Rules and DNS Resolution](#resolver-rules-and-dns-resolution)) by the rule groups associated
with the querying container's VPC, as the DNS Firewall developer guide describes:

- The rule groups the querying account has associated with the VPC, in the querying region, are
  evaluated "in order of the priority that you set in the association, starting with the lowest
  numeric setting", and each group's rules "in order of priority". The first rule that matches ends the
  evaluation: `ALLOW` and `ALERT` let the query through to the resolution it would have had, and
  `BLOCK` answers it with the rule's `BlockResponse`: `NODATA` (`NOERROR` with no answer),
  `NXDOMAIN`, or `OVERRIDE` (one `CNAME` record to `BlockOverrideDomain`, with `BlockOverrideTtl`).
  A query no rule matches resolves "as normal".
- A domain matches that name alone; `*.example.com` matches the names under `example.com` but not
  `example.com` itself ("to add all of the example.com's subdomains, add `*.example.com`"); `*`
  matches every name. Case and the trailing period do not matter. A rule with a `Qtype` inspects only
  queries of that type.
- The firewall comes before everything else ("VPC Resolver passes the query to DNS Firewall for
  filtering"): before forwarding rules, private hosted zones and the names Floci owns, so a rule can
  block the emulator's own names too, as a walled garden blocks AWS's endpoints in AWS.
- The domains the answer redirects to, the targets of its `CNAME` and `DNAME` records in the
  answer's order, are inspected too: `INSPECT_REDIRECTION_DOMAIN`, a rule's default
  `FirewallDomainRedirectionAction`, "inspects all domains in the redirection chain", and
  `TRUST_REDIRECTION_DOMAIN` "inspects only the first domain in the redirection chain". Each domain is
  evaluated as the query's name was; a rule that blocks one answers the query with its block response,
  and a rule that trusts the redirection lets the rest of the chain through. The trust "only applies
  within a single DNS query transaction": the target queried on its own is filtered as any name.
- A rule, a domain list's contents or an association that changes applies to the next query.
- When the rules cannot be read, the query fails with `SERVFAIL`, the default failure mode ("VPC
  Resolver blocks any queries for which it doesn't receive a reply from DNS Firewall and sends a
  `SERVFAIL` DNS response").

What the developer guide does not settle, chosen here and not confirmed against AWS: a leading `*`
stands for one or more characters, so `*example.com` matches `badexample.com`; an `OVERRIDE` answer
holds the `CNAME` record alone, without resolving its target; a blocked `NODATA` or `NXDOMAIN`
answer carries no SOA record; the redirection chain of a query no rule matches is inspected; a domain
of the chain is evaluated with the query's type; and a `DNAME` record's target is a domain of the chain.

Not filtered: the redirection chain of an address answered from a private hosted zone, which Floci
answers with the addresses its `CNAME` records lead to rather than with the records. A rule
matching an AWS-managed domain list matches nothing, since the lists' contents are AWS's. `ALERT` and
`BLOCK` log nothing, as no query is logged (see [Query logging](#query-logging)).

Not served: the DNS Firewall Advanced rules (`DnsThreatProtection`, `FirewallRuleType`), which are
refused with `ValidationException`; the batch rule calls; the rule group policy calls
(`PutFirewallRuleGroupPolicy`, `GetFirewallRuleGroupPolicy`), which share a group with other
accounts; and changing or listing the per-VPC firewall configuration (`UpdateFirewallConfig`,
`ListFirewallConfigs`). Every rule group is `NOT_SHARED` and its associations carry no
`ManagedOwnerName` or `StatusMessage`.

## IAM enforcement

With IAM enforcement on, each action is checked on the resources the AWS Service Authorization
Reference lists for it, read from the request: a resolver rule by its `ResolverRuleId`, an endpoint
by its `ResolverEndpointId`, a firewall domain list by its `FirewallDomainListId`, a query logging
configuration by its `ResolverQueryLogConfigId`, a firewall rule group by its `FirewallRuleGroupId`
(the rule calls on it and on their domain list) and a rule group association by its
`FirewallRuleGroupAssociationId`, each as
`arn:aws:route53resolver:<region>:<account>:<type>/<id>`, the ARN this service mints, and a tag call
on its `ResourceArn`. The reference's DNSSEC configuration format takes a `ResourceId`, which the
request gives as the VPC's id, so `GetResolverDnssecConfig` and `UpdateResolverDnssecConfig` are
checked on `resolver-dnssec-config/<vpc-id>`. `AssociateResolverQueryLogConfig` and
`DisassociateResolverQueryLogConfig` are checked on the configuration their `ResolverQueryLogConfigId`
names, not on the VPC their `ResourceId` names. A managed domain list, which AWS owns, is checked on
the ARN this service gives it, the one `ListFirewallDomainLists` returns, not under the caller's
account. `CreateOutpostResolver` is checked on `outpost-resolver/*`, `CreateFirewallRuleGroup` on
`firewall-rule-group/*`. `AssociateFirewallRuleGroup` acts on the rule group association it makes,
whose id this service mints, so it is checked on `firewall-rule-group-association/*`, with its `Tags`
as `aws:RequestTag`; a grant on the rule group alone does not allow it. The list actions name no
resource and are checked on `*`.

## Limitations

- **All create/update operations complete synchronously.** Real AWS transitions a
  resolver endpoint through `CREATING`, a resolver rule through its own provisioning
  states, before reaching a terminal status. This emulator returns the terminal state
  (`OPERATIONAL` for endpoints, `COMPLETE` for rules and associations) immediately —
  matching the "validate-and-echo" convention used elsewhere in this codebase (see
  `ServiceCatalogService.copyProduct`, `CS-021`).
- **`UpdateResolverEndpoint` only applies `Name` and `ResolverEndpointType`.** Real AWS
  additionally allows updating `IpAddresses` (adding/removing resolver IPs); that is not
  modelled.
- **`CreateResolverRule`/`UpdateResolverRule` do not validate `ResolverEndpointId`
  against an existing endpoint.** Any non-blank string is accepted.
- **No region-scoping is enforced on the API surface.** The four
  stores go through `StorageFactory`, so every key is prefixed with the calling
  credential's account id and custom resources *are* isolated per account: one account
  cannot read, update or delete another's endpoints, rules, associations or domain
  lists. Neither region nor VPC is part of the key, though, so a custom resource created
  in one region is visible from every other, and `VPCId` on an association does not filter
  any API response. Both do decide which rules steer DNS resolution, as above: that path reads the
  region back from the rule's ARN and the account from the store partition. The AWS-managed
  domain lists are the deliberate exception: they
  are derived per region from the name list rather than stored, so they are region-scoped
  and visible to every caller, as they are in AWS.
- **Inbound endpoints stay metadata.** An inbound endpoint exists so something outside the VPC can
  query into it; Floci stores its direction and address count but binds no listener on its
  addresses, so nothing resolves through one.
- **A `FORWARD` rule's `ResolverEndpointId` is not used when forwarding.** AWS sends the query from
  the outbound endpoint's addresses inside the VPC; Floci forwards it from itself, since there is no
  separate VPC network path to send it over.
- **Cross-account rule sharing is not modelled.** AWS lets an account associate a rule shared with
  it through RAM; Floci reports every rule as `NOT_SHARED` and models no rule policy, so a rule and
  its associations always live in one account and resolution only ever consults that account's own.
- **Query logging and DNSSEC validation do not affect resolution.** Query logging configurations
  are served, but no query is logged (see [Query logging](#query-logging)). DNS Firewall rule groups
  filter queries (see [DNS Firewall rule groups](#dns-firewall-rule-groups)).
- **The DNS Firewall failure mode cannot be changed.** `UpdateFirewallConfig` and
  `ListFirewallConfigs` are not modelled, so `GetFirewallConfig` reports the default
  `DISABLED` for every VPC, and DNS Firewall fails closed, as that default does. Nothing is stored
  behind that configuration, which is why its id is derived from region plus VPC instead of allocated.

A domain list's domains are kept once each, whatever their case, with the trailing period AWS lists them
with (`example.com` is listed as `example.com.`). An AWS-managed list's domains cannot be read or changed,
as in AWS; such a list is not found by `UpdateFirewallDomains` and `ListFirewallDomains`, as by
`DeleteFirewallDomainList`. The limit of 1000 domains per `UpdateFirewallDomains` request is not modelled, nor
the quota of 250,000 domains in an `ImportFirewallDomains` file.

`ImportFirewallDomains` behaves as follows where the API reference does not say, unconfirmed against AWS:

- `DomainFileUrl` must be an `s3://bucket/key` URI; an `https://` URL or anything else is `ValidationException`.
- A file that cannot be read (no such bucket or key, a bucket in another Region) is `ValidationException`, and the
  list is left unchanged, rather than accepted and marked `COMPLETE_IMPORT_FAILED`.
- A line that is not a valid domain fails the whole import the same way; blank lines and the spaces around a
  domain are ignored.
- The request is answered `IMPORTING` and the list reads `COMPLETE` at once.
- The file is read without checking the caller's `s3:GetObject`: the Service Authorization Reference names no
  dependent action for `route53resolver:ImportFirewallDomains`.

Tags passed to `CreateResolverEndpoint`, `CreateResolverRule`, `CreateFirewallDomainList`,
`CreateResolverQueryLogConfig`, `CreateFirewallRuleGroup` and `AssociateFirewallRuleGroup`
are stored and read back through `ListTagsForResource`; they never appear on the resource
shapes, which model no `Tags` member. Tagging is keyed by the full ARN: an ARN naming another
account, region or partition is `ResourceNotFoundException` even when its id matches a local
resource. Rule associations carry no ARN and the AWS-managed firewall domain lists are not
stored, so neither is taggable here. A tag outside the modelled `Tag` shape (key 1-128
characters, value 0-256) is `InvalidTagException` on `TagResource`, and the create
operation's own parameter error on create. A request carrying more than the modelled 200
tags or tag keys is `InvalidParameterException` (`ValidationException` on
`CreateFirewallDomainList`). A per-resource total is not modelled, so none is enforced.
