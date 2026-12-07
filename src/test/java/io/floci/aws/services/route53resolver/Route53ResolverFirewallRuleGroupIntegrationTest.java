package io.floci.aws.services.route53resolver;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.route53resolver.Route53ResolverClient;
import software.amazon.awssdk.services.route53resolver.model.AccessDeniedException;
import software.amazon.awssdk.services.route53resolver.model.Action;
import software.amazon.awssdk.services.route53resolver.model.BlockOverrideDnsType;
import software.amazon.awssdk.services.route53resolver.model.BlockResponse;
import software.amazon.awssdk.services.route53resolver.model.ConflictException;
import software.amazon.awssdk.services.route53resolver.model.FirewallDomainRedirectionAction;
import software.amazon.awssdk.services.route53resolver.model.FirewallRule;
import software.amazon.awssdk.services.route53resolver.model.FirewallRuleGroup;
import software.amazon.awssdk.services.route53resolver.model.FirewallRuleGroupAssociation;
import software.amazon.awssdk.services.route53resolver.model.FirewallRuleGroupAssociationStatus;
import software.amazon.awssdk.services.route53resolver.model.FirewallRuleGroupMetadata;
import software.amazon.awssdk.services.route53resolver.model.FirewallRuleGroupStatus;
import software.amazon.awssdk.services.route53resolver.model.ListFirewallRuleGroupsResponse;
import software.amazon.awssdk.services.route53resolver.model.ListFirewallRulesResponse;
import software.amazon.awssdk.services.route53resolver.model.MutationProtectionStatus;
import software.amazon.awssdk.services.route53resolver.model.ResourceNotFoundException;
import software.amazon.awssdk.services.route53resolver.model.ShareStatus;
import software.amazon.awssdk.services.route53resolver.model.Tag;
import software.amazon.awssdk.services.route53resolver.model.ValidationException;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Route 53 Resolver DNS Firewall rule groups, their rules and their VPC associations, from the AWS SDK's side,
 * with IAM enforcement on.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class Route53ResolverFirewallRuleGroupIntegrationTest {

    private static final String REGION = "eu-west-1";
    private static final String VPC = "vpc-0a1b2c3d4e5f60001";

    @TestHTTPResource("/")
    static URI baseUri;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    private final String account = "6637" + String.format("%08d", (int) (Math.random() * 100_000_000));
    private final String suffix = UUID.randomUUID().toString().substring(0, 8);
    private final List<String> groups = new ArrayList<>();
    private final List<String> lists = new ArrayList<>();
    private Route53ResolverClient resolver;

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @BeforeEach
    void openClient() {
        resolver = AwsTestClients.create(Route53ResolverClient.builder(), account, Region.of(REGION), baseUri);
    }

    @AfterEach
    void cleanUp() {
        try {
            for (FirewallRuleGroupAssociation association : resolver.listFirewallRuleGroupAssociations(r -> { })
                    .firewallRuleGroupAssociations()) {
                if (association.mutationProtection() == MutationProtectionStatus.ENABLED) {
                    resolver.updateFirewallRuleGroupAssociation(r -> r.firewallRuleGroupAssociationId(
                            association.id()).mutationProtection(MutationProtectionStatus.DISABLED));
                }
                resolver.disassociateFirewallRuleGroup(r -> r.firewallRuleGroupAssociationId(association.id()));
            }
            for (String id : groups) {
                try {
                    resolver.deleteFirewallRuleGroup(r -> r.firewallRuleGroupId(id));
                } catch (ResourceNotFoundException alreadyGone) {
                    // A test that deleted its rule group has nothing left to remove.
                }
            }
            for (String id : lists) {
                resolver.deleteFirewallDomainList(r -> r.firewallDomainListId(id));
            }
        } finally {
            resolver.close();
        }
    }

    @Test
    void aRuleGroupIsCreatedReadListedAndDeleted() {
        FirewallRuleGroup created = group("frg-" + suffix, "req-" + suffix);
        assertThat(created.id(), matchesPattern("rslvr-frg-[0-9a-f]{16}"));
        assertThat(created.arn(), equalTo("arn:aws:route53resolver:" + REGION + ":" + account
                + ":firewall-rule-group/" + created.id()));
        assertThat(created.name(), equalTo("frg-" + suffix));
        assertThat(created.ruleCount(), equalTo(0));
        assertThat(created.status(), equalTo(FirewallRuleGroupStatus.COMPLETE));
        assertThat(created.ownerId(), equalTo(account));
        assertThat(created.creatorRequestId(), equalTo("req-" + suffix));
        assertThat(created.shareStatus(), equalTo(ShareStatus.NOT_SHARED));
        assertThat(created.creationTime(), matchesPattern("\\d{4}-\\d{2}-\\d{2}T.*Z"));
        assertThat(created.modificationTime(), matchesPattern("\\d{4}-\\d{2}-\\d{2}T.*Z"));

        assertThat(resolver.getFirewallRuleGroup(r -> r.firewallRuleGroupId(created.id())).firewallRuleGroup(),
                equalTo(created));
        assertThat(group("frg-" + suffix, "req-" + suffix).id(), equalTo(created.id()));
        assertThat(resolver.listFirewallRuleGroups(r -> { }).firewallRuleGroups(), contains(
                FirewallRuleGroupMetadata.builder().id(created.id()).arn(created.arn()).name(created.name())
                        .ownerId(account).creatorRequestId("req-" + suffix).shareStatus(ShareStatus.NOT_SHARED)
                        .build()));

        FirewallRuleGroup deleted = resolver.deleteFirewallRuleGroup(r -> r.firewallRuleGroupId(created.id()))
                .firewallRuleGroup();
        assertThat(deleted.id(), equalTo(created.id()));
        assertThat(deleted.status(), equalTo(FirewallRuleGroupStatus.DELETING));
        assertThrows(ResourceNotFoundException.class,
                () -> resolver.getFirewallRuleGroup(r -> r.firewallRuleGroupId(created.id())));
        assertThrows(ResourceNotFoundException.class,
                () -> resolver.deleteFirewallRuleGroup(r -> r.firewallRuleGroupId(created.id())));
        assertThat(resolver.listFirewallRuleGroups(r -> { }).firewallRuleGroups(), empty());
    }

    @Test
    void ruleGroupsArePagedAndNamedAsTheModelAllows() {
        FirewallRuleGroup first = group("a-" + suffix, "a-" + suffix);
        FirewallRuleGroup second = group("b-" + suffix, "b-" + suffix);
        ListFirewallRuleGroupsResponse page = resolver.listFirewallRuleGroups(r -> r.maxResults(1));
        assertThat(page.firewallRuleGroups().size(), equalTo(1));
        ListFirewallRuleGroupsResponse next = resolver.listFirewallRuleGroups(
                r -> r.maxResults(1).nextToken(page.nextToken()));
        assertThat(List.of(page.firewallRuleGroups().getFirst().id(), next.firewallRuleGroups().getFirst().id())
                .stream().sorted().toList(), equalTo(List.of(first.id(), second.id()).stream().sorted().toList()));
        assertThat(next.nextToken(), nullValue());

        assertThrows(ValidationException.class, () -> resolver.listFirewallRuleGroups(r -> r.nextToken("bogus")));
        assertThrows(ValidationException.class, () -> group("12345", "digits-" + suffix));
        assertThrows(ValidationException.class, () -> group("not/valid", "slash-" + suffix));
    }

    @Test
    void rulesAreCreatedOnADomainListListedByPriorityUpdatedAndDeleted() {
        FirewallRuleGroup created = group("frg-" + suffix, "req-" + suffix);
        String blocklist = domainList("block-" + suffix);
        String allowlist = domainList("allow-" + suffix);

        FirewallRule block = resolver.createFirewallRule(r -> r.firewallRuleGroupId(created.id())
                .firewallDomainListId(blocklist).priority(200).action(Action.BLOCK)
                .blockResponse(BlockResponse.NXDOMAIN).name("block-" + suffix).creatorRequestId("block-" + suffix))
                .firewallRule();
        assertThat(block.firewallRuleGroupId(), equalTo(created.id()));
        assertThat(block.firewallDomainListId(), equalTo(blocklist));
        assertThat(block.priority(), equalTo(200));
        assertThat(block.action(), equalTo(Action.BLOCK));
        assertThat(block.blockResponse(), equalTo(BlockResponse.NXDOMAIN));
        assertThat(block.name(), equalTo("block-" + suffix));
        assertThat(block.creatorRequestId(), equalTo("block-" + suffix));
        assertThat(block.firewallDomainRedirectionAction(),
                equalTo(FirewallDomainRedirectionAction.INSPECT_REDIRECTION_DOMAIN));
        assertThat(block.creationTime(), matchesPattern("\\d{4}-\\d{2}-\\d{2}T.*Z"));

        FirewallRule allow = resolver.createFirewallRule(r -> r.firewallRuleGroupId(created.id())
                .firewallDomainListId(allowlist).priority(100).action(Action.ALLOW).name("allow-" + suffix)
                .creatorRequestId("allow-" + suffix)).firewallRule();
        assertThat(resolver.getFirewallRuleGroup(r -> r.firewallRuleGroupId(created.id())).firewallRuleGroup()
                .ruleCount(), equalTo(2));

        ListFirewallRulesResponse listed = resolver.listFirewallRules(r -> r.firewallRuleGroupId(created.id()));
        assertThat(listed.firewallRules(), contains(allow, block));
        assertThat(resolver.listFirewallRules(r -> r.firewallRuleGroupId(created.id()).action(Action.BLOCK))
                .firewallRules(), contains(block));
        assertThat(resolver.listFirewallRules(r -> r.firewallRuleGroupId(created.id()).priority(100))
                .firewallRules(), contains(allow));

        FirewallRule alert = resolver.updateFirewallRule(r -> r.firewallRuleGroupId(created.id())
                .firewallDomainListId(blocklist).action(Action.ALERT)).firewallRule();
        assertThat(alert.action(), equalTo(Action.ALERT));
        assertThat(alert.priority(), equalTo(200));
        assertThat(alert.name(), equalTo("block-" + suffix));
        assertThat(resolver.listFirewallRules(r -> r.firewallRuleGroupId(created.id()).action(Action.ALERT))
                .firewallRules(), contains(alert));

        FirewallRule removed = resolver.deleteFirewallRule(r -> r.firewallRuleGroupId(created.id())
                .firewallDomainListId(blocklist)).firewallRule();
        assertThat(removed.firewallDomainListId(), equalTo(blocklist));
        assertThat(resolver.listFirewallRules(r -> r.firewallRuleGroupId(created.id())).firewallRules(),
                contains(allow));
        assertThat(resolver.getFirewallRuleGroup(r -> r.firewallRuleGroupId(created.id())).firewallRuleGroup()
                .ruleCount(), equalTo(1));
        assertThrows(ResourceNotFoundException.class, () -> resolver.deleteFirewallRule(
                r -> r.firewallRuleGroupId(created.id()).firewallDomainListId(blocklist)));
        assertThrows(ResourceNotFoundException.class, () -> resolver.updateFirewallRule(
                r -> r.firewallRuleGroupId(created.id()).firewallDomainListId(blocklist).priority(300)));
    }

    @Test
    void aRuleIsRefusedWhatTheReferenceRequires() {
        FirewallRuleGroup created = group("frg-" + suffix, "req-" + suffix);
        String list = domainList("list-" + suffix);
        String managed = resolver.listFirewallDomainLists(r -> { }).firewallDomainLists().stream()
                .filter(l -> "AWSManagedDomainsMalwareDomainList".equals(l.name())).findFirst().orElseThrow().id();

        assertThrows(ResourceNotFoundException.class, () -> resolver.createFirewallRule(
                r -> r.firewallRuleGroupId("rslvr-frg-0000000000000000").firewallDomainListId(list).priority(100)
                        .action(Action.ALERT).name("r").creatorRequestId("missing-group-" + suffix)));
        assertThrows(ResourceNotFoundException.class, () -> resolver.createFirewallRule(
                r -> r.firewallRuleGroupId(created.id()).firewallDomainListId("rslvr-fdl-0000000000000")
                        .priority(100).action(Action.ALERT).name("r").creatorRequestId("missing-list-" + suffix)));
        ValidationException noBlockResponse = assertThrows(ValidationException.class,
                () -> resolver.createFirewallRule(r -> r.firewallRuleGroupId(created.id()).firewallDomainListId(list)
                        .priority(100).action(Action.BLOCK).name("r").creatorRequestId("block-" + suffix)));
        assertThat(noBlockResponse.getMessage(), containsString("BlockResponse"));
        assertThrows(ValidationException.class, () -> resolver.createFirewallRule(
                r -> r.firewallRuleGroupId(created.id()).firewallDomainListId(list).priority(100)
                        .action(Action.BLOCK).blockResponse(BlockResponse.OVERRIDE).name("r")
                        .creatorRequestId("override-" + suffix)));
        assertThrows(ValidationException.class, () -> resolver.createFirewallRule(
                r -> r.firewallRuleGroupId(created.id()).priority(100).action(Action.ALERT).name("r")
                        .creatorRequestId("no-source-" + suffix)));
        assertThrows(ValidationException.class, () -> resolver.createFirewallRule(
                r -> r.firewallRuleGroupId(created.id()).firewallDomainListId(list).priority(100)
                        .action(Action.ALERT).qtype("TYPE0").name("r").creatorRequestId("qtype-" + suffix)));

        FirewallRule override = resolver.createFirewallRule(r -> r.firewallRuleGroupId(created.id())
                .firewallDomainListId(managed).priority(100).action(Action.BLOCK).blockResponse(BlockResponse.OVERRIDE)
                .blockOverrideDomain("blocked.example.com").blockOverrideDnsType(BlockOverrideDnsType.CNAME)
                .blockOverrideTtl(60).qtype("TYPE28").name("managed-" + suffix).creatorRequestId("managed-" + suffix))
                .firewallRule();
        assertThat(override.blockOverrideDomain(), equalTo("blocked.example.com"));
        assertThat(override.blockOverrideDnsType(), equalTo(BlockOverrideDnsType.CNAME));
        assertThat(override.blockOverrideTtl(), equalTo(60));
        assertThat(override.qtype(), equalTo("TYPE28"));
        ValidationException samePriority = assertThrows(ValidationException.class,
                () -> resolver.createFirewallRule(r -> r.firewallRuleGroupId(created.id()).firewallDomainListId(list)
                        .priority(100).action(Action.ALERT).name("r").creatorRequestId("same-" + suffix)));
        assertThat(samePriority.getMessage(), containsString("priority"));
        assertThat(resolver.createFirewallRule(r -> r.firewallRuleGroupId(created.id()).firewallDomainListId(managed)
                .priority(100).action(Action.BLOCK).blockResponse(BlockResponse.OVERRIDE)
                .blockOverrideDomain("blocked.example.com").blockOverrideDnsType(BlockOverrideDnsType.CNAME)
                .blockOverrideTtl(60).qtype("TYPE28").name("managed-" + suffix).creatorRequestId("managed-" + suffix))
                .firewallRule(), equalTo(override));
    }

    @Test
    void anAssociationIsMadeUpdatedAndRemovedUnlessItIsProtected() {
        FirewallRuleGroup created = group("frg-" + suffix, "req-" + suffix);
        FirewallRuleGroupAssociation association = resolver.associateFirewallRuleGroup(r -> r
                .firewallRuleGroupId(created.id()).vpcId(VPC).priority(101).name("assoc-" + suffix)
                .creatorRequestId("assoc-" + suffix).tags(Tag.builder().key("team").value("dns").build()))
                .firewallRuleGroupAssociation();
        assertThat(association.id(), matchesPattern("rslvr-frgassoc-[0-9a-f]{16}"));
        assertThat(association.arn(), equalTo("arn:aws:route53resolver:" + REGION + ":" + account
                + ":firewall-rule-group-association/" + association.id()));
        assertThat(association.firewallRuleGroupId(), equalTo(created.id()));
        assertThat(association.vpcId(), equalTo(VPC));
        assertThat(association.priority(), equalTo(101));
        assertThat(association.name(), equalTo("assoc-" + suffix));
        assertThat(association.mutationProtection(), equalTo(MutationProtectionStatus.DISABLED));
        assertThat(association.status(), equalTo(FirewallRuleGroupAssociationStatus.COMPLETE));
        assertThat(association.creatorRequestId(), equalTo("assoc-" + suffix));
        assertThat(resolver.getFirewallRuleGroupAssociation(r -> r.firewallRuleGroupAssociationId(
                association.id())).firewallRuleGroupAssociation(), equalTo(association));
        assertThat(resolver.listTagsForResource(r -> r.resourceArn(association.arn())).tags(),
                contains(Tag.builder().key("team").value("dns").build()));
        assertThat(resolver.listFirewallRuleGroupAssociations(r -> r.vpcId(VPC)).firewallRuleGroupAssociations(),
                contains(association));
        assertThat(resolver.listFirewallRuleGroupAssociations(r -> r.vpcId("vpc-other"))
                .firewallRuleGroupAssociations(), empty());

        FirewallRuleGroup other = group("other-" + suffix, "other-" + suffix);
        assertThrows(ValidationException.class, () -> resolver.associateFirewallRuleGroup(r -> r
                .firewallRuleGroupId(other.id()).vpcId(VPC).priority(101).name("same-" + suffix)
                .creatorRequestId("same-" + suffix)));
        assertThrows(ValidationException.class, () -> resolver.associateFirewallRuleGroup(r -> r
                .firewallRuleGroupId(other.id()).vpcId(VPC).priority(99).name("low-" + suffix)
                .creatorRequestId("low-" + suffix)));
        assertThrows(ResourceNotFoundException.class, () -> resolver.associateFirewallRuleGroup(r -> r
                .firewallRuleGroupId("rslvr-frg-0000000000000000").vpcId(VPC).priority(300).name("none")
                .creatorRequestId("none-" + suffix)));

        FirewallRuleGroupAssociation protectedOne = resolver.updateFirewallRuleGroupAssociation(r -> r
                .firewallRuleGroupAssociationId(association.id()).priority(150)
                .mutationProtection(MutationProtectionStatus.ENABLED)).firewallRuleGroupAssociation();
        assertThat(protectedOne.priority(), equalTo(150));
        assertThat(protectedOne.mutationProtection(), equalTo(MutationProtectionStatus.ENABLED));
        assertThrows(ConflictException.class, () -> resolver.disassociateFirewallRuleGroup(
                r -> r.firewallRuleGroupAssociationId(association.id())));
        assertThrows(ConflictException.class, () -> resolver.updateFirewallRuleGroupAssociation(
                r -> r.firewallRuleGroupAssociationId(association.id()).priority(200)));
        assertThrows(ConflictException.class,
                () -> resolver.deleteFirewallRuleGroup(r -> r.firewallRuleGroupId(created.id())));

        resolver.updateFirewallRuleGroupAssociation(r -> r.firewallRuleGroupAssociationId(association.id())
                .mutationProtection(MutationProtectionStatus.DISABLED));
        FirewallRuleGroupAssociation removed = resolver.disassociateFirewallRuleGroup(
                r -> r.firewallRuleGroupAssociationId(association.id())).firewallRuleGroupAssociation();
        assertThat(removed.id(), equalTo(association.id()));
        assertThat(removed.status(), equalTo(FirewallRuleGroupAssociationStatus.DELETING));
        assertThrows(ResourceNotFoundException.class, () -> resolver.getFirewallRuleGroupAssociation(
                r -> r.firewallRuleGroupAssociationId(association.id())));
        assertThrows(ResourceNotFoundException.class,
                () -> resolver.listTagsForResource(r -> r.resourceArn(association.arn())));
    }

    @Test
    void deletingAnAssociatedRuleGroupRemovesItsAssociations() {
        FirewallRuleGroup created = group("frg-" + suffix, "req-" + suffix);
        String association = resolver.associateFirewallRuleGroup(r -> r.firewallRuleGroupId(created.id())
                .vpcId(VPC).priority(101).name("assoc-" + suffix).creatorRequestId("assoc-" + suffix))
                .firewallRuleGroupAssociation().id();
        resolver.deleteFirewallRuleGroup(r -> r.firewallRuleGroupId(created.id()));
        assertThrows(ResourceNotFoundException.class, () -> resolver.getFirewallRuleGroupAssociation(
                r -> r.firewallRuleGroupAssociationId(association)));
        assertThat(resolver.listFirewallRuleGroupAssociations(r -> { }).firewallRuleGroupAssociations(), empty());
    }

    @Test
    void aRuleGroupKeepsItsTagsUntilItIsDeleted() {
        FirewallRuleGroup created = resolver.createFirewallRuleGroup(r -> r.name("frg-" + suffix)
                .creatorRequestId("req-" + suffix).tags(Tag.builder().key("team").value("dns").build()))
                .firewallRuleGroup();
        groups.add(created.id());
        assertThat(resolver.listTagsForResource(r -> r.resourceArn(created.arn())).tags(),
                contains(Tag.builder().key("team").value("dns").build()));
        resolver.untagResource(r -> r.resourceArn(created.arn()).tagKeys("team"));
        assertThat(resolver.listTagsForResource(r -> r.resourceArn(created.arn())).tags(), empty());
        resolver.deleteFirewallRuleGroup(r -> r.firewallRuleGroupId(created.id()));
        assertThrows(ResourceNotFoundException.class,
                () -> resolver.listTagsForResource(r -> r.resourceArn(created.arn())));
    }

    @Test
    void iamChecksEachCallOnTheRuleGroupOrAssociationItNames() {
        FirewallRuleGroup allowed = group("allowed-" + suffix, "allowed-" + suffix);
        FirewallRuleGroup other = group("other-" + suffix, "other-" + suffix);
        FirewallRuleGroupAssociation association = resolver.associateFirewallRuleGroup(r -> r
                .firewallRuleGroupId(allowed.id()).vpcId(VPC).priority(101).name("assoc-" + suffix)
                .creatorRequestId("assoc-" + suffix)).firewallRuleGroupAssociation();
        String user = "frg-user-" + suffix;
        EnforcementFixtures.UserCredentials key = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);
        EnforcementFixtures.putUserPolicy(baseUri.getPort(), auth(account, "iam"), user, "dns-firewall",
                "{\"Version\":\"2012-10-17\",\"Statement\":["
                        + EnforcementFixtures.statement("Allow", "route53resolver:GetFirewallRuleGroup", allowed.arn())
                        + "," + EnforcementFixtures.statement("Allow",
                                "route53resolver:GetFirewallRuleGroupAssociation", association.arn()) + "]}");

        try (Route53ResolverClient asUser = AwsTestClients.create(Route53ResolverClient.builder(),
                key.accessKeyId(), key.secretAccessKey(), Region.of(REGION), baseUri)) {
            assertThat(asUser.getFirewallRuleGroup(r -> r.firewallRuleGroupId(allowed.id())).firewallRuleGroup().id(),
                    equalTo(allowed.id()));
            AccessDeniedException denied = assertThrows(AccessDeniedException.class,
                    () -> asUser.getFirewallRuleGroup(r -> r.firewallRuleGroupId(other.id())));
            assertThat(denied.getMessage(), containsString("route53resolver:GetFirewallRuleGroup"));
            assertThat(asUser.getFirewallRuleGroupAssociation(r -> r.firewallRuleGroupAssociationId(
                    association.id())).firewallRuleGroupAssociation().id(), equalTo(association.id()));
            AccessDeniedException disassociate = assertThrows(AccessDeniedException.class,
                    () -> asUser.disassociateFirewallRuleGroup(r -> r.firewallRuleGroupAssociationId(
                            association.id())));
            assertThat(disassociate.getMessage(), containsString("route53resolver:DisassociateFirewallRuleGroup"));
            assertThrows(AccessDeniedException.class,
                    () -> asUser.deleteFirewallRuleGroup(r -> r.firewallRuleGroupId(allowed.id())));
        }
    }

    private FirewallRuleGroup group(String name, String creatorRequestId) {
        FirewallRuleGroup group = resolver.createFirewallRuleGroup(r -> r.name(name)
                .creatorRequestId(creatorRequestId)).firewallRuleGroup();
        if (!groups.contains(group.id())) {
            groups.add(group.id());
        }
        return group;
    }

    private String domainList(String name) {
        String id = resolver.createFirewallDomainList(r -> r.name(name).creatorRequestId(name))
                .firewallDomainList().id();
        lists.add(id);
        return id;
    }
}
