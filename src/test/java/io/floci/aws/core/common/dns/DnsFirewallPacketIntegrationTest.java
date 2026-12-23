package io.floci.aws.core.common.dns;

import io.floci.aws.services.route53resolver.Route53ResolverDnsFirewallRules;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.PartitionCleanup;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.datagram.DatagramSocket;
import io.vertx.core.datagram.DatagramSocketOptions;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.route53resolver.Route53ResolverClient;
import software.amazon.awssdk.services.route53resolver.model.Action;
import software.amazon.awssdk.services.route53resolver.model.BlockOverrideDnsType;
import software.amazon.awssdk.services.route53resolver.model.BlockResponse;
import software.amazon.awssdk.services.route53resolver.model.CreateFirewallRuleRequest;
import software.amazon.awssdk.services.route53resolver.model.FirewallDomainUpdateOperation;

import java.net.URI;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * DNS Firewall from the caller's side: rule groups, rules, domain lists and VPC associations made through the
 * Route 53 Resolver API, and DNS queries sent over UDP to the embedded DNS server from a container of the VPC.
 *
 * @see <a href="https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-overview.html">How Resolver DNS Firewall works</a>
 * @see <a href="https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-rule-actions.html">Rule actions in DNS Firewall</a>
 */
@QuarkusTest
class DnsFirewallPacketIntegrationTest {

    private static final String LISTENER = "127.0.0.1";
    private static final String REGION = "us-east-1";
    private static final String VPC = "vpc-0f1e2d3c4b5a60001";
    private static final String OTHER_VPC = "vpc-0f1e2d3c4b5a60002";
    private static final String ADDRESS = "10.0.0.5";
    private static final int A = 1;
    private static final int MX = 15;

    @TestHTTPResource("/")
    static URI baseUri;

    @Inject
    Vertx vertx;

    @Inject
    Route53ResolverDnsFirewallRules firewallRules;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    private final String account = "6638" + String.format("%08d", (int) (Math.random() * 100_000_000));
    private Route53ResolverClient resolver;

    @BeforeEach
    void openClient() {
        resolver = AwsTestClients.create(Route53ResolverClient.builder(), account, Region.of(REGION), baseUri);
    }

    @AfterEach
    void closeClient() {
        resolver.close();
    }

    @Test
    void aBlockingRuleAnswersNxDomainAndLeavesOtherNamesAlone() throws Exception {
        String group = ruleGroup();
        rule(group, domainList("blocked.example"), 1, Action.BLOCK, r -> r.blockResponse(BlockResponse.NXDOMAIN));
        associate(group, VPC, 101);

        byte[] blocked = query(VPC, "blocked.example", A);
        assertEquals(3, DnsTestQuery.rcode(blocked));
        assertEquals(0, answerCount(blocked));
        assertResolved(query(VPC, "allowed.example", A));
    }

    @Test
    void aNoDataBlockAnswersWithoutRecords() throws Exception {
        String group = ruleGroup();
        rule(group, domainList("blocked.example"), 1, Action.BLOCK, r -> r.blockResponse(BlockResponse.NODATA));
        associate(group, VPC, 101);

        byte[] blocked = query(VPC, "blocked.example", A);
        assertEquals(0, DnsTestQuery.rcode(blocked));
        assertEquals(0, answerCount(blocked));
    }

    @Test
    void anOverrideBlockAnswersTheCustomCnameWithItsTtl() throws Exception {
        String group = ruleGroup();
        rule(group, domainList("blocked.example"), 1, Action.BLOCK, r -> r.blockResponse(BlockResponse.OVERRIDE)
                .blockOverrideDomain("sinkhole.example.").blockOverrideDnsType(BlockOverrideDnsType.CNAME)
                .blockOverrideTtl(300));
        associate(group, VPC, 101);

        byte[] request = DnsTestQuery.query("blocked.example", A, 0x1357);
        byte[] blocked = query(VPC, request);
        assertEquals(0, DnsTestQuery.rcode(blocked));
        assertEquals(1, answerCount(blocked));
        ByteBuffer answer = ByteBuffer.wrap(blocked, request.length, blocked.length - request.length);
        answer.getShort();
        assertEquals(5, answer.getShort(), "a CNAME record");
        answer.getShort();
        assertEquals(300, answer.getInt(), "the rule's BlockOverrideTtl");
        byte[] target = new byte[answer.getShort()];
        answer.get(target);
        assertArrayEquals(DnsRecord.encodeName("sinkhole.example"), target);
    }

    @Test
    void aWalledGardenAllowsItsDomainsAndBlocksEveryOtherNameFlocisOwnIncluded() throws Exception {
        String group = ruleGroup();
        rule(group, domainList("allowed.example", "*.allowed.example"), 1, Action.ALLOW, r -> { });
        rule(group, domainList("*"), 2, Action.BLOCK, r -> r.blockResponse(BlockResponse.NODATA));

        assertResolvedAt(query(VPC, "localhost.floci.io", A), LISTENER);
        associate(group, VPC, 101);

        assertResolved(query(VPC, "allowed.example", A));
        assertResolved(query(VPC, "www.allowed.example", A));
        assertEquals(0, answerCount(query(VPC, "other.example", A)));
        assertEquals(0, answerCount(query(VPC, "localhost.floci.io", A)));
    }

    @Test
    void anAlertingRuleLetsTheQueryThroughAndEndsTheEvaluation() throws Exception {
        String group = ruleGroup();
        String list = domainList("blocked.example");
        rule(group, list, 1, Action.ALERT, r -> r.qtype("A"));
        rule(group, list, 2, Action.BLOCK, r -> r.blockResponse(BlockResponse.NXDOMAIN));
        associate(group, VPC, 101);

        assertResolved(query(VPC, "blocked.example", A));
    }

    @Test
    void ruleGroupsAreEvaluatedByTheirAssociationsPriority() throws Exception {
        String allowing = ruleGroup();
        rule(allowing, domainList("blocked.example"), 1, Action.ALLOW, r -> { });
        String blocking = ruleGroup();
        rule(blocking, domainList("blocked.example"), 1, Action.BLOCK, r -> r.blockResponse(BlockResponse.NXDOMAIN));
        String allowingAssociation = associate(allowing, VPC, 101);
        associate(blocking, VPC, 200);

        assertResolved(query(VPC, "blocked.example", A));

        resolver.updateFirewallRuleGroupAssociation(r -> r.firewallRuleGroupAssociationId(allowingAssociation)
                .priority(300));
        assertEquals(3, DnsTestQuery.rcode(query(VPC, "blocked.example", A)));
    }

    @Test
    void aRuleWithAQueryTypeInspectsOnlyQueriesOfThatType() throws Exception {
        String group = ruleGroup();
        rule(group, domainList("blocked.example"), 1, Action.BLOCK,
                r -> r.blockResponse(BlockResponse.NXDOMAIN).qtype("MX"));
        associate(group, VPC, 101);

        assertResolved(query(VPC, "blocked.example", A));
        assertEquals(3, DnsTestQuery.rcode(query(VPC, "blocked.example", MX)));
    }

    @Test
    void onlyTheAssociatedVpcIsFilteredUntilItIsDisassociated() throws Exception {
        String group = ruleGroup();
        rule(group, domainList("blocked.example"), 1, Action.BLOCK, r -> r.blockResponse(BlockResponse.NXDOMAIN));
        String association = associate(group, VPC, 101);

        assertEquals(3, DnsTestQuery.rcode(query(VPC, "blocked.example", A)));
        assertResolved(query(OTHER_VPC, "blocked.example", A));
        assertResolved(query(new DnsClientVpcSource.ClientVpc("111122223333", REGION, VPC), "blocked.example"));
        assertResolved(query(new DnsClientVpcSource.ClientVpc(account, "us-west-2", VPC), "blocked.example"));

        resolver.disassociateFirewallRuleGroup(r -> r.firewallRuleGroupAssociationId(association));
        assertResolved(query(VPC, "blocked.example", A));
    }

    @Test
    void aDomainRemovedFromItsListIsNoLongerBlocked() throws Exception {
        String group = ruleGroup();
        String list = domainList("blocked.example", "other.example");
        rule(group, list, 1, Action.BLOCK, r -> r.blockResponse(BlockResponse.NXDOMAIN));
        associate(group, VPC, 101);
        assertEquals(3, DnsTestQuery.rcode(query(VPC, "blocked.example", A)));

        resolver.updateFirewallDomains(r -> r.firewallDomainListId(list)
                .operation(FirewallDomainUpdateOperation.REMOVE).domains("blocked.example"));

        assertResolved(query(VPC, "blocked.example", A));
        assertEquals(3, DnsTestQuery.rcode(query(VPC, "other.example", A)));
    }

    @Test
    void aRuleSourceThatFailsFailsTheQueryClosed() throws Exception {
        DnsFirewallRuleSource failing = (accountId, region, vpcId) -> {
            throw new IllegalStateException("storage unavailable");
        };

        byte[] response = query(server(new DnsClientVpcSource.ClientVpc(account, REGION, VPC), failing),
                DnsTestQuery.query("allowed.example", A, 0x1357));

        assertEquals(2, DnsTestQuery.rcode(response), "SERVFAIL");
    }

    private String domainList(String... domains) {
        String id = resolver.createFirewallDomainList(r -> r.creatorRequestId(UUID.randomUUID().toString())
                .name("fdl-" + UUID.randomUUID().toString().substring(0, 8))).firewallDomainList().id();
        cleanup.register(() -> resolver.deleteFirewallDomainList(r -> r.firewallDomainListId(id)));
        resolver.updateFirewallDomains(r -> r.firewallDomainListId(id).operation(FirewallDomainUpdateOperation.ADD)
                .domains(domains));
        return id;
    }

    private String ruleGroup() {
        String id = resolver.createFirewallRuleGroup(r -> r.creatorRequestId(UUID.randomUUID().toString())
                .name("frg-" + UUID.randomUUID().toString().substring(0, 8))).firewallRuleGroup().id();
        cleanup.register(() -> resolver.deleteFirewallRuleGroup(r -> r.firewallRuleGroupId(id)));
        return id;
    }

    private void rule(String group, String list, int priority, Action action,
                      Consumer<CreateFirewallRuleRequest.Builder> settings) {
        resolver.createFirewallRule(r -> {
            r.creatorRequestId(UUID.randomUUID().toString()).firewallRuleGroupId(group).firewallDomainListId(list)
                    .name("rule-" + priority).priority(priority).action(action);
            settings.accept(r);
        });
    }

    private String associate(String group, String vpc, int priority) {
        String id = resolver.associateFirewallRuleGroup(r -> r.creatorRequestId(UUID.randomUUID().toString())
                .firewallRuleGroupId(group).vpcId(vpc).priority(priority).name("assoc-" + priority))
                .firewallRuleGroupAssociation().id();
        cleanup.register(() -> resolver.disassociateFirewallRuleGroup(r -> r.firewallRuleGroupAssociationId(id)));
        return id;
    }

    private byte[] query(String vpc, String name, int type) throws Exception {
        return query(vpc, DnsTestQuery.query(name, type, 0x1357));
    }

    private byte[] query(String vpc, byte[] request) throws Exception {
        return query(server(new DnsClientVpcSource.ClientVpc(account, REGION, vpc), firewallRules), request);
    }

    private byte[] query(DnsClientVpcSource.ClientVpc origin, String name) throws Exception {
        return query(server(origin, firewallRules), DnsTestQuery.query(name, A, 0x1357));
    }

    /** The DNS server a container of {@code origin}'s VPC queries; it holds a record for every name under example. */
    private static EmbeddedDnsServer server(DnsClientVpcSource.ClientVpc origin, DnsFirewallRuleSource rules) {
        DnsRecordSource records = name -> name.endsWith(".example")
                ? Optional.of(DnsAnswer.records(List.of(ADDRESS), 60)) : Optional.empty();
        return new EmbeddedDnsServer(List.of(), List.of(records), List.of(),
                List.of(clientAddress -> Optional.of(origin)), List.of(rules));
    }

    private byte[] query(EmbeddedDnsServer dns, byte[] request) throws Exception {
        DatagramSocket server = vertx.createDatagramSocket(new DatagramSocketOptions().setIpV6(false));
        DatagramSocket client = vertx.createDatagramSocket(new DatagramSocketOptions().setIpV6(false));
        try {
            server.listen(0, LISTENER).toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
            server.handler(packet -> dns.handleQuery(vertx, server, packet.data().getBytes(),
                    packet.sender().host(), packet.sender().port(), LISTENER));
            client.listen(0, LISTENER).toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
            CompletableFuture<byte[]> received = new CompletableFuture<>();
            client.handler(packet -> received.complete(packet.data().getBytes()));
            client.send(Buffer.buffer(request), server.localAddress().port(), LISTENER)
                    .toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
            return received.get(10, TimeUnit.SECONDS);
        } finally {
            server.close().toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
            client.close().toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
        }
    }

    private static int answerCount(byte[] response) {
        return ByteBuffer.wrap(response).getShort(6);
    }

    private static void assertResolved(byte[] response) {
        assertResolvedAt(response, ADDRESS);
    }

    private static void assertResolvedAt(byte[] response, String address) {
        assertEquals(0, DnsTestQuery.rcode(response));
        assertEquals(1, answerCount(response));
        assertArrayEquals(new DnsRecord.Address(1, address).data(),
                Arrays.copyOfRange(response, response.length - 4, response.length));
    }
}
