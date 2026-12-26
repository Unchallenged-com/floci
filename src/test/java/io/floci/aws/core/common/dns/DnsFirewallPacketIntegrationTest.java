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
import software.amazon.awssdk.services.route53resolver.model.FirewallDomainRedirectionAction;
import software.amazon.awssdk.services.route53resolver.model.FirewallDomainUpdateOperation;

import java.net.DatagramPacket;
import java.net.InetAddress;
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
 * @see <a href="https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-rule-settings.html">Rule settings in DNS Firewall</a>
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
    private static final int CNAME = 5;
    private static final int DNAME = 39;
    private static final String FORWARDED_DOMAIN = "corp.internal";
    private static final String EDGE = "edge.blocked.example";
    private static final String EDGE_ADDRESS = "10.0.0.9";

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

    @Test
    void aRedirectionToABlockedDomainIsBlockedWhenTheChainIsInspected() throws Exception {
        String group = ruleGroup();
        rule(group, domainList("*.blocked.example"), 2, Action.BLOCK, r -> r.blockResponse(BlockResponse.NXDOMAIN));
        associate(group, VPC, 101);

        byte[] request = DnsTestQuery.query("www.corp.internal", A, 0x1357);
        byte[] unmatched = forwardedQuery(request, cnameChain(request, EDGE));
        assertEquals(3, DnsTestQuery.rcode(unmatched), "a chain no rule trusts is inspected");
        assertEquals(0, answerCount(unmatched));
        assertArrayEquals(Arrays.copyOfRange(request, 12, request.length),
                Arrays.copyOfRange(unmatched, 12, request.length), "the block answers the query's own question");

        rule(group, domainList("www.corp.internal"), 1, Action.ALLOW, r -> r.firewallDomainRedirectionAction(
                FirewallDomainRedirectionAction.INSPECT_REDIRECTION_DOMAIN));
        assertEquals(3, DnsTestQuery.rcode(forwardedQuery(request, cnameChain(request, EDGE))),
                "INSPECT_REDIRECTION_DOMAIN inspects all domains in the redirection chain");
    }

    @Test
    void aRuleTrustingTheRedirectionLetsTheChainThroughForThatQueryAlone() throws Exception {
        String group = ruleGroup();
        String allowed = domainList("www.corp.internal");
        rule(group, allowed, 1, Action.ALLOW, r -> r.firewallDomainRedirectionAction(
                FirewallDomainRedirectionAction.TRUST_REDIRECTION_DOMAIN));
        rule(group, domainList("*.blocked.example"), 2, Action.BLOCK, r -> r.blockResponse(BlockResponse.NXDOMAIN));
        associate(group, VPC, 101);

        byte[] request = DnsTestQuery.query("www.corp.internal", A, 0x1357);
        byte[] chain = cnameChain(request, EDGE);
        assertArrayEquals(chain, forwardedQuery(request, chain),
                "TRUST_REDIRECTION_DOMAIN inspects only the first domain in the redirection chain");
        assertEquals(3, DnsTestQuery.rcode(query(VPC, EDGE, A)),
                "the redirection target queried on its own is an independent query");

        resolver.updateFirewallRule(r -> r.firewallRuleGroupId(group).firewallDomainListId(allowed)
                .firewallDomainRedirectionAction(FirewallDomainRedirectionAction.INSPECT_REDIRECTION_DOMAIN));
        assertEquals(3, DnsTestQuery.rcode(forwardedQuery(request, chain)), "the rule inspects the chain again");
    }

    @Test
    void aDnameRedirectionIsInspected() throws Exception {
        String group = ruleGroup();
        rule(group, domainList("renamed.blocked.example"), 1, Action.BLOCK,
                r -> r.blockResponse(BlockResponse.NODATA));
        associate(group, VPC, 101);

        byte[] request = DnsTestQuery.query("www.corp.internal", A, 0x1357);
        byte[] blocked = forwardedQuery(request, dname(request, FORWARDED_DOMAIN, "renamed.blocked.example"));

        assertEquals(0, DnsTestQuery.rcode(blocked));
        assertEquals(0, answerCount(blocked));
    }

    @Test
    void aCnameFlociAnswersItselfIsInspected() throws Exception {
        String group = ruleGroup();
        rule(group, domainList("*.blocked.example"), 1, Action.BLOCK, r -> r.blockResponse(BlockResponse.NXDOMAIN));
        associate(group, VPC, 101);

        DnsRecordSource records = name -> "alias.internal".equals(name)
                ? Optional.of(DnsAnswer.typedRecords(List.of(new DnsRecord.Cname(EDGE),
                        new DnsRecord.Address(A, EDGE_ADDRESS)), 60))
                : Optional.empty();
        EmbeddedDnsServer dns = new EmbeddedDnsServer(List.of(), List.of(records), List.of(),
                List.of(clientAddress -> Optional.of(new DnsClientVpcSource.ClientVpc(account, REGION, VPC))),
                List.of(firewallRules));

        assertEquals(3, DnsTestQuery.rcode(query(dns, DnsTestQuery.query("alias.internal", A, 0x1357))));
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

    /**
     * {@code request} sent from a container of {@link #VPC}, where a forwarding rule sends {@link #FORWARDED_DOMAIN}
     * to a resolver that answers it with {@code answer}.
     */
    private byte[] forwardedQuery(byte[] request, byte[] answer) throws Exception {
        try (java.net.DatagramSocket target = new java.net.DatagramSocket(0, InetAddress.getByName(LISTENER))) {
            respondOnce(target, answer);
            DnsForwardingRule rule = DnsForwardingRule.forwardTo(FORWARDED_DOMAIN,
                    List.of(new DnsForwardingRule.Target(LISTENER, target.getLocalPort())));
            EmbeddedDnsServer dns = new EmbeddedDnsServer(List.of(), List.of(),
                    List.of((accountId, region, vpcId) -> List.of(rule)), List.of(clientAddress -> Optional.of(new DnsClientVpcSource.ClientVpc(account, REGION, VPC))),
                    List.of(firewallRules));
            return query(dns, request);
        }
    }

    /** Answers the first datagram with {@code payload}, on a daemon thread. */
    private static void respondOnce(java.net.DatagramSocket socket, byte[] payload) {
        Thread responder = new Thread(() -> {
            try {
                DatagramPacket received = new DatagramPacket(new byte[4096], 4096);
                socket.receive(received);
                socket.send(new DatagramPacket(payload, payload.length, received.getAddress(), received.getPort()));
            } catch (Exception ignored) {
                // the socket is closed when the test completes
            }
        });
        responder.setDaemon(true);
        responder.start();
    }

    /** A resolver's answer to {@code request}: its name is a CNAME to {@code target}, whose address follows. */
    private static byte[] cnameChain(byte[] request, String target) {
        byte[] targetName = DnsRecord.encodeName(target);
        ByteBuffer response = answer(request, 2, 12 + targetName.length + targetName.length + 14);
        response.putShort((short) 0xC00C).putShort((short) CNAME).putShort((short) 1).putInt(30)
                .putShort((short) targetName.length).put(targetName);
        response.put(targetName).putShort((short) A).putShort((short) 1).putInt(30).putShort((short) 4)
                .put(new DnsRecord.Address(A, EDGE_ADDRESS).data());
        return response.array();
    }

    /** A resolver's answer to {@code request} holding one DNAME record, from {@code owner} to {@code target}. */
    private static byte[] dname(byte[] request, String owner, String target) {
        byte[] ownerName = DnsRecord.encodeName(owner);
        byte[] targetName = DnsRecord.encodeName(target);
        ByteBuffer response = answer(request, 1, ownerName.length + 10 + targetName.length);
        response.put(ownerName).putShort((short) DNAME).putShort((short) 1).putInt(30)
                .putShort((short) targetName.length).put(targetName);
        return response.array();
    }

    private static ByteBuffer answer(byte[] request, int answers, int answersLength) {
        ByteBuffer response = ByteBuffer.allocate(request.length + answersLength);
        response.put(request);
        response.putShort(2, (short) 0x8180);
        response.putShort(6, (short) answers);
        return response;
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
