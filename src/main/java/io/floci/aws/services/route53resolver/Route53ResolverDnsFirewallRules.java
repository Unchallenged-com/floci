package io.floci.aws.services.route53resolver;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.dns.DnsAnswer;
import io.floci.aws.core.common.dns.DnsFirewallRule;
import io.floci.aws.core.common.dns.DnsFirewallRuleSource;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;

/**
 * Turns the DNS Firewall rules {@link Route53ResolverService} stores into the rules the embedded DNS server applies.
 * Discovered via CDI as a {@link DnsFirewallRuleSource}, so the DNS server never imports this service, and the rules
 * are read from its stores on each query, so a change to a rule, a domain list or an association applies to the next
 * query.
 *
 * <p>Only the rule groups the querying account has associated with the querying VPC, in the querying region, apply,
 * as for {@link Route53ResolverDnsForwardingRules}. A rule matching an AWS-managed domain list matches nothing: its
 * domains are AWS's, and Floci holds none.
 */
@ApplicationScoped
public class Route53ResolverDnsFirewallRules implements DnsFirewallRuleSource {

    /**
     * The type numbers of the query types the {@code Qtype} documentation lists by name; any other is given as
     * {@code TYPE<NUMBER>}.
     *
     * @see <a href="https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dns-parameters-4">DNS RR TYPEs</a>
     */
    private static final Map<String, Integer> QUERY_TYPE_NUMBERS = Map.ofEntries(
            Map.entry("A", 1), Map.entry("NS", 2), Map.entry("CNAME", 5), Map.entry("SOA", 6),
            Map.entry("PTR", 12), Map.entry("MX", 15), Map.entry("TXT", 16), Map.entry("AAAA", 28),
            Map.entry("SRV", 33), Map.entry("NAPTR", 35), Map.entry("DS", 43), Map.entry("SPF", 99),
            Map.entry("CAA", 257));

    private final Route53ResolverService resolverService;
    private final EmulatorConfig config;

    @Inject
    public Route53ResolverDnsFirewallRules(Route53ResolverService resolverService, EmulatorConfig config) {
        this.resolverService = resolverService;
        this.config = config;
    }

    @Override
    public List<DnsFirewallRule> rulesFor(String accountId, String region, String vpcId) {
        if (!config.services().route53resolver().enabled()) {
            return List.of();
        }
        List<DnsFirewallRule> rules = new ArrayList<>();
        for (ObjectNode rule : resolverService.firewallRulesAssociatedWith(accountId, region, vpcId)) {
            rules.add(firewallRuleFor(rule));
        }
        return List.copyOf(rules);
    }

    private static DnsFirewallRule firewallRuleFor(ObjectNode rule) {
        List<String> domains = new ArrayList<>();
        rule.path("Domains").forEach(domain -> domains.add(JsonNodes.asText(domain)));
        OptionalInt queryType = queryType(text(rule, "Qtype"));
        String action = text(rule, "Action");
        boolean trustsRedirection = "TRUST_REDIRECTION_DOMAIN".equals(text(rule, "FirewallDomainRedirectionAction"));
        return switch (action == null ? "" : action) {
            case "BLOCK" -> DnsFirewallRule.blocking(domains, queryType, blockAnswer(rule));
            case "ALERT" -> DnsFirewallRule.permitting(domains, queryType, DnsFirewallRule.Action.ALERT,
                    trustsRedirection);
            default -> DnsFirewallRule.permitting(domains, queryType, DnsFirewallRule.Action.ALLOW, trustsRedirection);
        };
    }

    /** The answer to a query a {@code BLOCK} rule matches, from its {@code BlockResponse}. */
    private static DnsAnswer blockAnswer(ObjectNode rule) {
        String response = text(rule, "BlockResponse");
        return switch (response == null ? "" : response) {
            case "NXDOMAIN" -> DnsAnswer.nxDomain();
            case "OVERRIDE" -> DnsFirewallRule.overrideResponse(text(rule, "BlockOverrideDomain"),
                    JsonNodes.asInt(rule.path("BlockOverrideTtl"), 0));
            default -> DnsAnswer.noData();
        };
    }

    /** A {@code Qtype} as a type number; none, the default, inspects every type. */
    private static OptionalInt queryType(String qtype) {
        if (qtype == null) {
            return OptionalInt.empty();
        }
        Integer named = QUERY_TYPE_NUMBERS.get(qtype);
        return OptionalInt.of(named != null ? named : Integer.parseInt(qtype.substring("TYPE".length())));
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node == null ? null : node.get(field);
        return value == null || value.isNull() ? null : JsonNodes.asText(value);
    }
}
