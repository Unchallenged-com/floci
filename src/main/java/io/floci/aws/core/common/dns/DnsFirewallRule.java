package io.floci.aws.core.common.dns;

import java.util.List;
import java.util.Locale;
import java.util.OptionalInt;

/**
 * One DNS Firewall rule as {@link EmbeddedDnsServer} applies it: the domains of the rule's domain list, the query
 * type it inspects (every type when absent), and what happens to a query it matches.
 *
 * <p>A domain is matched as the DNS Firewall developer guide describes it: {@code example.com} matches that name
 * alone, and "to add all of the example.com's subdomains, add {@code *.example.com}", which matches the names under
 * {@code example.com} but not {@code example.com} itself; {@code *} matches every name. Names are compared without
 * their trailing period and ignoring ASCII case.
 *
 * <p>A rule that lets a query through either inspects the domains its answer redirects to (CNAME, DNAME), the
 * default, or trusts them: {@code TRUST_REDIRECTION_DOMAIN} "inspects only the first domain in the redirection
 * chain".
 *
 * @see <a href="https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-getting-started.html">Getting started with Resolver DNS Firewall</a>
 * @see <a href="https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-rule-actions.html">Rule actions in DNS Firewall</a>
 * @see <a href="https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_FirewallRule.html">FirewallRule</a>
 */
public record DnsFirewallRule(List<String> domains, OptionalInt queryType, Action action, DnsAnswer blockAnswer,
                              boolean trustsRedirection) {

    /** What DNS Firewall does with a query the rule matches; each one stops the evaluation. */
    public enum Action {
        /** "Stop inspecting the query and permit it to go through." */
        ALLOW,
        /** "Stop inspecting the query, permit it to go through, and log an alert"; Floci writes no query log. */
        ALERT,
        /** "Discontinue inspection of the query, block it", answered with {@link #blockAnswer}. */
        BLOCK
    }

    public DnsFirewallRule {
        domains = domains.stream().map(DnsFirewallRule::normalize).toList();
    }

    /** A rule that lets a matching query through, as {@code ALLOW} or {@code ALERT}, inspecting its redirections. */
    public static DnsFirewallRule permitting(List<String> domains, OptionalInt queryType, Action action) {
        return permitting(domains, queryType, action, false);
    }

    /**
     * A rule that lets a matching query through, as {@code ALLOW} or {@code ALERT}; with {@code trustsRedirection},
     * the domains its answer redirects to are let through uninspected.
     */
    public static DnsFirewallRule permitting(List<String> domains, OptionalInt queryType, Action action,
                                             boolean trustsRedirection) {
        if (action == Action.BLOCK) {
            throw new IllegalArgumentException("A BLOCK rule needs its block answer");
        }
        return new DnsFirewallRule(domains, queryType, action, null, trustsRedirection);
    }

    /** A {@code BLOCK} rule, answering a matching query with {@code blockAnswer}. */
    public static DnsFirewallRule blocking(List<String> domains, OptionalInt queryType, DnsAnswer blockAnswer) {
        return new DnsFirewallRule(domains, queryType, Action.BLOCK, blockAnswer, false);
    }

    /** {@code OVERRIDE}: the custom {@code CNAME} record, cached for {@code ttlSeconds}. */
    public static DnsAnswer overrideResponse(String cnameTarget, int ttlSeconds) {
        return DnsAnswer.typedRecords(List.of(new DnsRecord.Cname(normalize(cnameTarget))), ttlSeconds);
    }

    public boolean blocks() {
        return action == Action.BLOCK;
    }

    /** Whether a query for {@code name} of {@code type} is one this rule inspects and one of its domains matches. */
    public boolean matches(String name, int type) {
        if (name == null || queryType.isPresent() && queryType.getAsInt() != type) {
            return false;
        }
        String query = normalize(name);
        for (String domain : domains) {
            if (domainMatches(domain, query)) {
                return true;
            }
        }
        return false;
    }

    /**
     * A leading {@code *} stands for one or more characters, so {@code *.example.com} needs a label before
     * {@code .example.com} and {@code *} alone matches any name.
     */
    private static boolean domainMatches(String domain, String query) {
        if (domain.startsWith("*")) {
            String rest = domain.substring(1);
            return query.length() > rest.length() && query.endsWith(rest);
        }
        return domain.equals(query);
    }

    private static String normalize(String name) {
        String normalized = name.trim().toLowerCase(Locale.ROOT);
        while (normalized.endsWith(".")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        return normalized;
    }
}
