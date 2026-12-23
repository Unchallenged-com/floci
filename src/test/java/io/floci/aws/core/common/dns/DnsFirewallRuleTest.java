package io.floci.aws.core.common.dns;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.OptionalInt;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * How a DNS Firewall rule matches a query, as the DNS Firewall developer guide describes domain specifications.
 *
 * @see <a href="https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-getting-started.html">Getting started with Resolver DNS Firewall</a>
 */
class DnsFirewallRuleTest {

    private static final int A = 1;
    private static final int MX = 15;

    @Test
    void aDomainMatchesThatNameAlone() {
        DnsFirewallRule rule = allowing("example.com.");

        assertTrue(rule.matches("example.com", A));
        assertFalse(rule.matches("www.example.com", A));
        assertFalse(rule.matches("badexample.com", A));
    }

    @Test
    void aWildcardDomainMatchesTheNamesUnderItButNotItself() {
        DnsFirewallRule rule = allowing("*.example.com.");

        assertTrue(rule.matches("www.example.com", A));
        assertTrue(rule.matches("a.b.example.com", A));
        assertFalse(rule.matches("example.com", A));
        assertFalse(rule.matches("badexample.com", A));
    }

    @Test
    void anAsteriskAloneMatchesEveryName() {
        DnsFirewallRule rule = allowing("*");

        assertTrue(rule.matches("example.com", A));
        assertTrue(rule.matches("localhost.floci.io", A));
    }

    @Test
    void matchingIgnoresCaseAndTheTrailingPeriod() {
        DnsFirewallRule rule = allowing("Example.COM.");

        assertTrue(rule.matches("EXAMPLE.com.", A));
        assertTrue(rule.matches("example.com", A));
    }

    @Test
    void aQueryTypeLimitsTheRuleToQueriesOfThatType() {
        DnsFirewallRule rule = DnsFirewallRule.permitting(List.of("example.com."), OptionalInt.of(MX),
                DnsFirewallRule.Action.ALLOW);

        assertTrue(rule.matches("example.com", MX));
        assertFalse(rule.matches("example.com", A));
        assertTrue(allowing("example.com.").matches("example.com", MX), "no query type inspects every type");
    }

    private static DnsFirewallRule allowing(String domain) {
        return DnsFirewallRule.permitting(List.of(domain), OptionalInt.empty(), DnsFirewallRule.Action.ALLOW);
    }
}
