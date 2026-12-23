package io.floci.aws.core.common.dns;

import java.util.List;

/**
 * A source of the {@link DnsFirewallRule}s that {@link EmbeddedDnsServer} applies to a query before resolving it,
 * discovered through CDI so the DNS server never imports the service that stores them.
 *
 * <p>It runs outside any request context, on a worker thread.
 */
public interface DnsFirewallRuleSource {

    /**
     * The rules of the rule groups {@code accountId} has associated with {@code vpcId} in {@code region}, in the
     * order DNS Firewall evaluates them: the rule groups by their association's priority, then each group's rules by
     * their own, "starting with the lowest numeric setting". An empty list leaves the VPC's queries unfiltered.
     */
    List<DnsFirewallRule> rulesFor(String accountId, String region, String vpcId);
}
