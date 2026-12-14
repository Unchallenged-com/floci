package io.floci.aws.services.elbv2;

import io.floci.aws.services.elbv2.model.Listener;
import io.floci.aws.services.elbv2.model.LoadBalancer;
import io.floci.aws.services.elbv2.model.TargetGroup;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The attribute defaults AWS reports for a load balancer, target group or listener that has never
 * been modified. DescribeLoadBalancerAttributes and DescribeTargetGroupAttributes always answer with
 * the full set: a key is absent only because the resource type does not have it, never because
 * nobody set it. That matters beyond tidiness, because the Terraform provider reads these on
 * every refresh to populate aws_lb's idle_timeout, enable_http2, enable_deletion_protection and
 * access_logs, and aws_lb_target_group's stickiness, deregistration_delay and
 * load_balancing_algorithm_type. An empty list leaves each of them a permanent diff.
 *
 * <p>Which keys apply is decided by the load balancer's type and the target group's protocol,
 * the same way AWS decides it: an NLB has no idle timeout, an ALB has no proxy protocol.
 */
final class ElbV2DefaultAttributes {

    /** Target group protocols that belong to an Application Load Balancer. */
    private static final Set<String> APPLICATION_PROTOCOLS = Set.of("HTTP", "HTTPS");

    /** The response headers an Application Load Balancer listener can add, by attribute name. */
    private static final List<String> RESPONSE_HEADERS = List.of(
            "strict_transport_security",
            "access_control_allow_origin",
            "access_control_allow_methods",
            "access_control_allow_headers",
            "access_control_allow_credentials",
            "access_control_expose_headers",
            "access_control_max_age",
            "content_security_policy",
            "x_content_type_options",
            "x_frame_options");

    private ElbV2DefaultAttributes() {}

    static Map<String, String> forLoadBalancer(LoadBalancer lb) {
        String type = lb.getType() == null ? "application" : lb.getType().toLowerCase();
        Map<String, String> defaults = new LinkedHashMap<>();
        // Supported by every type: deletion protection and cross-zone load balancing, and nothing
        // else. Cross-zone is on for an ALB and off for the others, which is the one default that
        // differs by type rather than the key simply not existing.
        defaults.put("deletion_protection.enabled", "false");
        defaults.put("load_balancing.cross_zone.enabled", "application".equals(type) ? "true" : "false");

        // Access logs are an Application and Network Load Balancer attribute. A Gateway Load
        // Balancer does not have them, and reporting them for one would hand a client a schema
        // AWS never returns.
        if ("application".equals(type) || "network".equals(type)) {
            defaults.put("access_logs.s3.enabled", "false");
            defaults.put("access_logs.s3.bucket", "");
            defaults.put("access_logs.s3.prefix", "");
        }

        if ("application".equals(type)) {
            defaults.put("idle_timeout.timeout_seconds", "60");
            defaults.put("client_keep_alive.seconds", "3600");
            defaults.put("routing.http2.enabled", "true");
            defaults.put("routing.http.desync_mitigation_mode", "defensive");
            defaults.put("routing.http.drop_invalid_header_fields.enabled", "false");
            defaults.put("routing.http.preserve_host_header.enabled", "false");
            defaults.put("routing.http.x_amzn_tls_version_and_cipher_suite.enabled", "false");
            defaults.put("routing.http.xff_client_port.enabled", "false");
            defaults.put("routing.http.xff_header_processing.mode", "append");
            defaults.put("waf.fail_open.enabled", "false");
            defaults.put("connection_logs.s3.enabled", "false");
            defaults.put("connection_logs.s3.bucket", "");
            defaults.put("connection_logs.s3.prefix", "");
        } else if ("network".equals(type)) {
            defaults.put("dns_record.client_routing_policy", "any_availability_zone");
        }
        return defaults;
    }

    static Map<String, String> forTargetGroup(TargetGroup tg) {
        Map<String, String> defaults = new LinkedHashMap<>();
        if ("lambda".equalsIgnoreCase(tg.getTargetType())) {
            // A Lambda target group has one attribute and none of the connection-oriented ones:
            // there is no instance to drain, no cookie to pin and no algorithm to choose.
            defaults.put("lambda.multi_value_headers.enabled", "false");
            return defaults;
        }

        boolean application = tg.getProtocol() != null
                && APPLICATION_PROTOCOLS.contains(tg.getProtocol().toUpperCase());
        defaults.put("deregistration_delay.timeout_seconds", "300");
        defaults.put("stickiness.enabled", "false");
        defaults.put("load_balancing.cross_zone.enabled", "use_load_balancer_configuration");

        // Target group health is an Application and Network Load Balancer attribute; a Gateway Load
        // Balancer's GENEVE target group does not have it.
        if (!"GENEVE".equalsIgnoreCase(tg.getProtocol())) {
            defaults.put("target_group_health.dns_failover.minimum_healthy_targets.count", "1");
            defaults.put("target_group_health.dns_failover.minimum_healthy_targets.percentage", "off");
            defaults.put("target_group_health.unhealthy_state_routing.minimum_healthy_targets.count", "1");
            defaults.put("target_group_health.unhealthy_state_routing.minimum_healthy_targets.percentage", "off");
        }

        if (application) {
            defaults.put("stickiness.type", "lb_cookie");
            defaults.put("stickiness.lb_cookie.duration_seconds", "86400");
            defaults.put("stickiness.app_cookie.duration_seconds", "86400");
            defaults.put("stickiness.app_cookie.cookie_name", "");
            defaults.put("load_balancing.algorithm.type", "round_robin");
            defaults.put("load_balancing.algorithm.anomaly_mitigation", "off");
            defaults.put("slow_start.duration_seconds", "0");
        } else {
            defaults.put("stickiness.type", "source_ip");
            defaults.put("proxy_protocol_v2.enabled", "false");
        }
        return defaults;
    }

    /**
     * An HTTP or HTTPS listener has the response header attributes, empty until set, and the server
     * header on. The mTLS and TLS header names of an HTTPS listener are left out: AWS does not
     * document what it reports for them before they are set. A TCP listener and a Gateway Load
     * Balancer's GENEVE listener have the TCP idle timeout; the GENEVE one also the TCP reset.
     */
    static Map<String, String> forListener(Listener listener) {
        String protocol = listener.getProtocol() == null ? "" : listener.getProtocol().toUpperCase();
        Map<String, String> defaults = new LinkedHashMap<>();
        if (APPLICATION_PROTOCOLS.contains(protocol)) {
            defaults.put("routing.http.response.server.enabled", "true");
            for (String header : RESPONSE_HEADERS) {
                defaults.put("routing.http.response." + header + ".header_value", "");
            }
        } else if ("TCP".equals(protocol) || "GENEVE".equals(protocol)) {
            defaults.put(ElbV2DataPlane.TCP_IDLE_TIMEOUT_ATTRIBUTE,
                    Integer.toString(ElbV2DataPlane.TCP_IDLE_TIMEOUT_SECONDS));
            if ("GENEVE".equals(protocol)) {
                defaults.put("send_tcp_reset.on_idle_timeout.enabled", "false");
            }
        }
        return defaults;
    }

    /**
     * The stored values win over the defaults, so a key that was modified reports what it was set
     * to and every other key still reports the value AWS would.
     */
    static Map<String, String> merge(Map<String, String> defaults, Map<String, String> stored) {
        Map<String, String> merged = new LinkedHashMap<>(defaults);
        merged.putAll(stored);
        return merged;
    }
}
