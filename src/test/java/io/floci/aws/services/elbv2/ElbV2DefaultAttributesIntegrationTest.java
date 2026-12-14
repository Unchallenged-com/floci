package io.floci.aws.services.elbv2;

import io.floci.aws.testing.CfnStackWaits;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import io.restassured.response.ValidatableResponse;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.Test;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * A load balancer or target group that has never been modified used to answer with an empty
 * attribute list: only keys somebody had explicitly Modify-d ever appeared. AWS always returns
 * the full set with its defaults, and the Terraform provider reads those on every refresh into
 * aws_lb's idle_timeout, enable_http2, enable_deletion_protection and access_logs, and
 * aws_lb_target_group's stickiness, deregistration_delay and load_balancing_algorithm_type, so an
 * empty list leaves every one of them a permanent diff.
 */
@QuarkusTest
class ElbV2DefaultAttributesIntegrationTest {

    private static final String AUTH =
            "AWS4-HMAC-SHA256 Credential=test/20260205/us-east-1/elasticloadbalancing/aws4_request";

    private static final String EC2_AUTH =
            "AWS4-HMAC-SHA256 Credential=test/20260205/us-east-1/ec2/aws4_request";

    private String createVpc(String cidr) {
        return given()
            .formParam("Action", "CreateVpc")
            .formParam("CidrBlock", cidr)
            .header("Authorization", EC2_AUTH)
        .when().post("/")
        .then().statusCode(200)
            .extract().path("CreateVpcResponse.vpc.vpcId");
    }

    private String createSubnet(String vpcId, String cidr, String zone) {
        return given()
            .formParam("Action", "CreateSubnet")
            .formParam("VpcId", vpcId)
            .formParam("CidrBlock", cidr)
            .formParam("AvailabilityZone", zone)
            .header("Authorization", EC2_AUTH)
        .when().post("/")
        .then().statusCode(200)
            .extract().path("CreateSubnetResponse.subnet.subnetId");
    }

    /** An ALB needs subnets in two availability zones, so every load balancer here gets two. */
    private String createLoadBalancer(String name, String type, String base) {
        return createLoadBalancer(name, type, createVpc(base + "0.0/16"), base);
    }

    private String createLoadBalancer(String name, String type, String vpcId, String base) {
        return given()
            .formParam("Action", "CreateLoadBalancer")
            .formParam("Version", "2015-12-01")
            .formParam("Name", name)
            .formParam("Type", type)
            .formParam("Subnets.member.1", createSubnet(vpcId, base + "1.0/24", "us-east-1a"))
            .formParam("Subnets.member.2", createSubnet(vpcId, base + "2.0/24", "us-east-1b"))
            .header("Authorization", AUTH)
        .when().post("/")
        .then().statusCode(200)
            .extract().path("CreateLoadBalancerResponse.CreateLoadBalancerResult.LoadBalancers.member.LoadBalancerArn");
    }

    /**
     * Network load balancers have their own hosted zone per region (the ELB table in the AWS
     * General Reference, as the Terraform provider transcribes it); floci reported the ALB zone
     * for every type before the per-region facts landed.
     */
    @Test
    void eachLoadBalancerTypeReportsItsOwnHostedZone() {
        String albArn = createLoadBalancer("zone-alb", "application", "10.101.");
        String nlbArn = createLoadBalancer("zone-nlb", "network", "10.102.");

        assertEquals("Z35SXDOTRQ7X7K", canonicalHostedZoneId(albArn));
        assertEquals("Z26RNL4JYFTOTI", canonicalHostedZoneId(nlbArn));
    }

    private String canonicalHostedZoneId(String arn) {
        return given()
            .formParam("Action", "DescribeLoadBalancers")
            .formParam("Version", "2015-12-01")
            .formParam("LoadBalancerArns.member.1", arn)
            .header("Authorization", AUTH)
        .when().post("/")
        .then().statusCode(200)
            .extract().path("DescribeLoadBalancersResponse.DescribeLoadBalancersResult.LoadBalancers.member.CanonicalHostedZoneId");
    }

    @Test
    void aFreshApplicationLoadBalancerReportsTheDocumentedDefaults() {
        String arn = createLoadBalancer("attrs-alb", "application", "10.95.");

        given()
            .formParam("Action", "DescribeLoadBalancerAttributes")
            .formParam("LoadBalancerArn", arn)
            .header("Authorization", AUTH)
        .when().post("/")
        .then()
            .statusCode(200)
            .body("DescribeLoadBalancerAttributesResponse.DescribeLoadBalancerAttributesResult.Attributes.member.find { it.Key == 'idle_timeout.timeout_seconds' }.Value",
                    equalTo("60"))
            .body("DescribeLoadBalancerAttributesResponse.DescribeLoadBalancerAttributesResult.Attributes.member.find { it.Key == 'routing.http2.enabled' }.Value",
                    equalTo("true"))
            .body("DescribeLoadBalancerAttributesResponse.DescribeLoadBalancerAttributesResult.Attributes.member.find { it.Key == 'deletion_protection.enabled' }.Value",
                    equalTo("false"))
            // Cross-zone load balancing is on for an ALB, off for an NLB. Same key, different default.
            .body("DescribeLoadBalancerAttributesResponse.DescribeLoadBalancerAttributesResult.Attributes.member.find { it.Key == 'load_balancing.cross_zone.enabled' }.Value",
                    equalTo("true"));
    }

    @Test
    void aNetworkLoadBalancerGetsItsOwnKeysAndNotTheApplicationOnes() {
        String arn = createLoadBalancer("attrs-nlb", "network", "10.98.");

        given()
            .formParam("Action", "DescribeLoadBalancerAttributes")
            .formParam("LoadBalancerArn", arn)
            .header("Authorization", AUTH)
        .when().post("/")
        .then()
            .statusCode(200)
            .body("DescribeLoadBalancerAttributesResponse.DescribeLoadBalancerAttributesResult.Attributes.member.Key",
                    hasItem("dns_record.client_routing_policy"))
            .body("DescribeLoadBalancerAttributesResponse.DescribeLoadBalancerAttributesResult.Attributes.member.find { it.Key == 'load_balancing.cross_zone.enabled' }.Value",
                    equalTo("false"))
            // An NLB has no idle timeout: the key is absent, not present and empty.
            .body("DescribeLoadBalancerAttributesResponse.DescribeLoadBalancerAttributesResult.Attributes.member.Key",
                    not(hasItem("idle_timeout.timeout_seconds")));
    }

    /**
     * Access logs are an Application and Network Load Balancer attribute. A Gateway Load Balancer
     * has only the two every type shares, and reporting more would hand a client a schema AWS
     * never returns for it.
     */
    @Test
    void aGatewayLoadBalancerGetsOnlyTheAttributesEveryTypeShares() {
        String arn = createLoadBalancer("attrs-gwlb", "gateway", "10.100.");

        given()
            .formParam("Action", "DescribeLoadBalancerAttributes")
            .formParam("LoadBalancerArn", arn)
            .header("Authorization", AUTH)
        .when().post("/")
        .then()
            .statusCode(200)
            .body("DescribeLoadBalancerAttributesResponse.DescribeLoadBalancerAttributesResult.Attributes.member.Key",
                    hasItem("deletion_protection.enabled"))
            .body("DescribeLoadBalancerAttributesResponse.DescribeLoadBalancerAttributesResult.Attributes.member.find { it.Key == 'load_balancing.cross_zone.enabled' }.Value",
                    equalTo("false"))
            .body("DescribeLoadBalancerAttributesResponse.DescribeLoadBalancerAttributesResult.Attributes.member.Key",
                    not(hasItem("access_logs.s3.enabled")))
            .body("DescribeLoadBalancerAttributesResponse.DescribeLoadBalancerAttributesResult.Attributes.member.Key",
                    not(hasItem("idle_timeout.timeout_seconds")));
    }

    @Test
    void aGatewayListenerRetainsItsControlPlaneWithoutAPort() {
        String arn = createLoadBalancer("attrs-gwlb-listener", "gateway", "10.120.");
        try {
            Response created = given().header("Authorization", AUTH).formParam("Action", "CreateListener")
                    .formParam("LoadBalancerArn", arn)
                    .formParam("DefaultActions.member.1.Type", "fixed-response")
                    .formParam("DefaultActions.member.1.FixedResponseConfig.StatusCode", "200")
                    .when().post("/").then().statusCode(200).extract()
                    .response();
            String listener = created.path("CreateListenerResponse.CreateListenerResult.Listeners.member.ListenerArn");
            assertEquals("GENEVE", created.path("CreateListenerResponse.CreateListenerResult.Listeners.member.Protocol"));
            given().header("Authorization", AUTH).formParam("Action", "ModifyListener")
                    .formParam("ListenerArn", listener)
                    .formParam("DefaultActions.member.1.Type", "fixed-response")
                    .formParam("DefaultActions.member.1.FixedResponseConfig.StatusCode", "201")
                    .when().post("/").then().statusCode(200);
            given().header("Authorization", AUTH).formParam("Action", "DescribeListeners")
                    .formParam("ListenerArns.member.1", listener).when().post("/").then().statusCode(200)
                    .body("DescribeListenersResponse.DescribeListenersResult.Listeners.member.Protocol", equalTo("GENEVE"))
                    .body("DescribeListenersResponse.DescribeListenersResult.Listeners.member.Port.text()", equalTo(""))
                    .body("DescribeListenersResponse.DescribeListenersResult.Listeners.member.DefaultActions.member.FixedResponseConfig.StatusCode",
                            equalTo("201"));
            given().header("Authorization", AUTH).formParam("Action", "DeleteListener")
                    .formParam("ListenerArn", listener).when().post("/").then().statusCode(200);
        } finally {
            given().header("Authorization", AUTH).formParam("Action", "DeleteLoadBalancer")
                    .formParam("LoadBalancerArn", arn).when().post("/").then().statusCode(200);
        }
    }

    @Test
    void aGatewayListenerStackPreservesOmittedSettingsOnUpdate() {
        String arn = createLoadBalancer("attrs-gwlb-stack", "gateway", "10.121.");
        String stack = "gateway-listener-settings";
        String template = """
                {"Resources":{"Listener":{"Type":"AWS::ElasticLoadBalancingV2::Listener",
                "Properties":{"LoadBalancerArn":"%s","DefaultActions":[{"Type":"fixed-response",
                "FixedResponseConfig":{"StatusCode":"%s"}}]}}}}
                """;
        try {
            given().formParam("Action", "CreateStack").formParam("StackName", stack)
                    .formParam("TemplateBody", template.formatted(arn, "200"))
                    .when().post("/").then().statusCode(200);
            CfnStackWaits.awaitStatus(stack, "CREATE_COMPLETE");
            given().formParam("Action", "DescribeStacks").formParam("StackName", stack)
                    .when().post("/").then().statusCode(200)
                    .body("DescribeStacksResponse.DescribeStacksResult.Stacks.member.StackStatus", equalTo("CREATE_COMPLETE"));
            String listener = given().header("Authorization", AUTH).formParam("Action", "DescribeListeners")
                    .formParam("LoadBalancerArn", arn).when().post("/").then().statusCode(200)
                    .body("DescribeListenersResponse.DescribeListenersResult.Listeners.member.Protocol", equalTo("GENEVE"))
                    .body("DescribeListenersResponse.DescribeListenersResult.Listeners.member.Port.text()", equalTo(""))
                    .extract().path("DescribeListenersResponse.DescribeListenersResult.Listeners.member.ListenerArn");

            given().formParam("Action", "UpdateStack").formParam("StackName", stack)
                    .formParam("TemplateBody", template.formatted(arn, "201"))
                    .when().post("/").then().statusCode(200);
            CfnStackWaits.awaitStatus(stack, "UPDATE_COMPLETE");
            given().formParam("Action", "DescribeStacks").formParam("StackName", stack)
                    .when().post("/").then().statusCode(200)
                    .body("DescribeStacksResponse.DescribeStacksResult.Stacks.member.StackStatus", equalTo("UPDATE_COMPLETE"));
            given().header("Authorization", AUTH).formParam("Action", "DescribeListeners")
                    .formParam("LoadBalancerArn", arn).when().post("/").then().statusCode(200)
                    .body("DescribeListenersResponse.DescribeListenersResult.Listeners.member.ListenerArn", equalTo(listener))
                    .body("DescribeListenersResponse.DescribeListenersResult.Listeners.member.Protocol", equalTo("GENEVE"))
                    .body("DescribeListenersResponse.DescribeListenersResult.Listeners.member.Port.text()", equalTo(""))
                    .body("DescribeListenersResponse.DescribeListenersResult.Listeners.member.DefaultActions.member.FixedResponseConfig.StatusCode",
                            equalTo("201"));
        } finally {
            try {
                given().formParam("Action", "DeleteStack").formParam("StackName", stack)
                        .when().post("/").then().statusCode(200);
                CfnStackWaits.awaitStackDeleted(stack);
                given().header("Authorization", AUTH).formParam("Action", "DescribeListeners")
                        .formParam("LoadBalancerArn", arn).when().post("/").then().statusCode(200)
                        .body("DescribeListenersResponse.DescribeListenersResult.Listeners.member.size()", equalTo(0));
            } finally {
                given().header("Authorization", AUTH).formParam("Action", "DeleteLoadBalancer")
                        .formParam("LoadBalancerArn", arn).when().post("/").then().statusCode(200);
            }
        }
    }

    @Test
    void aModifiedAttributeWinsOverItsDefaultAndTheRestStillReport() {
        String arn = createLoadBalancer("attrs-modified", "application", "10.99.");

        given()
            .formParam("Action", "ModifyLoadBalancerAttributes")
            .formParam("LoadBalancerArn", arn)
            .formParam("Attributes.member.1.Key", "idle_timeout.timeout_seconds")
            .formParam("Attributes.member.1.Value", "120")
            .header("Authorization", AUTH)
        .when().post("/")
        .then().statusCode(200);

        given()
            .formParam("Action", "DescribeLoadBalancerAttributes")
            .formParam("LoadBalancerArn", arn)
            .header("Authorization", AUTH)
        .when().post("/")
        .then()
            .statusCode(200)
            .body("DescribeLoadBalancerAttributesResponse.DescribeLoadBalancerAttributesResult.Attributes.member.find { it.Key == 'idle_timeout.timeout_seconds' }.Value",
                    equalTo("120"))
            .body("DescribeLoadBalancerAttributesResponse.DescribeLoadBalancerAttributesResult.Attributes.member.find { it.Key == 'routing.http2.enabled' }.Value",
                    equalTo("true"));
    }

    @Test
    void aFreshTargetGroupReportsTheDocumentedDefaults() {
        String vpcId = createVpc("10.96.0.0/16");

        String tgArn = given()
            .formParam("Action", "CreateTargetGroup")
            .formParam("Version", "2015-12-01")
            .formParam("Name", "attrs-tg")
            .formParam("Protocol", "HTTP")
            .formParam("Port", "80")
            .formParam("VpcId", vpcId)
            .header("Authorization", AUTH)
        .when().post("/")
        .then().statusCode(200)
            .extract().path("CreateTargetGroupResponse.CreateTargetGroupResult.TargetGroups.member.TargetGroupArn");

        given()
            .formParam("Action", "DescribeTargetGroupAttributes")
            .formParam("TargetGroupArn", tgArn)
            .header("Authorization", AUTH)
        .when().post("/")
        .then()
            .statusCode(200)
            .body("DescribeTargetGroupAttributesResponse.DescribeTargetGroupAttributesResult.Attributes.member.find { it.Key == 'deregistration_delay.timeout_seconds' }.Value",
                    equalTo("300"))
            .body("DescribeTargetGroupAttributesResponse.DescribeTargetGroupAttributesResult.Attributes.member.find { it.Key == 'stickiness.enabled' }.Value",
                    equalTo("false"))
            // An HTTP target group belongs to an ALB, so it gets the cookie stickiness type and
            // an algorithm, not the NLB's source_ip and proxy protocol.
            .body("DescribeTargetGroupAttributesResponse.DescribeTargetGroupAttributesResult.Attributes.member.find { it.Key == 'stickiness.type' }.Value",
                    equalTo("lb_cookie"))
            .body("DescribeTargetGroupAttributesResponse.DescribeTargetGroupAttributesResult.Attributes.member.find { it.Key == 'load_balancing.algorithm.type' }.Value",
                    equalTo("round_robin"))
            .body("DescribeTargetGroupAttributesResponse.DescribeTargetGroupAttributesResult.Attributes.member.Key",
                    not(hasItem("proxy_protocol_v2.enabled")));
    }

    @Test
    void aTcpTargetGroupGetsTheNetworkDefaults() {
        String vpcId = createVpc("10.97.0.0/16");

        String tgArn = given()
            .formParam("Action", "CreateTargetGroup")
            .formParam("Version", "2015-12-01")
            .formParam("Name", "attrs-tcp-tg")
            .formParam("Protocol", "TCP")
            .formParam("Port", "80")
            .formParam("VpcId", vpcId)
            .header("Authorization", AUTH)
        .when().post("/")
        .then().statusCode(200)
            .extract().path("CreateTargetGroupResponse.CreateTargetGroupResult.TargetGroups.member.TargetGroupArn");

        given()
            .formParam("Action", "DescribeTargetGroupAttributes")
            .formParam("TargetGroupArn", tgArn)
            .header("Authorization", AUTH)
        .when().post("/")
        .then()
            .statusCode(200)
            .body("DescribeTargetGroupAttributesResponse.DescribeTargetGroupAttributesResult.Attributes.member.find { it.Key == 'stickiness.type' }.Value",
                    equalTo("source_ip"))
            .body("DescribeTargetGroupAttributesResponse.DescribeTargetGroupAttributesResult.Attributes.member.find { it.Key == 'proxy_protocol_v2.enabled' }.Value",
                    equalTo("false"))
            .body("DescribeTargetGroupAttributesResponse.DescribeTargetGroupAttributesResult.Attributes.member.Key",
                    not(hasItem("load_balancing.algorithm.type")));
    }
    private static final String TG_ATTRIBUTES =
            "DescribeTargetGroupAttributesResponse.DescribeTargetGroupAttributesResult.Attributes.member";

    private static final String LISTENER_ATTRIBUTES =
            "DescribeListenerAttributesResponse.DescribeListenerAttributesResult.Attributes.member";

    private String createTargetGroup(String name, String protocol, String targetType, String vpcId) {
        return given()
            .formParam("Action", "CreateTargetGroup")
            .formParam("Version", "2015-12-01")
            .formParam("Name", name)
            .formParam("Protocol", protocol)
            .formParam("Port", "80")
            .formParam("TargetType", targetType)
            .formParam("VpcId", vpcId)
            .header("Authorization", AUTH)
        .when().post("/")
        .then().statusCode(200)
            .extract().path("CreateTargetGroupResponse.CreateTargetGroupResult.TargetGroups.member.TargetGroupArn");
    }

    private String createListener(String lbArn, String protocol, String port, String tgArn) {
        return given()
            .formParam("Action", "CreateListener")
            .formParam("LoadBalancerArn", lbArn)
            .formParam("Protocol", protocol)
            .formParam("Port", port)
            .formParam("DefaultActions.member.1.Type", "forward")
            .formParam("DefaultActions.member.1.TargetGroupArn", tgArn)
            .header("Authorization", AUTH)
        .when().post("/")
        .then().statusCode(200)
            .extract().path("CreateListenerResponse.CreateListenerResult.Listeners.member.ListenerArn");
    }

    private ValidatableResponse describeTargetGroupAttributes(String tgArn) {
        return given()
            .formParam("Action", "DescribeTargetGroupAttributes")
            .formParam("TargetGroupArn", tgArn)
            .header("Authorization", AUTH)
        .when().post("/")
        .then().statusCode(200);
    }

    private ValidatableResponse describeListenerAttributes(String listenerArn) {
        return given()
            .formParam("Action", "DescribeListenerAttributes")
            .formParam("ListenerArn", listenerArn)
            .header("Authorization", AUTH)
        .when().post("/")
        .then().statusCode(200);
    }

    /**
     * A CloudTrail record of ModifyTargetGroupAttributes on an HTTP target group of IP targets,
     * captured in 2026, answers these fourteen attributes; only deregistration_delay was sent.
     */
    @Test
    void anApplicationTargetGroupReportsEveryAttributeAwsAnswersForIt() {
        String tgArn = createTargetGroup("attrs-http-ip-tg", "HTTP", "ip", createVpc("10.122.0.0/16"));

        describeTargetGroupAttributes(tgArn)
            .body(TG_ATTRIBUTES + ".Key", containsInAnyOrder(
                    "deregistration_delay.timeout_seconds",
                    "stickiness.enabled",
                    "stickiness.type",
                    "stickiness.lb_cookie.duration_seconds",
                    "stickiness.app_cookie.duration_seconds",
                    "stickiness.app_cookie.cookie_name",
                    "slow_start.duration_seconds",
                    "load_balancing.algorithm.type",
                    "load_balancing.algorithm.anomaly_mitigation",
                    "load_balancing.cross_zone.enabled",
                    "target_group_health.dns_failover.minimum_healthy_targets.count",
                    "target_group_health.dns_failover.minimum_healthy_targets.percentage",
                    "target_group_health.unhealthy_state_routing.minimum_healthy_targets.count",
                    "target_group_health.unhealthy_state_routing.minimum_healthy_targets.percentage"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'load_balancing.algorithm.anomaly_mitigation' }.Value",
                    equalTo("off"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'target_group_health.dns_failover.minimum_healthy_targets.count' }.Value",
                    equalTo("1"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'target_group_health.dns_failover.minimum_healthy_targets.percentage' }.Value",
                    equalTo("off"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'target_group_health.unhealthy_state_routing.minimum_healthy_targets.count' }.Value",
                    equalTo("1"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'target_group_health.unhealthy_state_routing.minimum_healthy_targets.percentage' }.Value",
                    equalTo("off"));
    }

    /** The target group health attributes belong to Network Load Balancers too; the algorithm does not. */
    @Test
    void aTcpTargetGroupReportsTheTargetGroupHealthDefaults() {
        String tgArn = createTargetGroup("attrs-tcp-health-tg", "TCP", "instance", createVpc("10.123.0.0/16"));

        describeTargetGroupAttributes(tgArn)
            .body(TG_ATTRIBUTES + ".find { it.Key == 'target_group_health.dns_failover.minimum_healthy_targets.count' }.Value",
                    equalTo("1"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'target_group_health.dns_failover.minimum_healthy_targets.percentage' }.Value",
                    equalTo("off"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'target_group_health.unhealthy_state_routing.minimum_healthy_targets.count' }.Value",
                    equalTo("1"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'target_group_health.unhealthy_state_routing.minimum_healthy_targets.percentage' }.Value",
                    equalTo("off"))
            .body(TG_ATTRIBUTES + ".Key", not(hasItem("load_balancing.algorithm.anomaly_mitigation")));
    }

    /** A Lambda target group keeps its one attribute: target group health is for instances and IPs. */
    @Test
    void aLambdaTargetGroupReportsOnlyItsOneAttribute() {
        String tgArn = given()
            .formParam("Action", "CreateTargetGroup")
            .formParam("Version", "2015-12-01")
            .formParam("Name", "attrs-lambda-tg")
            .formParam("TargetType", "lambda")
            .header("Authorization", AUTH)
        .when().post("/")
        .then().statusCode(200)
            .extract().path("CreateTargetGroupResponse.CreateTargetGroupResult.TargetGroups.member.TargetGroupArn");

        describeTargetGroupAttributes(tgArn)
            .body(TG_ATTRIBUTES + ".Key", equalTo("lambda.multi_value_headers.enabled"));
    }

    /**
     * An HTTP listener reports the response header attributes, empty, and the server header on;
     * the mTLS and TLS header names are HTTPS's and the TCP idle timeout is an NLB's.
     */
    @Test
    void anApplicationHttpListenerReportsTheResponseHeaderDefaults() {
        String vpcId = createVpc("10.124.0.0/16");
        String lbArn = createLoadBalancer("attrs-listener-alb", "application", vpcId, "10.124.");
        String listenerArn = createListener(lbArn, "HTTP", "80",
                createTargetGroup("attrs-listener-alb-tg", "HTTP", "ip", vpcId));

        describeListenerAttributes(listenerArn)
            .body(LISTENER_ATTRIBUTES + ".Key", containsInAnyOrder(
                    "routing.http.response.server.enabled",
                    "routing.http.response.strict_transport_security.header_value",
                    "routing.http.response.access_control_allow_origin.header_value",
                    "routing.http.response.access_control_allow_methods.header_value",
                    "routing.http.response.access_control_allow_headers.header_value",
                    "routing.http.response.access_control_allow_credentials.header_value",
                    "routing.http.response.access_control_expose_headers.header_value",
                    "routing.http.response.access_control_max_age.header_value",
                    "routing.http.response.content_security_policy.header_value",
                    "routing.http.response.x_content_type_options.header_value",
                    "routing.http.response.x_frame_options.header_value"))
            .body(LISTENER_ATTRIBUTES + ".find { it.Key == 'routing.http.response.server.enabled' }.Value",
                    equalTo("true"))
            .body(LISTENER_ATTRIBUTES + ".find { it.Key == 'routing.http.response.strict_transport_security.header_value' }.Value",
                    equalTo(""));
    }

    @Test
    void aModifiedListenerAttributeWinsOverItsDefaultAndTheRestStillReport() {
        String vpcId = createVpc("10.125.0.0/16");
        String lbArn = createLoadBalancer("attrs-listener-mod", "application", vpcId, "10.125.");
        String listenerArn = createListener(lbArn, "HTTP", "80",
                createTargetGroup("attrs-listener-mod-tg", "HTTP", "ip", vpcId));

        given()
            .formParam("Action", "ModifyListenerAttributes")
            .formParam("ListenerArn", listenerArn)
            .formParam("Attributes.member.1.Key", "routing.http.response.server.enabled")
            .formParam("Attributes.member.1.Value", "false")
            .header("Authorization", AUTH)
        .when().post("/")
        .then().statusCode(200);

        describeListenerAttributes(listenerArn)
            .body(LISTENER_ATTRIBUTES + ".find { it.Key == 'routing.http.response.server.enabled' }.Value",
                    equalTo("false"))
            .body(LISTENER_ATTRIBUTES + ".find { it.Key == 'routing.http.response.x_frame_options.header_value' }.Value",
                    equalTo(""));
    }

    @Test
    void aNetworkTcpListenerReportsTheTcpIdleTimeoutDefault() {
        String vpcId = createVpc("10.126.0.0/16");
        String lbArn = createLoadBalancer("attrs-listener-nlb", "network", vpcId, "10.126.");
        String listenerArn = createListener(lbArn, "TCP", "80",
                createTargetGroup("attrs-listener-nlb-tg", "TCP", "ip", vpcId));

        describeListenerAttributes(listenerArn)
            .body(LISTENER_ATTRIBUTES + ".Key", equalTo("tcp.idle_timeout.seconds"))
            .body(LISTENER_ATTRIBUTES + ".Value", equalTo("350"));
    }

    @Test
    void aGatewayListenerReportsItsTcpDefaults() {
        String lbArn = createLoadBalancer("attrs-listener-gwlb", "gateway", "10.127.");
        String listenerArn = given()
            .formParam("Action", "CreateListener")
            .formParam("LoadBalancerArn", lbArn)
            .formParam("DefaultActions.member.1.Type", "fixed-response")
            .formParam("DefaultActions.member.1.FixedResponseConfig.StatusCode", "200")
            .header("Authorization", AUTH)
        .when().post("/")
        .then().statusCode(200)
            .extract().path("CreateListenerResponse.CreateListenerResult.Listeners.member.ListenerArn");

        describeListenerAttributes(listenerArn)
            .body(LISTENER_ATTRIBUTES + ".Key", containsInAnyOrder(
                    "tcp.idle_timeout.seconds", "send_tcp_reset.on_idle_timeout.enabled"))
            .body(LISTENER_ATTRIBUTES + ".find { it.Key == 'tcp.idle_timeout.seconds' }.Value", equalTo("350"))
            .body(LISTENER_ATTRIBUTES + ".find { it.Key == 'send_tcp_reset.on_idle_timeout.enabled' }.Value",
                    equalTo("false"));
    }

    private String createTargetGroup(String name, String protocol, String protocolVersion, String targetType,
                                     String port, String vpcId) {
        RequestSpecification request = given()
            .formParam("Action", "CreateTargetGroup")
            .formParam("Version", "2015-12-01")
            .formParam("Name", name)
            .formParam("Protocol", protocol)
            .formParam("Port", port)
            .formParam("TargetType", targetType)
            .formParam("VpcId", vpcId)
            .header("Authorization", AUTH);
        if (protocolVersion != null) {
            request.formParam("ProtocolVersion", protocolVersion);
        }
        return request
        .when().post("/")
        .then().statusCode(200)
            .extract().path("CreateTargetGroupResponse.CreateTargetGroupResult.TargetGroups.member.TargetGroupArn");
    }

    /**
     * TargetGroupAttribute: client IP preservation "is disabled if the target group type is IP address and the
     * target group protocol is TCP or TLS"; connection termination on deregistration defaults to false but for
     * UDP and TCP_UDP; unhealthy connection termination defaults to true and its draining interval to 0.
     */
    @Test
    void aTcpTargetGroupOfIpTargetsReportsTheNetworkOnlyDefaults() {
        String tgArn = createTargetGroup("attrs-nlb-tcp-ip-tg", "TCP", "ip", createVpc("10.128.0.0/16"));

        describeTargetGroupAttributes(tgArn)
            .body(TG_ATTRIBUTES + ".Key", containsInAnyOrder(
                    "deregistration_delay.timeout_seconds",
                    "deregistration_delay.connection_termination.enabled",
                    "stickiness.enabled",
                    "stickiness.type",
                    "load_balancing.cross_zone.enabled",
                    "preserve_client_ip.enabled",
                    "proxy_protocol_v2.enabled",
                    "target_health_state.unhealthy.connection_termination.enabled",
                    "target_health_state.unhealthy.draining_interval_seconds",
                    "target_group_health.dns_failover.minimum_healthy_targets.count",
                    "target_group_health.dns_failover.minimum_healthy_targets.percentage",
                    "target_group_health.unhealthy_state_routing.minimum_healthy_targets.count",
                    "target_group_health.unhealthy_state_routing.minimum_healthy_targets.percentage"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'preserve_client_ip.enabled' }.Value", equalTo("false"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'deregistration_delay.connection_termination.enabled' }.Value",
                    equalTo("false"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'target_health_state.unhealthy.connection_termination.enabled' }.Value",
                    equalTo("true"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'target_health_state.unhealthy.draining_interval_seconds' }.Value",
                    equalTo("0"));
    }

    @Test
    void aTcpTargetGroupOfInstancesPreservesTheClientIp() {
        String tgArn = createTargetGroup("attrs-nlb-tcp-inst-tg", "TCP", "instance", createVpc("10.129.0.0/16"));

        describeTargetGroupAttributes(tgArn)
            .body(TG_ATTRIBUTES + ".find { it.Key == 'preserve_client_ip.enabled' }.Value", equalTo("true"));
    }

    /**
     * A UDP target group preserves the client IP and terminates connections on deregistration. Unhealthy
     * connection termination "can't be enabled for UDP and TCP_UDP target groups", so its default of true is
     * not reported for one.
     */
    @Test
    void aUdpTargetGroupPreservesTheClientIpAndTerminatesOnDeregistration() {
        String tgArn = createTargetGroup("attrs-nlb-udp-ip-tg", "UDP", "ip", createVpc("10.130.0.0/16"));

        describeTargetGroupAttributes(tgArn)
            .body(TG_ATTRIBUTES + ".find { it.Key == 'preserve_client_ip.enabled' }.Value", equalTo("true"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'deregistration_delay.connection_termination.enabled' }.Value",
                    equalTo("true"))
            .body(TG_ATTRIBUTES + ".Key", not(hasItem("target_health_state.unhealthy.connection_termination.enabled")))
            .body(TG_ATTRIBUTES + ".Key", not(hasItem("target_health_state.unhealthy.draining_interval_seconds")));
    }

    /**
     * A Gateway Load Balancer's GENEVE target group has the target failover and TCP reset attributes, and none
     * of those TargetGroupAttribute lists for Application and Network Load Balancers only.
     */
    @Test
    void aGeneveTargetGroupReportsTheGatewayDefaults() {
        String tgArn = createTargetGroup("attrs-gwlb-tg", "GENEVE", null, "instance", "6081",
                createVpc("10.131.0.0/16"));

        describeTargetGroupAttributes(tgArn)
            .body(TG_ATTRIBUTES + ".Key", containsInAnyOrder(
                    "deregistration_delay.timeout_seconds",
                    "stickiness.enabled",
                    "stickiness.type",
                    "target_failover.on_deregistration",
                    "target_failover.on_unhealthy",
                    "send_tcp_reset.on_unhealthy.enabled",
                    "send_tcp_reset.on_deregistration.enabled"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'target_failover.on_deregistration' }.Value",
                    equalTo("no_rebalance"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'target_failover.on_unhealthy' }.Value", equalTo("no_rebalance"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'send_tcp_reset.on_unhealthy.enabled' }.Value", equalTo("false"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'send_tcp_reset.on_deregistration.enabled' }.Value",
                    equalTo("false"));
    }

    /** The WAF inspection behavior is an HTTP2 target group's; RST_STREAM forwarding an HTTP2 or gRPC one's. */
    @Test
    void anHttp2TargetGroupReportsItsHttp2Defaults() {
        String tgArn = createTargetGroup("attrs-http2-tg", "HTTPS", "HTTP2", "ip", "443",
                createVpc("10.132.0.0/16"));

        describeTargetGroupAttributes(tgArn)
            .body(TG_ATTRIBUTES + ".find { it.Key == 'waf.http2.traffic_inspection_behavior' }.Value",
                    equalTo("inspect_immediately"))
            .body(TG_ATTRIBUTES + ".find { it.Key == 'routing.http2.rst_stream_error_forwarding.enabled' }.Value",
                    equalTo("false"));
    }

    @Test
    void aGrpcTargetGroupReportsRstStreamForwardingAlone() {
        String tgArn = createTargetGroup("attrs-grpc-tg", "HTTP", "GRPC", "instance", "80",
                createVpc("10.133.0.0/16"));

        describeTargetGroupAttributes(tgArn)
            .body(TG_ATTRIBUTES + ".find { it.Key == 'routing.http2.rst_stream_error_forwarding.enabled' }.Value",
                    equalTo("false"))
            .body(TG_ATTRIBUTES + ".Key", not(hasItem("waf.http2.traffic_inspection_behavior")));
    }

    private ValidatableResponse modifyListenerAttribute(String listenerArn, String key, String value) {
        return given()
            .formParam("Action", "ModifyListenerAttributes")
            .formParam("ListenerArn", listenerArn)
            .formParam("Attributes.member.1.Key", key)
            .formParam("Attributes.member.1.Value", value)
            .header("Authorization", AUTH)
        .when().post("/")
        .then();
    }

    /**
     * ListenerAttribute names the load balancer type each key belongs to; the user guides narrow the TCP idle
     * timeout to TCP and GENEVE listeners and the mTLS and TLS header names to HTTPS listeners. A key the
     * listener does not have is refused with InvalidConfigurationRequest, the error ModifyListenerAttributes
     * documents for a configuration that is not valid, and nothing is stored.
     */
    @Test
    void anHttpListenerRefusesTheKeysOfOtherListenerTypes() {
        String vpcId = createVpc("10.134.0.0/16");
        String lbArn = createLoadBalancer("attrs-keys-alb", "application", vpcId, "10.134.");
        String listenerArn = createListener(lbArn, "HTTP", "80",
                createTargetGroup("attrs-keys-alb-tg", "HTTP", "ip", vpcId));

        for (String key : new String[] {
                "tcp.idle_timeout.seconds",
                "send_tcp_reset.on_idle_timeout.enabled",
                "routing.http.request.x_amzn_tls_version.header_name",
                "no.such.attribute"}) {
            modifyListenerAttribute(listenerArn, key, "120")
                .statusCode(400)
                .body("ErrorResponse.Error.Code", equalTo("InvalidConfigurationRequest"));
        }

        given()
            .formParam("Action", "ModifyListenerAttributes")
            .formParam("ListenerArn", listenerArn)
            .formParam("Attributes.member.1.Key", "routing.http.response.server.enabled")
            .formParam("Attributes.member.1.Value", "false")
            .formParam("Attributes.member.2.Key", "tcp.idle_timeout.seconds")
            .formParam("Attributes.member.2.Value", "120")
            .header("Authorization", AUTH)
        .when().post("/")
        .then().statusCode(400)
            .body("ErrorResponse.Error.Code", equalTo("InvalidConfigurationRequest"));

        describeListenerAttributes(listenerArn)
            .body(LISTENER_ATTRIBUTES + ".find { it.Key == 'routing.http.response.server.enabled' }.Value",
                    equalTo("true"))
            .body(LISTENER_ATTRIBUTES + ".Key", not(hasItem("tcp.idle_timeout.seconds")));
    }

    @Test
    void aTcpListenerRefusesTheApplicationAndGatewayKeys() {
        String vpcId = createVpc("10.135.0.0/16");
        String lbArn = createLoadBalancer("attrs-keys-nlb", "network", vpcId, "10.135.");
        String listenerArn = createListener(lbArn, "TCP", "80",
                createTargetGroup("attrs-keys-nlb-tg", "TCP", "ip", vpcId));

        modifyListenerAttribute(listenerArn, "routing.http.response.server.enabled", "false")
            .statusCode(400)
            .body("ErrorResponse.Error.Code", equalTo("InvalidConfigurationRequest"));
        modifyListenerAttribute(listenerArn, "send_tcp_reset.on_idle_timeout.enabled", "true")
            .statusCode(400)
            .body("ErrorResponse.Error.Code", equalTo("InvalidConfigurationRequest"));
        modifyListenerAttribute(listenerArn, "tcp.idle_timeout.seconds", "120").statusCode(200);
    }

    @Test
    void aUdpListenerRefusesTheTcpIdleTimeout() {
        String vpcId = createVpc("10.136.0.0/16");
        String lbArn = createLoadBalancer("attrs-keys-nlb-udp", "network", vpcId, "10.136.");
        String listenerArn = createListener(lbArn, "UDP", "53",
                createTargetGroup("attrs-keys-nlb-udp-tg", "UDP", "ip", vpcId));

        modifyListenerAttribute(listenerArn, "tcp.idle_timeout.seconds", "120")
            .statusCode(400)
            .body("ErrorResponse.Error.Code", equalTo("InvalidConfigurationRequest"));
    }

    @Test
    void aGatewayListenerAcceptsItsTcpResetAndRefusesTheApplicationKeys() {
        String lbArn = createLoadBalancer("attrs-keys-gwlb", "gateway", "10.137.");
        String listenerArn = given()
            .formParam("Action", "CreateListener")
            .formParam("LoadBalancerArn", lbArn)
            .formParam("DefaultActions.member.1.Type", "fixed-response")
            .formParam("DefaultActions.member.1.FixedResponseConfig.StatusCode", "200")
            .header("Authorization", AUTH)
        .when().post("/")
        .then().statusCode(200)
            .extract().path("CreateListenerResponse.CreateListenerResult.Listeners.member.ListenerArn");

        modifyListenerAttribute(listenerArn, "send_tcp_reset.on_idle_timeout.enabled", "true").statusCode(200);
        modifyListenerAttribute(listenerArn, "routing.http.response.server.enabled", "false")
            .statusCode(400)
            .body("ErrorResponse.Error.Code", equalTo("InvalidConfigurationRequest"));
    }
}
