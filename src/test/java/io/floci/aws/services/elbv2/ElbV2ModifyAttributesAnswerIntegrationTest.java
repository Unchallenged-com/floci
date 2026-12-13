package io.floci.aws.services.elbv2;

import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ec2.Ec2Client;
import software.amazon.awssdk.services.elasticloadbalancingv2.ElasticLoadBalancingV2Client;
import software.amazon.awssdk.services.elasticloadbalancingv2.model.LoadBalancerAttribute;
import software.amazon.awssdk.services.elasticloadbalancingv2.model.ProtocolEnum;
import software.amazon.awssdk.services.elasticloadbalancingv2.model.TargetGroupAttribute;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ModifyTargetGroupAttributes and ModifyLoadBalancerAttributes answer every attribute of the resource, with the
 * values in effect after the change, as DescribeTargetGroupAttributes and DescribeLoadBalancerAttributes report
 * them, not only the attributes the request sent.
 */
@QuarkusTest
class ElbV2ModifyAttributesAnswerIntegrationTest {

    @TestHTTPResource("/")
    URI endpoint;

    @Test
    void modifyTargetGroupAttributesAnswersEveryAttributeOfTheTargetGroup() {
        try (Ec2Client ec2 = ec2(); ElasticLoadBalancingV2Client elb = elb()) {
            String vpcId = ec2.createVpc(r -> r.cidrBlock("10.131.0.0/16")).vpc().vpcId();
            String targetGroupArn = elb.createTargetGroup(r -> r.name("answer-" + suffix())
                    .protocol(ProtocolEnum.HTTP).port(80).vpcId(vpcId)).targetGroups().getFirst().targetGroupArn();

            List<TargetGroupAttribute> answered = elb.modifyTargetGroupAttributes(r -> r
                    .targetGroupArn(targetGroupArn)
                    .attributes(TargetGroupAttribute.builder().key("deregistration_delay.timeout_seconds")
                            .value("5").build())).attributes();

            Map<String, String> described = elb.describeTargetGroupAttributes(r -> r.targetGroupArn(targetGroupArn))
                    .attributes().stream().collect(Collectors.toMap(TargetGroupAttribute::key,
                            TargetGroupAttribute::value));
            assertTrue(described.size() > 1);
            assertEquals("5", described.get("deregistration_delay.timeout_seconds"));
            assertEquals(described, answered.stream().collect(Collectors.toMap(TargetGroupAttribute::key,
                    TargetGroupAttribute::value)));
        }
    }

    @Test
    void modifyLoadBalancerAttributesAnswersEveryAttributeOfTheLoadBalancer() {
        try (Ec2Client ec2 = ec2(); ElasticLoadBalancingV2Client elb = elb()) {
            String vpcId = ec2.createVpc(r -> r.cidrBlock("10.132.0.0/16")).vpc().vpcId();
            String first = ec2.createSubnet(r -> r.vpcId(vpcId).cidrBlock("10.132.1.0/24")
                    .availabilityZone("us-east-1a")).subnet().subnetId();
            String second = ec2.createSubnet(r -> r.vpcId(vpcId).cidrBlock("10.132.2.0/24")
                    .availabilityZone("us-east-1b")).subnet().subnetId();
            String loadBalancerArn = elb.createLoadBalancer(r -> r.name("answer-" + suffix()).subnets(first, second))
                    .loadBalancers().getFirst().loadBalancerArn();

            List<LoadBalancerAttribute> answered = elb.modifyLoadBalancerAttributes(r -> r
                    .loadBalancerArn(loadBalancerArn)
                    .attributes(LoadBalancerAttribute.builder().key("idle_timeout.timeout_seconds")
                            .value("30").build())).attributes();

            Map<String, String> described = elb.describeLoadBalancerAttributes(r -> r.loadBalancerArn(loadBalancerArn))
                    .attributes().stream().collect(Collectors.toMap(LoadBalancerAttribute::key,
                            LoadBalancerAttribute::value));
            assertTrue(described.size() > 1);
            assertEquals("30", described.get("idle_timeout.timeout_seconds"));
            assertEquals(described, answered.stream().collect(Collectors.toMap(LoadBalancerAttribute::key,
                    LoadBalancerAttribute::value)));
        }
    }

    private static String suffix() {
        return UUID.randomUUID().toString().substring(0, 8);
    }

    private Ec2Client ec2() {
        return AwsTestClients.create(Ec2Client.builder(), "test", Region.US_EAST_1, endpoint);
    }

    private ElasticLoadBalancingV2Client elb() {
        return AwsTestClients.create(ElasticLoadBalancingV2Client.builder(), "test", Region.US_EAST_1, endpoint);
    }
}
