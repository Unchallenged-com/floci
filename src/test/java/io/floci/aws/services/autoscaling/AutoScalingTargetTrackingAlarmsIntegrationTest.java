package io.floci.aws.services.autoscaling;

import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.autoscaling.AutoScalingClient;
import software.amazon.awssdk.services.autoscaling.model.Alarm;
import software.amazon.awssdk.services.autoscaling.model.MetricType;
import software.amazon.awssdk.services.autoscaling.model.PutScalingPolicyResponse;
import software.amazon.awssdk.services.autoscaling.model.ScalingPolicy;
import software.amazon.awssdk.services.cloudwatch.CloudWatchClient;
import software.amazon.awssdk.services.cloudwatch.model.ComparisonOperator;
import software.amazon.awssdk.services.cloudwatch.model.Dimension;
import software.amazon.awssdk.services.cloudwatch.model.MetricAlarm;

import java.util.List;
import java.util.UUID;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;

/**
 * A target tracking policy creates the two CloudWatch alarms that scale its group, as the EC2 Auto Scaling User Guide
 * says: put-scaling-policy "returns the ARNs and names of the two CloudWatch alarms created on your behalf",
 * {@code TargetTracking-my-asg-AlarmHigh-<id>} and {@code TargetTracking-my-asg-AlarmLow-<id>}
 * (https://docs.aws.amazon.com/autoscaling/ec2/userguide/policy_creating.html), DescribePolicies lists them, and
 * "Deleting a target tracking scaling policy also deletes any associated CloudWatch alarms"
 * (https://docs.aws.amazon.com/autoscaling/ec2/userguide/deleting-scaling-policy.html), as deleting its group does.
 */
@QuarkusTest
class AutoScalingTargetTrackingAlarmsIntegrationTest {

    private static final String ACCOUNT = "000000000000";
    private static final String UUID_PATTERN = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

    private AutoScalingClient scaling;
    private CloudWatchClient cloudWatch;
    private String group;

    @BeforeEach
    void createGroup() {
        scaling = AwsTestClients.create(AutoScalingClient.builder(), ACCOUNT, Region.US_EAST_1);
        cloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT, Region.US_EAST_1);
        group = "tt-" + UUID.randomUUID().toString().substring(0, 12);
        scaling.createLaunchConfiguration(request -> request.launchConfigurationName(group)
                .imageId("ami-12345678").instanceType("t3.micro"));
        scaling.createAutoScalingGroup(request -> request.autoScalingGroupName(group)
                .launchConfigurationName(group).minSize(0).maxSize(1).desiredCapacity(0)
                .availabilityZones("us-east-1a"));
    }

    @AfterEach
    void deleteGroup() {
        try {
            scaling.deleteAutoScalingGroup(request -> request.autoScalingGroupName(group).forceDelete(true));
        } catch (RuntimeException alreadyDeleted) {
            // A test that deleted the group itself leaves nothing to delete.
        }
        scaling.deleteLaunchConfiguration(request -> request.launchConfigurationName(group));
        scaling.close();
        cloudWatch.close();
    }

    @Test
    void aTargetTrackingPolicyAnswersItsHighAndLowAlarms() {
        PutScalingPolicyResponse policy = putCpuPolicy(50.0);

        assertThat(policy.alarms(), hasSize(2));
        assertThat(policy.alarms().get(0).alarmName(),
                matchesPattern("TargetTracking-" + group + "-AlarmHigh-" + UUID_PATTERN));
        assertThat(policy.alarms().get(1).alarmName(),
                matchesPattern("TargetTracking-" + group + "-AlarmLow-" + UUID_PATTERN));
        for (Alarm alarm : policy.alarms()) {
            assertThat(alarm.alarmARN(), equalTo("arn:aws:cloudwatch:us-east-1:" + ACCOUNT + ":alarm:"
                    + alarm.alarmName()));
        }
    }

    @Test
    void describePoliciesListsThePolicysAlarms() {
        PutScalingPolicyResponse policy = putCpuPolicy(50.0);

        List<ScalingPolicy> described = scaling.describePolicies(request -> request.autoScalingGroupName(group))
                .scalingPolicies();

        assertThat(described, hasSize(1));
        assertThat(described.get(0).alarms(), equalTo(policy.alarms()));
    }

    @Test
    void theAlarmsWatchTheGroupsMetricAndInvokeThePolicy() {
        PutScalingPolicyResponse policy = putCpuPolicy(50.0);

        List<MetricAlarm> alarms = cloudWatch.describeAlarms(request -> request.alarmNames(names(policy)))
                .metricAlarms();

        assertThat(alarms, hasSize(2));
        for (MetricAlarm alarm : alarms) {
            assertThat(alarm.namespace(), equalTo("AWS/EC2"));
            assertThat(alarm.metricName(), equalTo("CPUUtilization"));
            assertThat(alarm.dimensions(), contains(Dimension.builder().name("AutoScalingGroupName").value(group)
                    .build()));
            assertThat(alarm.threshold(), equalTo(50.0));
            assertThat(alarm.alarmActions(), contains(policy.policyARN()));
        }
        MetricAlarm high = alarm(alarms, policy.alarms().get(0).alarmName());
        MetricAlarm low = alarm(alarms, policy.alarms().get(1).alarmName());
        assertThat(high.comparisonOperator(), equalTo(ComparisonOperator.GREATER_THAN_THRESHOLD));
        assertThat(low.comparisonOperator(), equalTo(ComparisonOperator.LESS_THAN_THRESHOLD));
    }

    @Test
    void updatingThePolicyReplacesItsAlarms() {
        PutScalingPolicyResponse first = putCpuPolicy(50.0);
        PutScalingPolicyResponse second = putCpuPolicy(60.0);

        assertThat(second.alarms(), hasSize(2));
        assertThat(names(second), everyItem(not(equalTo(names(first).get(0)))));
        assertThat(cloudWatch.describeAlarms(request -> request.alarmNames(names(first))).metricAlarms(), empty());
        assertThat(cloudWatch.describeAlarms(request -> request.alarmNames(names(second))).metricAlarms(),
                hasSize(2));
    }

    @Test
    void aSimplePolicyInPlaceOfATargetTrackingOneDeletesItsAlarms() {
        PutScalingPolicyResponse tracking = putCpuPolicy(50.0);
        assertThat(cloudWatch.describeAlarms(request -> request.alarmNames(names(tracking))).metricAlarms(),
                hasSize(2));

        PutScalingPolicyResponse simple = scaling.putScalingPolicy(request -> request.autoScalingGroupName(group)
                .policyName("cpu").policyType("SimpleScaling").adjustmentType("ExactCapacity")
                .scalingAdjustment(1));

        assertThat(simple.alarms(), empty());
        assertThat(cloudWatch.describeAlarms(request -> request.alarmNames(names(tracking))).metricAlarms(),
                empty());
    }

    @Test
    void deletingThePolicyDeletesItsAlarms() {
        PutScalingPolicyResponse policy = putCpuPolicy(50.0);
        assertThat(cloudWatch.describeAlarms(request -> request.alarmNames(names(policy))).metricAlarms(),
                hasSize(2));

        scaling.deletePolicy(request -> request.autoScalingGroupName(group).policyName("cpu"));

        assertThat(cloudWatch.describeAlarms(request -> request.alarmNames(names(policy))).metricAlarms(), empty());
    }

    @Test
    void deletingThePolicyLeavesTheAlarmsOfTheSameNamedPolicyOnAnotherGroupOrInAnotherRegion() {
        String otherGroup = group + "-other";
        createGroup(scaling, otherGroup, "us-east-1a");
        try (AutoScalingClient westScaling = AwsTestClients.create(AutoScalingClient.builder(), ACCOUNT,
                Region.US_WEST_2);
             CloudWatchClient westCloudWatch = AwsTestClients.create(CloudWatchClient.builder(), ACCOUNT,
                     Region.US_WEST_2)) {
            createGroup(westScaling, group, "us-west-2a");
            try {
                PutScalingPolicyResponse policy = putCpuPolicy(50.0);
                PutScalingPolicyResponse otherGroupPolicy = putCpuPolicy(scaling, otherGroup);
                PutScalingPolicyResponse westPolicy = putCpuPolicy(westScaling, group);

                scaling.deletePolicy(request -> request.autoScalingGroupName(group).policyName("cpu"));

                assertThat(cloudWatch.describeAlarms(request -> request.alarmNames(names(policy))).metricAlarms(),
                        empty());
                assertThat(cloudWatch.describeAlarms(request -> request.alarmNames(names(otherGroupPolicy)))
                        .metricAlarms(), hasSize(2));
                assertThat(westCloudWatch.describeAlarms(request -> request.alarmNames(names(westPolicy)))
                        .metricAlarms(), hasSize(2));
            } finally {
                deleteGroup(westScaling, group);
                deleteGroup(scaling, otherGroup);
            }
        }
    }

    @Test
    void deletingTheGroupDeletesItsPolicysAlarms() {
        PutScalingPolicyResponse policy = putCpuPolicy(50.0);
        assertThat(cloudWatch.describeAlarms(request -> request.alarmNames(names(policy))).metricAlarms(),
                hasSize(2));

        scaling.deleteAutoScalingGroup(request -> request.autoScalingGroupName(group).forceDelete(true));

        assertThat(cloudWatch.describeAlarms(request -> request.alarmNames(names(policy))).metricAlarms(), empty());
    }

    private static void createGroup(AutoScalingClient client, String name, String zone) {
        client.createLaunchConfiguration(request -> request.launchConfigurationName(name)
                .imageId("ami-12345678").instanceType("t3.micro"));
        client.createAutoScalingGroup(request -> request.autoScalingGroupName(name)
                .launchConfigurationName(name).minSize(0).maxSize(1).desiredCapacity(0)
                .availabilityZones(zone));
    }

    private static void deleteGroup(AutoScalingClient client, String name) {
        client.deleteAutoScalingGroup(request -> request.autoScalingGroupName(name).forceDelete(true));
        client.deleteLaunchConfiguration(request -> request.launchConfigurationName(name));
    }

    private static PutScalingPolicyResponse putCpuPolicy(AutoScalingClient client, String name) {
        return client.putScalingPolicy(request -> request.autoScalingGroupName(name).policyName("cpu")
                .policyType("TargetTrackingScaling")
                .targetTrackingConfiguration(configuration -> configuration.targetValue(50.0)
                        .predefinedMetricSpecification(metric -> metric
                                .predefinedMetricType(MetricType.ASG_AVERAGE_CPU_UTILIZATION))));
    }

    private PutScalingPolicyResponse putCpuPolicy(double target) {
        return scaling.putScalingPolicy(request -> request.autoScalingGroupName(group).policyName("cpu")
                .policyType("TargetTrackingScaling")
                .targetTrackingConfiguration(configuration -> configuration.targetValue(target)
                        .predefinedMetricSpecification(metric -> metric
                                .predefinedMetricType(MetricType.ASG_AVERAGE_CPU_UTILIZATION))));
    }

    private static List<String> names(PutScalingPolicyResponse policy) {
        return policy.alarms().stream().map(Alarm::alarmName).toList();
    }

    private static MetricAlarm alarm(List<MetricAlarm> alarms, String name) {
        return alarms.stream().filter(alarm -> alarm.alarmName().equals(name)).findFirst().orElseThrow();
    }
}
