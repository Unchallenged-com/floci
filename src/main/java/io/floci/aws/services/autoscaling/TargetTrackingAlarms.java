package io.floci.aws.services.autoscaling;

import io.floci.aws.services.autoscaling.model.ScalingPolicy;
import io.floci.aws.services.cloudwatch.metrics.CloudWatchMetricsService;
import io.floci.aws.services.cloudwatch.metrics.model.AlarmMetricDataQuery;
import io.floci.aws.services.cloudwatch.metrics.model.Dimension;
import io.floci.aws.services.cloudwatch.metrics.model.MetricAlarm;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * The CloudWatch alarms an EC2 Auto Scaling target tracking policy owns. "Amazon EC2 Auto Scaling creates and manages
 * the CloudWatch alarms that invoke scaling events when the metric deviates from the target"
 * (https://docs.aws.amazon.com/autoscaling/ec2/userguide/as-scaling-target-tracking.html), two of them, named
 * {@code TargetTracking-<group>-AlarmHigh-<id>} and {@code TargetTracking-<group>-AlarmLow-<id>}
 * (https://docs.aws.amazon.com/autoscaling/ec2/userguide/policy_creating.html): the group scales out "when CPU
 * exceeds 50 percent" and in "when CPU drops below 50 percent" for a target of 50, so the high alarm is above the
 * target and the low one below it. The period and the evaluation periods are not documented; they are those of
 * Application Auto Scaling's alarms here, one minute, three and fifteen. The alarms watch the policy's metric and
 * invoke the policy; nothing scales the group when they fire.
 */
@ApplicationScoped
public class TargetTrackingAlarms {

    private static final Logger LOG = Logger.getLogger(TargetTrackingAlarms.class);
    private static final String HIGH = "AlarmHigh";
    private static final String LOW = "AlarmLow";
    private static final int PERIOD_SECONDS = 60;
    private static final String EC2_NAMESPACE = "AWS/EC2";
    private static final String GROUP_DIMENSION = "AutoScalingGroupName";

    /**
     * The predefined metrics as the EC2 User Guide's instance metrics publish them per group ("the Amazon EC2 metric
     * {@code CPUUtilization} with the metric dimension {@code AutoScalingGroupName}"), averaged over the group's
     * instances; {@code ALBRequestCountPerTarget}, the load balancer's metric of its target group, is a Sum.
     */
    private static final Map<String, Metric> PREDEFINED = Map.of(
            "ASGAverageCPUUtilization", new Metric(EC2_NAMESPACE, "CPUUtilization", "Average"),
            "ASGAverageNetworkIn", new Metric(EC2_NAMESPACE, "NetworkIn", "Average"),
            "ASGAverageNetworkOut", new Metric(EC2_NAMESPACE, "NetworkOut", "Average"),
            "ALBRequestCountPerTarget", new Metric("AWS/ApplicationELB", "RequestCountPerTarget", "Sum"));

    private record Metric(String namespace, String name, String statistic) {
    }

    private final CloudWatchMetricsService cloudWatch;

    @Inject
    public TargetTrackingAlarms(CloudWatchMetricsService cloudWatch) {
        this.cloudWatch = cloudWatch;
    }

    /** Creates the high and low alarms of {@code policy}, a target tracking policy, and answers them in that order. */
    public List<ScalingPolicy.Alarm> create(ScalingPolicy policy, String region) {
        List<ScalingPolicy.Alarm> alarms = new ArrayList<>();
        for (String suffix : List.of(HIGH, LOW)) {
            MetricAlarm alarm = new MetricAlarm();
            alarm.setAlarmName("TargetTracking-" + policy.getAutoScalingGroupName() + "-" + suffix + "-"
                    + UUID.randomUUID());
            alarm.setAlarmDescription("DO NOT EDIT OR DELETE. For TargetTrackingScaling policy "
                    + policy.getPolicyArn() + ".");
            alarm.setActionsEnabled(true);
            alarm.setAlarmActions(List.of(policy.getPolicyArn()));
            watch(alarm, policy);
            alarm.setEvaluationPeriods(HIGH.equals(suffix) ? 3 : 15);
            alarm.setThreshold(policy.getTargetTrackingConfiguration().getTargetValue() == null ? 0.0d
                    : policy.getTargetTrackingConfiguration().getTargetValue());
            alarm.setComparisonOperator(HIGH.equals(suffix) ? "GreaterThanThreshold" : "LessThanThreshold");
            cloudWatch.putMetricAlarm(alarm, region);
            alarms.add(new ScalingPolicy.Alarm(alarm.getAlarmName(), alarm.getAlarmArn()));
        }
        return alarms;
    }

    /** Deletes the alarms {@code policy} owns, each on its own, so that one CloudWatch refuses leaves the others. */
    public void delete(ScalingPolicy policy, String region) {
        for (ScalingPolicy.Alarm alarm : policy.getAlarms()) {
            try {
                cloudWatch.deleteAlarms(List.of(alarm.getAlarmName()), region);
            } catch (RuntimeException e) {
                // A composite alarm still naming this one keeps it, as CloudWatch keeps it.
                LOG.debugv(e, "Could not delete target tracking alarm {0} in {1}", alarm.getAlarmName(), region);
            }
        }
    }

    private static void watch(MetricAlarm alarm, ScalingPolicy policy) {
        ScalingPolicy.TargetTrackingConfiguration configuration = policy.getTargetTrackingConfiguration();
        ScalingPolicy.CustomizedMetricSpecification customized = configuration.getCustomizedMetricSpecification();
        if (customized != null && !customized.getMetrics().isEmpty()) {
            alarm.setMetrics(queries(customized.getMetrics()));
            return;
        }
        alarm.setPeriod(customized != null && customized.getPeriod() != null ? customized.getPeriod()
                : PERIOD_SECONDS);
        if (customized != null) {
            alarm.setNamespace(customized.getNamespace());
            alarm.setMetricName(customized.getMetricName());
            alarm.setStatistic(customized.getStatistic());
            alarm.setUnit(customized.getUnit());
            alarm.setDimensions(customized.getDimensions().stream()
                    .map(dimension -> new Dimension(dimension.getName(), dimension.getValue())).toList());
            return;
        }
        ScalingPolicy.PredefinedMetricSpecification predefined = configuration.getPredefinedMetricSpecification();
        String type = predefined == null ? null : predefined.getPredefinedMetricType();
        Metric metric = type == null ? null : PREDEFINED.get(type);
        if (metric == null) {
            // A type without a documented metric is watched under its own name rather than another metric's.
            metric = new Metric(EC2_NAMESPACE, type == null ? "CustomizedMetric" : type, "Average");
        }
        alarm.setNamespace(metric.namespace());
        alarm.setMetricName(metric.name());
        alarm.setStatistic(metric.statistic());
        alarm.setDimensions("ALBRequestCountPerTarget".equals(type)
                ? targetGroupDimensions(predefined.getResourceLabel())
                : List.of(new Dimension(GROUP_DIMENSION, policy.getAutoScalingGroupName())));
    }

    private static List<AlarmMetricDataQuery> queries(List<ScalingPolicy.TargetTrackingMetricDataQuery> metrics) {
        List<AlarmMetricDataQuery> queries = new ArrayList<>();
        for (ScalingPolicy.TargetTrackingMetricDataQuery query : metrics) {
            AlarmMetricDataQuery.MetricStat stat = null;
            ScalingPolicy.TargetTrackingMetricStat metricStat = query.getMetricStat();
            if (metricStat != null && metricStat.getMetric() != null) {
                ScalingPolicy.Metric metric = metricStat.getMetric();
                stat = new AlarmMetricDataQuery.MetricStat(
                        new AlarmMetricDataQuery.Metric(metric.getNamespace(), metric.getMetricName(),
                                metric.getDimensions().stream().map(dimension -> new AlarmMetricDataQuery
                                        .MetricDimension(dimension.getName(), dimension.getValue())).toList()),
                        metricStat.getPeriod() != null ? metricStat.getPeriod() : PERIOD_SECONDS,
                        metricStat.getStat(), metricStat.getUnit());
            }
            queries.add(new AlarmMetricDataQuery(query.getId(), query.getExpression(), query.getLabel(),
                    query.getReturnData(), query.getPeriod(), null, stat));
        }
        return queries;
    }

    /**
     * The {@code ResourceLabel} of {@code ALBRequestCountPerTarget} is {@code app/<name>/<id>/targetgroup/<name>/<id>},
     * the load balancer's and the target group's dimension values one after the other.
     */
    private static List<Dimension> targetGroupDimensions(String resourceLabel) {
        int split = resourceLabel == null ? -1 : resourceLabel.indexOf("/targetgroup/");
        return split <= 0 ? List.of() : List.of(
                new Dimension("LoadBalancer", resourceLabel.substring(0, split)),
                new Dimension("TargetGroup", resourceLabel.substring(split + 1)));
    }
}
