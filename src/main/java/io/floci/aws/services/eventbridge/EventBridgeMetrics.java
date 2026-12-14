package io.floci.aws.services.eventbridge;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.services.cloudwatch.metrics.CloudWatchMetricsService;
import io.floci.aws.services.cloudwatch.metrics.MinuteMetricsPublisher;
import io.floci.aws.services.cloudwatch.metrics.model.Dimension;
import io.floci.aws.services.cloudwatch.metrics.model.MetricDatum;
import io.floci.aws.services.cloudwatch.metrics.model.VendedResource;
import io.quarkus.runtime.ShutdownEvent;
import io.quarkus.runtime.StartupEvent;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The {@code AWS/Events} CloudWatch metrics of rule matching and target delivery. Each occurrence counts
 * 1 under the rule's account and Region, and the shared minute publisher sends a minute's counts once it
 * ends, as EventBridge sends its metrics every minute. A rule on the default event bus is reported on
 * {@code RuleName} alone and a rule on another bus on {@code EventBusName} and {@code RuleName}, as the
 * EventBridge User Guide describes; the bus and account aggregates go on {@code EventBusName} and on no
 * dimension, for the metrics that document them.
 */
@ApplicationScoped
public class EventBridgeMetrics {

    static final String NAMESPACE = "AWS/Events";
    private static final String DEFAULT_BUS = "default";

    /** What happened to an invocation that failed permanently, as its dead-letter metrics count it. */
    enum DeadLetter {
        NOT_CONFIGURED,
        SENT,
        NOT_SENT
    }

    private record Scope(String accountId, String region) {
    }

    private record Counter(String metricName, List<Dimension> dimensions) {
    }

    private record Batch(Scope scope, Map<Counter, Long> counts) {
    }

    private record Rule(Scope scope, String busName, String ruleName) {

        List<Dimension> rule() {
            return DEFAULT_BUS.equals(busName)
                    ? List.of(new Dimension("RuleName", ruleName))
                    : List.of(new Dimension("EventBusName", busName), new Dimension("RuleName", ruleName));
        }

        List<Dimension> bus() {
            return List.of(new Dimension("EventBusName", busName));
        }
    }

    private final boolean enabled;
    private final MinuteMetricsPublisher<Batch> publisher;
    /** The counts since the last publication, by account and Region; guarded by this. */
    private Map<Scope, Map<Counter, Long>> counts = new HashMap<>();

    @Inject
    public EventBridgeMetrics(CloudWatchMetricsService cloudWatch, EmulatorConfig config) {
        this(cloudWatch, config.services().eventbridge().enabled() && config.services().cloudwatchmetrics().enabled(),
                config.services().cloudwatchmetrics().maxStoredDatapoints());
    }

    EventBridgeMetrics(CloudWatchMetricsService cloudWatch, boolean enabled, int maxStoredDatapoints) {
        this.enabled = enabled;
        this.publisher = new MinuteMetricsPublisher<>(cloudWatch, NAMESPACE, enabled, maxStoredDatapoints) {
            @Override
            protected List<Batch> collectTargets(Instant now) {
                return drain();
            }

            @Override
            protected List<MetricDatum> collectDatums(Batch batch, long timestampSeconds) {
                List<MetricDatum> datums = new ArrayList<>();
                batch.counts().forEach((counter, count) -> {
                    MetricDatum datum = MetricDatum.of(counter.metricName(), "Count", count, counter.dimensions(),
                            timestampSeconds);
                    datum.setSampleCount(count);
                    datum.setSum(count);
                    datum.setMinimum(1);
                    datum.setMaximum(1);
                    datums.add(datum);
                });
                return datums;
            }

            @Override
            protected String accountId(Batch batch) {
                return batch.scope().accountId();
            }

            @Override
            protected String region(Batch batch) {
                return batch.scope().region();
            }

            @Override
            protected String targetName(Batch batch) {
                return "event rules";
            }

            // A batch holds the counts of every rule and bus of an account and Region, no one resource, so OTel
            // enrichment has none to republish them for.
            @Override
            protected VendedResource resource(Batch batch) {
                return null;
            }
        };
    }

    static EventBridgeMetrics disabled() {
        return new EventBridgeMetrics(null, false, 0);
    }

    void onStart(@Observes StartupEvent ignored) {
        publisher.start();
    }

    void onStop(@Observes @Priority(1000) ShutdownEvent ignored) {
        publisher.stop();
    }

    /** Publishes the counts of the minute that ended before {@code now}. */
    void publish(Instant now) {
        publisher.publish(now);
    }

    /** One event that matched the rules {@code ruleArns}, all on the bus it was put on. */
    void matched(List<String> ruleArns) {
        List<Rule> rules = new ArrayList<>();
        for (String ruleArn : ruleArns) {
            Rule rule = rule(ruleArn);
            if (rule != null) {
                rules.add(rule);
            }
        }
        if (rules.isEmpty()) {
            return;
        }
        List<Counter> counters = new ArrayList<>();
        counters.add(new Counter("MatchedEvents", rules.getFirst().bus()));
        for (Rule rule : rules) {
            counters.add(new Counter("MatchedEvents", rule.rule()));
            addEverywhere(counters, "TriggeredRules", rule);
        }
        count(rules.getFirst().scope(), counters);
    }

    /** An attempt that delivered the event: the invocation is complete. */
    void attemptSucceeded(String ruleArn, boolean retry) {
        Rule rule = rule(ruleArn);
        if (rule == null) {
            return;
        }
        List<Counter> counters = attemptCounters(rule, retry);
        addEverywhere(counters, "SuccessfulInvocationAttempts", rule);
        counters.add(new Counter("Invocations", rule.rule()));
        counters.add(new Counter("Invocations", List.of()));
        count(rule.scope(), counters);
    }

    /** An attempt that did not deliver the event, whether it is retried or not. */
    void attemptFailed(String ruleArn, boolean retry) {
        Rule rule = rule(ruleArn);
        if (rule != null) {
            count(rule.scope(), attemptCounters(rule, retry));
        }
    }

    /** An invocation that failed permanently: no attempt is left. */
    void invocationFailed(String ruleArn, DeadLetter deadLetter) {
        Rule rule = rule(ruleArn);
        if (rule == null) {
            return;
        }
        List<Counter> counters = new ArrayList<>();
        counters.add(new Counter("Invocations", rule.rule()));
        counters.add(new Counter("Invocations", List.of()));
        counters.add(new Counter("FailedInvocations", rule.rule()));
        if (deadLetter == DeadLetter.SENT) {
            counters.add(new Counter("InvocationsSentToDlq", rule.rule()));
        } else if (deadLetter == DeadLetter.NOT_SENT) {
            counters.add(new Counter("InvocationsFailedToBeSentToDlq", rule.rule()));
        }
        count(rule.scope(), counters);
    }

    private static List<Counter> attemptCounters(Rule rule, boolean retry) {
        List<Counter> counters = new ArrayList<>();
        addEverywhere(counters, "InvocationAttempts", rule);
        if (retry) {
            addEverywhere(counters, "RetryInvocationAttempts", rule);
        }
        return counters;
    }

    /** A metric documented on the rule, its bus and no dimension. */
    private static void addEverywhere(List<Counter> counters, String metricName, Rule rule) {
        counters.add(new Counter(metricName, rule.rule()));
        counters.add(new Counter(metricName, rule.bus()));
        counters.add(new Counter(metricName, List.of()));
    }

    /** The rule's account, Region, bus and name, from {@code arn:aws:events:<region>:<account>:rule/[<bus>/]<name>}. */
    private Rule rule(String ruleArn) {
        if (!enabled || !AwsArnUtils.isArn(ruleArn)) {
            return null;
        }
        AwsArnUtils.Arn arn = AwsArnUtils.parse(ruleArn);
        String resource = arn.resource();
        if (!resource.startsWith("rule/")) {
            return null;
        }
        String path = resource.substring("rule/".length());
        // A rule name has no slash; a partner event bus name does.
        int lastSlash = path.lastIndexOf('/');
        String busName = lastSlash < 0 ? DEFAULT_BUS : path.substring(0, lastSlash);
        return new Rule(new Scope(arn.accountId(), arn.region()), busName, path.substring(lastSlash + 1));
    }

    private synchronized void count(Scope scope, List<Counter> counters) {
        Map<Counter, Long> scoped = counts.computeIfAbsent(scope, ignored -> new HashMap<>());
        for (Counter counter : counters) {
            scoped.merge(counter, 1L, Long::sum);
        }
    }

    private synchronized List<Batch> drain() {
        List<Batch> batches = new ArrayList<>();
        counts.forEach((scope, scoped) -> batches.add(new Batch(scope, scoped)));
        counts = new HashMap<>();
        return batches;
    }
}
