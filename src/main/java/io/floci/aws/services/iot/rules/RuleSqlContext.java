package io.floci.aws.services.iot.rules;

/**
 * What a rule can ask about the message beyond its payload: the topic it was published on,
 * the MQTT client that sent it ({@code null} when it did not arrive over MQTT, which
 * {@code clientid()} reports as {@code N/A} as AWS does), the message's trace ID ({@code null}
 * when it did not arrive over MQTT, which {@code traceid()} reports as Undefined as AWS
 * documents), and the account that owns the rule.
 */
public record RuleSqlContext(String topic, String clientId, String traceId, String accountId) {
}
