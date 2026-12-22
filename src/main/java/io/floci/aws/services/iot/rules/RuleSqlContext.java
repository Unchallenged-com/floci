package io.floci.aws.services.iot.rules;

/**
 * What a rule can ask about the message beyond its payload: the topic it was published on,
 * the MQTT client that sent it ({@code null} when it did not arrive over MQTT, which
 * {@code clientid()} reports as {@code N/A} as AWS does), and the account that owns the rule.
 */
public record RuleSqlContext(String topic, String clientId, String accountId) {

    /** What {@code clientid()} returns for a message that did not arrive over MQTT, as AWS documents. */
    private static final String NO_MQTT_CLIENT = "N/A";

    /**
     * The publisher's client ID as the rules engine reports it, in {@code clientid()} and in an error
     * action's failure document, given the MQTT client ID or {@code null}.
     */
    public static String reportedClientId(String clientId) {
        return clientId == null ? NO_MQTT_CLIENT : clientId;
    }
}
