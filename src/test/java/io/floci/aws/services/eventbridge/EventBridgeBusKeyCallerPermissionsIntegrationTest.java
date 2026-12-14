package io.floci.aws.services.eventbridge;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.api.function.Executable;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.eventbridge.EventBridgeClient;
import software.amazon.awssdk.services.eventbridge.model.EventBridgeException;
import software.amazon.awssdk.services.eventbridge.model.Target;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.KeyState;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Under IAM enforcement, a caller creating or updating an event bus encrypted with a customer managed key, or acting
 * on the rules of such a bus, needs that key's permissions of its own, as EventBridge uses the key as the caller: "To
 * create or update an event bus encrypted using a customer managed key, you must have the following permissions to the
 * specified customer managed key: kms:GenerateDataKeyWithoutPlaintext, kms:Decrypt, kms:Encrypt, kms:ReEncryptFrom,
 * kms:ReEncryptTo, kms:DescribeKey", and "to perform certain event bus actions on an event bus encrypted using a
 * customer managed key, you must have kms:Decrypt permission for the specified customer managed key. These actions
 * include: DescribeRule, DisableRule, EnableRule, ListRules, ListTargetsByRule, PutRule, ListRuleNamesByTarget,
 * PutTargets" (EventBridge User Guide, "Encrypting EventBridge event buses with AWS KMS keys"). EventBridge passes KMS
 * the bus's ARN as the encryption context {@code aws:events:event-bus:arn}, from its own endpoint.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class EventBridgeBusKeyCallerPermissionsIntegrationTest {

    private static final String ACCOUNT = "000000001744";
    private static final Region REGION = Region.US_EAST_1;
    private static final List<String> WRITE_KEY_ACTIONS = List.of("kms:GenerateDataKeyWithoutPlaintext",
            "kms:Decrypt", "kms:Encrypt", "kms:ReEncryptFrom", "kms:ReEncryptTo", "kms:DescribeKey");
    private static final String EVENTS = "{\"Effect\":\"Allow\",\"Action\":\"events:*\",\"Resource\":\"*\"}";

    @TestHTTPResource("/")
    URI endpoint;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void creatingABusWithACustomerKeyNeedsEachDocumentedPermissionOnThatKey() {
        try (KmsClient kms = kms(ACCOUNT); EventBridgeClient admin = admin()) {
            String keyArn = customerKey(kms);

            refused("kms:GenerateDataKeyWithoutPlaintext", () -> caller(EVENTS)
                    .createEventBus(r -> r.name(busName()).kmsKeyIdentifier(keyArn)));
            for (String missing : WRITE_KEY_ACTIONS) {
                List<String> others = WRITE_KEY_ACTIONS.stream().filter(action -> !action.equals(missing)).toList();
                refused(missing, () -> caller(EVENTS, keyAccess(keyArn, others))
                        .createEventBus(r -> r.name(busName()).kmsKeyIdentifier(keyArn)));
            }

            String name = busName();
            caller(EVENTS, keyAccess(keyArn, WRITE_KEY_ACTIONS))
                    .createEventBus(r -> r.name(name).kmsKeyIdentifier(keyArn));
            assertEquals(keyArn, admin.describeEventBus(r -> r.name(name)).kmsKeyIdentifier());
        }
    }

    @Test
    void updatingABusToACustomerKeyNeedsThePermissionsOnTheNewKey() {
        try (KmsClient kms = kms(ACCOUNT)) {
            String keyArn = customerKey(kms);
            String name = bus(null);

            refused("kms:GenerateDataKeyWithoutPlaintext",
                    () -> caller(EVENTS).updateEventBus(r -> r.name(name).kmsKeyIdentifier(keyArn)));
            caller(EVENTS, keyAccess(keyArn, WRITE_KEY_ACTIONS))
                    .updateEventBus(r -> r.name(name).kmsKeyIdentifier(keyArn));
            // An update naming no key leaves the key as it is and needs none of its permissions.
            caller(EVENTS).updateEventBus(r -> r.name(name).description("no key change"));
        }
    }

    @Test
    void eachDocumentedRuleActionOnAnEncryptedBusNeedsDecryptOnItsKey() {
        try (KmsClient kms = kms(ACCOUNT); EventBridgeClient admin = admin()) {
            String keyArn = customerKey(kms);
            String name = bus(keyArn);
            String queueArn = "arn:aws:sqs:us-east-1:" + ACCOUNT + ":bus-key-" + UUID.randomUUID();
            admin.putRule(r -> r.eventBusName(name).name("rule").eventPattern("{\"source\":[\"bus.key\"]}"));
            admin.putTargets(r -> r.eventBusName(name).rule("rule")
                    .targets(Target.builder().id("t").arn(queueArn).build()));

            for (EventBridgeClient caller : List.of(caller(EVENTS), caller(EVENTS, keyAccess(keyArn, List.of(
                    "kms:GenerateDataKeyWithoutPlaintext", "kms:Encrypt", "kms:DescribeKey"))))) {
                for (Map.Entry<String, Executable> call : ruleCalls(caller, name, queueArn).entrySet()) {
                    refused("kms:Decrypt", call.getValue(), call.getKey());
                }
            }
            EventBridgeClient allowed = caller(EVENTS, keyAccess(keyArn, List.of("kms:Decrypt")));
            for (Map.Entry<String, Executable> call : ruleCalls(allowed, name, queueArn).entrySet()) {
                try {
                    call.getValue().execute();
                } catch (Throwable e) {
                    throw new AssertionError(call.getKey() + " refused with kms:Decrypt on the bus's key", e);
                }
            }
        }
    }

    /** A rule call naming the bus by its ARN reaches the same bus, and its key, as one naming it by its name. */
    @Test
    void aRuleCallNamingTheBusByItsArnNeedsTheSameKeyPermission() {
        try (KmsClient kms = kms(ACCOUNT)) {
            String keyArn = customerKey(kms);
            String name = bus(keyArn);
            String busArn = busArn(name);

            refused("kms:Decrypt", () -> caller(EVENTS).listRules(r -> r.eventBusName(busArn)));
            caller(EVENTS, keyAccess(keyArn, List.of("kms:Decrypt"))).listRules(r -> r.eventBusName(busArn));
        }
    }

    @Test
    void aBusWithoutACustomerKeyNeedsNoKeyPermission() {
        String name = bus(null);
        EventBridgeClient caller = caller(EVENTS);

        caller.putRule(r -> r.eventBusName(name).name("plain").eventPattern("{\"source\":[\"plain\"]}"));
        assertEquals(1, caller.listRules(r -> r.eventBusName(name)).rules().size());
        caller.describeRule(r -> r.eventBusName(name).name("plain"));
    }

    /**
     * "For event buses, EventBridge uses the same encryption context in all AWS KMS cryptographic operations. The
     * context includes a single key-value pair, which contains the event bus ARN", so a key grant limited to one bus
     * by that context lets the caller use the key for that bus alone.
     */
    @Test
    void aKeyGrantLimitedToOneBusByItsEncryptionContextIsHonored() {
        try (KmsClient kms = kms(ACCOUNT)) {
            String keyArn = customerKey(kms);
            String mine = bus(keyArn);
            String other = bus(keyArn);
            String grant = """
                    {"Effect":"Allow","Action":"kms:Decrypt","Resource":"%s",
                     "Condition":{"StringEquals":{"kms:EncryptionContext:aws:events:event-bus:arn":"%s"}}}"""
                    .formatted(keyArn, busArn(mine));
            EventBridgeClient caller = caller(EVENTS, grant);

            caller.listRules(r -> r.eventBusName(mine));
            refused("kms:Decrypt", () -> caller.listRules(r -> r.eventBusName(other)));
            // A grant on the context's key, whatever its value, holds for every bus.
            String anyBus = """
                    {"Effect":"Allow","Action":"kms:Decrypt","Resource":"%s",
                     "Condition":{"ForAllValues:StringEquals":{"kms:EncryptionContextKeys":"aws:events:event-bus:arn"}}}"""
                    .formatted(keyArn);
            caller(EVENTS, anyBus).listRules(r -> r.eventBusName(other));
        }
    }

    /** EventBridge reaches KMS as the caller from its own endpoint, which {@code kms:ViaService} names. */
    @Test
    void aKeyGrantLimitedToEventBridgeByViaServiceIsHonored() {
        try (KmsClient kms = kms(ACCOUNT)) {
            String keyArn = customerKey(kms);
            String name = bus(keyArn);
            String viaEvents = """
                    {"Effect":"Allow","Action":"kms:Decrypt","Resource":"%s",
                     "Condition":{"StringEquals":{"kms:ViaService":"events.%s.amazonaws.com"}}}"""
                    .formatted(keyArn, REGION);
            String viaSqs = viaEvents.replace("\"events.", "\"sqs.");

            refused("kms:Decrypt", () -> caller(EVENTS, viaSqs).listRules(r -> r.eventBusName(name)));
            caller(EVENTS, viaEvents).listRules(r -> r.eventBusName(name));
        }
    }

    @Test
    void aDisabledKeyRefusesTheCallWhateverThePolicies() {
        try (KmsClient kms = kms(ACCOUNT)) {
            String keyArn = customerKey(kms);
            String name = bus(keyArn);
            EventBridgeClient caller = caller(EVENTS, keyAccess(keyArn, WRITE_KEY_ACTIONS));
            kms.disableKey(r -> r.keyId(keyArn));

            refused("kms:Decrypt", () -> caller.listRules(r -> r.eventBusName(name)));
            refused("kms:GenerateDataKeyWithoutPlaintext",
                    () -> caller.createEventBus(r -> r.name(busName()).kmsKeyIdentifier(keyArn)));
            kms.enableKey(r -> r.keyId(keyArn));
            caller.listRules(r -> r.eventBusName(name));
        }
    }

    /**
     * "You can also update the default event bus to use a customer managed key for encryption as well": a rule call
     * naming no bus acts on the default one, and needs its key's permission. In an account of its own, as the default
     * bus keeps its key.
     */
    @Test
    void aRuleCallNamingNoBusNeedsTheDefaultBusKeyPermission() {
        String account = "000000017441";
        try (KmsClient kms = kms(account); EventBridgeClient admin = admin(account)) {
            String keyArn = customerKey(kms);
            admin.updateEventBus(r -> r.name("default").kmsKeyIdentifier(keyArn));

            refused("kms:Decrypt", () -> callerIn(account, EVENTS).listRules(r -> r.namePrefix("x")));
            callerIn(account, EVENTS, keyAccess(keyArn, List.of("kms:Decrypt"))).listRules(r -> r.namePrefix("x"));
        }
    }

    /** The documented rule actions, in the guide's order, each on {@code bus}'s rule {@code rule}. */
    private static Map<String, Executable> ruleCalls(EventBridgeClient caller, String bus, String queueArn) {
        Map<String, Executable> calls = new LinkedHashMap<>();
        calls.put("DescribeRule", () -> caller.describeRule(r -> r.eventBusName(bus).name("rule")));
        calls.put("DisableRule", () -> caller.disableRule(r -> r.eventBusName(bus).name("rule")));
        calls.put("EnableRule", () -> caller.enableRule(r -> r.eventBusName(bus).name("rule")));
        calls.put("ListRules", () -> caller.listRules(r -> r.eventBusName(bus)));
        calls.put("ListTargetsByRule", () -> caller.listTargetsByRule(r -> r.eventBusName(bus).rule("rule")));
        calls.put("PutRule", () -> caller.putRule(r -> r.eventBusName(bus).name("rule")
                .eventPattern("{\"source\":[\"bus.key\"]}")));
        calls.put("ListRuleNamesByTarget", () -> caller.listRuleNamesByTarget(r -> r.eventBusName(bus)
                .targetArn(queueArn)));
        calls.put("PutTargets", () -> caller.putTargets(r -> r.eventBusName(bus).rule("rule")
                .targets(Target.builder().id("t").arn(queueArn).build())));
        return calls;
    }

    private static void refused(String action, Executable call) {
        refused(action, call, action);
    }

    private static void refused(String action, Executable call, String what) {
        EventBridgeException error = assertThrows(EventBridgeException.class, call, what);
        assertEquals("AccessDeniedException", error.awsErrorDetails().errorCode(), what);
        assertTrue(error.awsErrorDetails().errorMessage().contains(action),
                what + ": " + error.awsErrorDetails().errorMessage());
    }

    private String customerKey(KmsClient kms) {
        String keyArn = kms.createKey(r -> r.description("event bus key")).keyMetadata().arn();
        String account = keyArn.split(":")[4];
        cleanup.register(() -> {
            try (KmsClient owner = kms(account)) {
                if (owner.describeKey(r -> r.keyId(keyArn)).keyMetadata().keyState() != KeyState.PENDING_DELETION) {
                    owner.scheduleKeyDeletion(r -> r.keyId(keyArn).pendingWindowInDays(7));
                }
            }
        });
        return keyArn;
    }

    /** A new bus of the account, encrypted with {@code keyArn}, or with an AWS owned key for none. */
    private String bus(String keyArn) {
        String name = busName();
        try (EventBridgeClient admin = admin()) {
            admin.createEventBus(r -> r.name(name).kmsKeyIdentifier(keyArn));
        }
        cleanup.register(() -> {
            try (EventBridgeClient owner = admin()) {
                owner.listRules(r -> r.eventBusName(name)).rules().forEach(rule -> {
                    List<String> ids = owner.listTargetsByRule(r -> r.eventBusName(name).rule(rule.name()))
                            .targets().stream().map(Target::id).toList();
                    if (!ids.isEmpty()) {
                        owner.removeTargets(r -> r.eventBusName(name).rule(rule.name()).ids(ids));
                    }
                    owner.deleteRule(r -> r.eventBusName(name).name(rule.name()));
                });
                owner.deleteEventBus(r -> r.name(name));
            }
        });
        return name;
    }

    private String busName() {
        String name = "bus-key-" + UUID.randomUUID();
        cleanup.register(() -> {
            try (EventBridgeClient owner = admin()) {
                if (owner.listEventBuses(r -> r.namePrefix(name)).eventBuses().stream()
                        .anyMatch(bus -> bus.name().equals(name))) {
                    owner.deleteEventBus(r -> r.name(name));
                }
            }
        });
        return name;
    }

    private static String busArn(String name) {
        return "arn:aws:events:" + REGION + ":" + ACCOUNT + ":event-bus/" + name;
    }

    private static String keyAccess(String keyArn, List<String> actions) {
        return "{\"Effect\":\"Allow\",\"Action\":[\"" + String.join("\",\"", actions) + "\"],\"Resource\":\""
                + keyArn + "\"}";
    }

    private EventBridgeClient caller(String... statements) {
        return callerIn(ACCOUNT, statements);
    }

    private EventBridgeClient callerIn(String account, String... statements) {
        String name = "bus-key-" + UUID.randomUUID();
        String authorization = auth(account, "iam");
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, endpoint.getPort(), authorization, name);
        EnforcementFixtures.putUserPolicy(endpoint.getPort(), authorization, name, "p",
                "{\"Version\":\"2012-10-17\",\"Statement\":[" + String.join(",", statements) + "]}");
        EventBridgeClient client = AwsTestClients.create(EventBridgeClient.builder(), credentials.accessKeyId(),
                credentials.secretAccessKey(), REGION, endpoint);
        cleanup.register(client::close);
        return client;
    }

    private EventBridgeClient admin() {
        return admin(ACCOUNT);
    }

    private EventBridgeClient admin(String account) {
        return AwsTestClients.create(EventBridgeClient.builder(), account, REGION, endpoint);
    }

    private KmsClient kms(String account) {
        return AwsTestClients.create(KmsClient.builder(), account, REGION, endpoint);
    }
}
