package io.floci.aws.services.organizations;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Computes an effective declarative policy from the policies attached down the inheritance chain,
 * as the Organizations guide describes it
 * (https://docs.aws.amazon.com/organizations/latest/userguide/policy-operators.html and
 * https://docs.aws.amazon.com/organizations/latest/userguide/inheritance-examples.html):
 *
 * <ul>
 *   <li>{@code @@assign} overwrites the inherited setting, replacing an inherited array, and adds the
 *       setting when it is not inherited;</li>
 *   <li>{@code @@append} adds values to an inherited array, or adds the setting when it is not
 *       inherited; {@code @@remove} removes values from an inherited array. Both apply to
 *       multi-valued settings only;</li>
 *   <li>{@code @@operators_allowed_for_child_policies} limits the value-setting operators of the
 *       policies attached below it; a disallowed operator is ignored. Controls of policies at the
 *       same level intersect, and a child policy cannot widen an inherited control;</li>
 *   <li>at the same level, policies apply in the order they were attached, and the policy attached
 *       first keeps the value it assigns;</li>
 *   <li>the effective policy carries the resulting values, without operators.</li>
 * </ul>
 */
final class EffectivePolicyMerger {

    private static final String ASSIGN = "@@assign";
    private static final String APPEND = "@@append";
    private static final String REMOVE = "@@remove";
    private static final String CHILD_CONTROL = "@@operators_allowed_for_child_policies";
    /** {@code @@none}, like any name that is not an operator, allows nothing. */
    private static final String ALL = "@@all";

    private enum Operator { ASSIGN, APPEND, REMOVE }

    private final ObjectNode effective = JsonNodeFactory.instance.objectNode();
    /** The operators child levels may still use at each setting, from the levels merged so far. */
    private final Map<List<String>, Set<Operator>> allowed = new HashMap<>();
    /** The level whose policy last assigned each setting. */
    private final Map<List<String>, Integer> assignedAtLevel = new HashMap<>();

    private EffectivePolicyMerger() {
    }

    /**
     * @param levels the policy documents of each level from the root down to the target, each level
     *               in attachment order
     */
    static ObjectNode merge(List<List<ObjectNode>> levels) {
        EffectivePolicyMerger merger = new EffectivePolicyMerger();
        for (int level = 0; level < levels.size(); level++) {
            Map<List<String>, Set<Operator>> levelControls = new HashMap<>();
            for (ObjectNode policy : levels.get(level)) {
                merger.apply(policy, new ArrayList<>(), level, levelControls);
            }
            levelControls.forEach((path, operators) -> merger.allowed.merge(path, operators, (inherited, added) -> {
                Set<Operator> both = EnumSet.copyOf(inherited);
                both.retainAll(added);
                return both;
            }));
        }
        return merger.effective;
    }

    private void apply(ObjectNode node, List<String> path, int level, Map<List<String>, Set<Operator>> levelControls) {
        JsonNode control = node.get(CHILD_CONTROL);
        if (control != null && control.isArray()) {
            levelControls.merge(List.copyOf(path), operatorsIn(control), (first, second) -> {
                Set<Operator> both = EnumSet.copyOf(first);
                both.retainAll(second);
                return both;
            });
        }
        if (node.has(ASSIGN) || node.has(APPEND) || node.has(REMOVE)) {
            // A setting holds a value, not further settings; a document's top level is no setting.
            if (!path.isEmpty()) {
                setValue(node, List.copyOf(path), level);
            }
            return;
        }
        for (Map.Entry<String, JsonNode> entry : node.properties()) {
            String key = entry.getKey();
            if (key.startsWith("@@")) {
                continue;
            }
            path.add(key);
            if (entry.getValue() instanceof ObjectNode child) {
                apply(child, path, level, levelControls);
            } else {
                // A value written without an operator replaces the inherited one, as before operators
                // were applied.
                write(List.copyOf(path), entry.getValue().deepCopy());
            }
            path.removeLast();
        }
    }

    private void setValue(ObjectNode setting, List<String> path, int level) {
        Set<Operator> permitted = allowed.getOrDefault(path, EnumSet.allOf(Operator.class));
        JsonNode assign = setting.get(ASSIGN);
        if (assign != null && permitted.contains(Operator.ASSIGN)
                && !Integer.valueOf(level).equals(assignedAtLevel.get(path))) {
            write(path, assign.deepCopy());
            assignedAtLevel.put(path, level);
        }
        JsonNode append = setting.get(APPEND);
        if (append instanceof ArrayNode appended && permitted.contains(Operator.APPEND)) {
            JsonNode current = read(path);
            if (current == null) {
                write(path, appended.deepCopy());
            } else if (current instanceof ArrayNode values) {
                appended.forEach(value -> values.add(value.deepCopy()));
            }
        }
        JsonNode remove = setting.get(REMOVE);
        if (remove instanceof ArrayNode removed && permitted.contains(Operator.REMOVE)
                && read(path) instanceof ArrayNode values) {
            ArrayNode kept = JsonNodeFactory.instance.arrayNode();
            values.forEach(value -> {
                if (!contains(removed, value)) {
                    kept.add(value);
                }
            });
            if (kept.isEmpty()) {
                delete(path);
            } else {
                write(path, kept);
            }
        }
    }

    private static Set<Operator> operatorsIn(JsonNode control) {
        Set<Operator> operators = EnumSet.noneOf(Operator.class);
        for (JsonNode entry : control) {
            String name = entry.asText();
            if (ALL.equals(name)) {
                operators.addAll(EnumSet.allOf(Operator.class));
            } else if (ASSIGN.equals(name)) {
                operators.add(Operator.ASSIGN);
            } else if (APPEND.equals(name)) {
                operators.add(Operator.APPEND);
            } else if (REMOVE.equals(name)) {
                operators.add(Operator.REMOVE);
            }
        }
        return operators;
    }

    private static boolean contains(ArrayNode values, JsonNode value) {
        for (JsonNode candidate : values) {
            if (candidate.equals(value)) {
                return true;
            }
        }
        return false;
    }

    private JsonNode read(List<String> path) {
        JsonNode node = effective;
        for (String key : path) {
            node = node.get(key);
            if (node == null) {
                return null;
            }
        }
        return node;
    }

    private void write(List<String> path, JsonNode value) {
        ObjectNode parent = effective;
        for (String key : path.subList(0, path.size() - 1)) {
            parent = parent.get(key) instanceof ObjectNode child ? child : parent.putObject(key);
        }
        parent.set(path.getLast(), value);
    }

    private void delete(List<String> path) {
        if (read(path.subList(0, path.size() - 1)) instanceof ObjectNode parent) {
            parent.remove(path.getLast());
        }
    }
}
