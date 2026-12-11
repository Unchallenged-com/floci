package io.floci.aws.services.ec2;

import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.VendoredResources;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The {@code requestParameters} of an EC2 call the EC2 WSDL defines, as its CloudTrail record writes
 * them, read once from the vendored {@code aws/ec2-cloudtrail-requests.json}
 * ({@code tools/aws/regen_ec2_cloudtrail_requests.py}): each Query member under the WSDL's name for it
 * ({@code InstanceId.1} as {@code "instancesSet": {"items": [{"instanceId": ...}]}}), typed as the WSDL
 * types it, a member the API gained since under its Query name in lower camel case, and the lists a
 * record writes {@code {}} when the request leaves them out. A call the WSDL does not define is
 * written as its request XML instead ({@link Ec2CloudTrailEvents}).
 *
 * <p>A missing or malformed resource is a build defect, not a runtime condition, so loading fails
 * with {@link IllegalStateException}.
 */
final class Ec2RecordedRequests {

    private static final String RESOURCE = "aws/ec2-cloudtrail-requests.json";
    private static final Pattern INDEX = Pattern.compile("\\d+");
    private static final Pattern INTEGER = Pattern.compile("[+-]?\\d+");

    private static volatile Ec2RecordedRequests loaded;

    private final JsonNode operations;
    private final ObjectMapper mapper = JacksonConfig.jsonMapper();

    private Ec2RecordedRequests(JsonNode operations) {
        this.operations = operations;
    }

    static Ec2RecordedRequests get() {
        Ec2RecordedRequests read = loaded;
        if (read == null) {
            read = VendoredResources.read(RESOURCE, "EC2 CloudTrail requests", in -> {
                JsonNode operations = JacksonConfig.jsonMapper().readTree(in).path("operations");
                if (!operations.isObject() || operations.isEmpty()) {
                    throw new IllegalStateException(RESOURCE + " carries no operations");
                }
                return new Ec2RecordedRequests(operations);
            });
            loaded = read;
        }
        return read;
    }

    /** Whether the EC2 WSDL defines {@code action}, whose record then writes its members in the WSDL's names. */
    boolean defines(String action) {
        return operations.has(action);
    }

    /**
     * The members of {@code action}'s Query form {@code form} as its record writes them; null when it
     * carries none and the record shows no empty list for it.
     */
    ObjectNode requestParameters(String action, Map<String, String> form) {
        JsonNode operation = operations.path(action);
        JsonNode members = operation.path("members");
        ObjectNode read = mapper.createObjectNode();
        Set<ObjectNode> lists = Collections.newSetFromMap(new IdentityHashMap<>());
        form.forEach((name, value) -> {
            List<String> indexes = new ArrayList<>();
            StringBuilder pattern = new StringBuilder();
            for (String segment : name.split("\\.")) {
                if (!pattern.isEmpty()) {
                    pattern.append('.');
                }
                if (INDEX.matcher(segment).matches()) {
                    indexes.add(segment);
                    pattern.append('#');
                } else {
                    pattern.append(segment);
                }
            }
            JsonNode member = members.path(pattern.toString());
            if (member.isObject()) {
                put(read, JsonNodes.asText(member.path("path")).split("\\."), indexes,
                        typed(JsonNodes.asText(member.path("type")), value), lists);
            }
        });
        for (Map.Entry<String, JsonNode> empty : operation.path("emptyLists").properties()) {
            String filledBy = empty.getValue().isNull() ? null : JsonNodes.asText(empty.getValue());
            if (!read.has(empty.getKey()) && (filledBy == null || !sends(form, filledBy))) {
                read.putObject(empty.getKey());
            }
        }
        JsonNode written = asLists(read, lists);
        return written instanceof ObjectNode object && !object.isEmpty() ? object : null;
    }

    /**
     * Places {@code value} at {@code path}, each {@code #} the entry of the list before it that the
     * next of {@code indexes} numbers; a list is kept as an object keyed by those numbers until
     * {@link #asLists} orders it.
     */
    private static void put(ObjectNode root, String[] path, List<String> indexes, JsonNode value,
                            Set<ObjectNode> lists) {
        ObjectNode node = root;
        int index = 0;
        for (int i = 0; i < path.length - 1; i++) {
            String segment = path[i];
            if ("#".equals(segment)) {
                continue;
            }
            ObjectNode child = node.get(segment) instanceof ObjectNode existing ? existing : node.putObject(segment);
            if (i + 1 < path.length && "#".equals(path[i + 1])) {
                lists.add(child);
                String number = index < indexes.size() ? indexes.get(index) : "1";
                index++;
                child = child.get(number) instanceof ObjectNode entry ? entry : child.putObject(number);
            }
            node = child;
        }
        node.set(path[path.length - 1], value);
    }

    /** {@code node} with each list kept by number turned into an array in the order of its numbers. */
    private JsonNode asLists(JsonNode node, Set<ObjectNode> lists) {
        if (!(node instanceof ObjectNode object)) {
            return node;
        }
        if (lists.contains(object)) {
            List<Map.Entry<String, JsonNode>> entries = new ArrayList<>(object.properties());
            entries.sort((a, b) -> new BigDecimal(a.getKey()).compareTo(new BigDecimal(b.getKey())));
            ArrayNode array = mapper.createArrayNode();
            for (Map.Entry<String, JsonNode> entry : entries) {
                array.add(asLists(entry.getValue(), lists));
            }
            return array;
        }
        ObjectNode read = mapper.createObjectNode();
        for (Map.Entry<String, JsonNode> entry : object.properties()) {
            read.set(entry.getKey(), asLists(entry.getValue(), lists));
        }
        return read;
    }

    private JsonNode typed(String type, String value) {
        String trimmed = value.trim();
        return switch (type) {
            case "number" -> {
                if (INTEGER.matcher(trimmed).matches()) {
                    try {
                        yield mapper.getNodeFactory().numberNode(Long.parseLong(trimmed));
                    } catch (NumberFormatException e) {
                        yield mapper.getNodeFactory().numberNode(new BigDecimal(trimmed));
                    }
                }
                try {
                    yield mapper.getNodeFactory().numberNode(new BigDecimal(trimmed));
                } catch (NumberFormatException e) {
                    yield mapper.getNodeFactory().textNode(value);
                }
            }
            case "boolean" -> "true".equalsIgnoreCase(trimmed) || "false".equalsIgnoreCase(trimmed)
                    ? mapper.getNodeFactory().booleanNode(Boolean.parseBoolean(trimmed))
                    : mapper.getNodeFactory().textNode(value);
            case "sensitive" -> mapper.getNodeFactory().textNode(Ec2CloudTrailEvents.SENSITIVE);
            default -> mapper.getNodeFactory().textNode(value);
        };
    }

    private static boolean sends(Map<String, String> form, String member) {
        for (String name : form.keySet()) {
            if (name.startsWith(member + ".")) {
                return true;
            }
        }
        return false;
    }
}
