package io.floci.aws.services.dynamodb;

import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.services.cloudtrail.CloudTrailShapes;
import io.floci.aws.services.dynamodb.model.GlobalSecondaryIndex;
import io.floci.aws.services.dynamodb.model.KeySchemaElement;
import io.floci.aws.services.dynamodb.model.LocalSecondaryIndex;
import io.floci.aws.services.dynamodb.model.TableDefinition;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The {@code requestParameters} of a DynamoDB data event, and the tables it names, as the guide's log entries
 * (https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/understanding-ddb-log-entries.html) and records
 * of 2026 write them: "Non key attribute values will be redacted in the CloudTrail logs of actions using the
 * PartiQL API, and will not appear in logs of actions using the classic API".
 *
 * <p>A classic call's members are named as for a management event ({@link CloudTrailShapes}), without any value
 * of an attribute that is not a key: its {@code key} is the item's key attributes, each value written as a plain
 * string ({@code "key": {"pk": "public", "sk": "1.25"}}, a number in its shortest form), a written item is the
 * names of its attributes ({@code "items": ["pk", "secret"]}), {@code expressionAttributeValues} is left out,
 * and so are the members of the legacy API that carry values ({@code Expected}, {@code AttributeUpdates},
 * {@code KeyConditions}, {@code QueryFilter}, {@code ScanFilter}) and a scan's {@code ExclusiveStartKey}.
 * {@code ReturnValues} is recorded as {@code returnValue}. A {@code Query} records the partition key value its key
 * condition names, in {@code key}. A batch or a transaction records its items as one {@code requestItems} list,
 * each with its {@code operation} ({@code Put}, {@code Delete}, {@code Update}, {@code ConditionCheck}, {@code Get})
 * and {@code tableName}, without the {@code ClientRequestToken} an SDK fills in.
 *
 * <p>A PartiQL call records its statements alone, without their parameters, their values redacted
 * ({@link DynamoDbPartiQLRedaction}); a {@code BatchExecuteStatement} also records {@code returnConsumedCapacity},
 * {@code NONE} when the call does not name it, as every record of 2026 does.
 */
final class DynamoDbDataEventParameters {

    /** What the parameters of one call are, and the names of the tables they name, in order. */
    record Parameters(ObjectNode requestParameters, List<String> tables) {
    }

    private static final Set<String> VALUE_MEMBERS = Set.of("key", "item", "expressionAttributeValues", "expected",
            "attributeUpdates", "keyConditions", "queryFilter", "scanFilter", "exclusiveStartKey");
    private static final Pattern EQUALITY = Pattern.compile("(#?[A-Za-z0-9_]+)\\s*=\\s*(:[A-Za-z0-9_]+)");
    private static final List<String> TRANSACT_WRITES = List.of("Put", "Update", "Delete", "ConditionCheck");

    private final ObjectMapper mapper;
    private final Function<String, Optional<TableDefinition>> tables;

    DynamoDbDataEventParameters(ObjectMapper mapper, Function<String, Optional<TableDefinition>> tables) {
        this.mapper = mapper;
        this.tables = tables;
    }

    /** The parameters of {@code action}, made with {@code request}; null for a call this does not record. */
    Parameters of(String action, JsonNode request) {
        CloudTrailShapes shapes = CloudTrailShapes.of("dynamodb");
        ObjectNode lowered = shapes.requestParameters(action, request);
        ObjectNode members = lowered == null ? mapper.createObjectNode() : lowered;
        return switch (action) {
            case "GetItem", "PutItem", "UpdateItem", "DeleteItem", "Query", "Scan" -> {
                String table = JsonNodes.asText(request.path("TableName"), null);
                ObjectNode parameters = item(members, request, table);
                if ("Query".equals(action)) {
                    queryKey(request, table).ifPresent(key -> putAfterTableName(parameters, key));
                }
                yield new Parameters(parameters, table == null ? List.of() : List.of(table));
            }
            case "BatchGetItem" -> batchGet(members, request);
            case "BatchWriteItem" -> batchWrite(members, request);
            case "TransactGetItems" -> transact(members, request, List.of("Get"));
            case "TransactWriteItems" -> transact(members, request, TRANSACT_WRITES);
            case "ExecuteStatement" -> {
                String statement = JsonNodes.asText(request.path("Statement"), "");
                ObjectNode parameters = mapper.createObjectNode().put("statement", redacted(statement));
                yield new Parameters(parameters, statementTable(statement));
            }
            case "BatchExecuteStatement", "ExecuteTransaction" -> statements(action, request);
            default -> null;
        };
    }

    private ObjectNode item(ObjectNode members, JsonNode request, String table) {
        ObjectNode parameters = mapper.createObjectNode();
        if (members.has("tableName")) {
            parameters.set("tableName", members.get("tableName"));
        }
        List<String> keys = keyNames(table);
        if (request.path("Key").isObject()) {
            parameters.set("key", keyOf(request.path("Key"), keys));
        } else if (request.path("Item").isObject()) {
            parameters.set("key", keyOf(request.path("Item"), keys));
            ArrayNode names = parameters.putArray("items");
            request.path("Item").propertyNames().forEach(names::add);
        }
        for (Map.Entry<String, JsonNode> member : members.properties()) {
            if (VALUE_MEMBERS.contains(member.getKey()) || parameters.has(member.getKey())) {
                continue;
            }
            parameters.set("returnValues".equals(member.getKey()) ? "returnValue" : member.getKey(), member.getValue());
        }
        return parameters;
    }

    private Parameters batchGet(ObjectNode members, JsonNode request) {
        ArrayNode items = mapper.createArrayNode();
        List<String> named = new ArrayList<>();
        for (Map.Entry<String, JsonNode> table : request.path("RequestItems").properties()) {
            named.add(table.getKey());
            ObjectNode entry = items.addObject().put("tableName", table.getKey());
            ArrayNode keys = entry.putArray("keys");
            for (JsonNode key : table.getValue().path("Keys")) {
                keys.add(keyOf(key, keyNames(table.getKey())));
            }
            for (Map.Entry<String, JsonNode> member : members.path("requestItems").path(table.getKey()).properties()) {
                if (!"keys".equals(member.getKey())) {
                    entry.set(member.getKey(), member.getValue());
                }
            }
        }
        return new Parameters(withRequestItems(members, items), named);
    }

    private Parameters batchWrite(ObjectNode members, JsonNode request) {
        ArrayNode items = mapper.createArrayNode();
        List<String> named = new ArrayList<>();
        for (Map.Entry<String, JsonNode> table : request.path("RequestItems").properties()) {
            named.add(table.getKey());
            for (JsonNode write : table.getValue()) {
                ObjectNode entry = mapper.createObjectNode();
                if (write.path("PutRequest").isObject()) {
                    entry.put("operation", "Put").put("tableName", table.getKey());
                    entry.setAll(item(mapper.createObjectNode(), write.path("PutRequest"), table.getKey()));
                } else if (write.path("DeleteRequest").isObject()) {
                    entry.put("operation", "Delete").put("tableName", table.getKey());
                    entry.setAll(item(mapper.createObjectNode(), write.path("DeleteRequest"), table.getKey()));
                } else {
                    continue;
                }
                items.add(entry);
            }
        }
        return new Parameters(withRequestItems(members, items), named);
    }

    private Parameters transact(ObjectNode members, JsonNode request, List<String> operations) {
        ArrayNode items = mapper.createArrayNode();
        Set<String> named = new LinkedHashSet<>();
        JsonNode lowered = members.path("transactItems");
        for (int i = 0; i < request.path("TransactItems").size(); i++) {
            JsonNode transactItem = request.path("TransactItems").get(i);
            for (String operation : operations) {
                JsonNode sent = transactItem.path(operation);
                if (!sent.isObject()) {
                    continue;
                }
                String table = JsonNodes.asText(sent.path("TableName"), null);
                if (table != null) {
                    named.add(table);
                }
                JsonNode loweredItem = lowered.path(i).path(lowerFirst(operation));
                ObjectNode entry = mapper.createObjectNode().put("operation", operation);
                entry.setAll(item(loweredItem instanceof ObjectNode object ? object : mapper.createObjectNode(), sent,
                        table));
                items.add(entry);
            }
        }
        return new Parameters(withRequestItems(members, items), List.copyOf(named));
    }

    private Parameters statements(String action, JsonNode request) {
        ArrayNode items = mapper.createArrayNode();
        Set<String> named = new LinkedHashSet<>();
        JsonNode sent = request.path("BatchExecuteStatement".equals(action) ? "Statements" : "TransactStatements");
        for (JsonNode statement : sent) {
            String text = JsonNodes.asText(statement.path("Statement"), "");
            named.addAll(statementTable(text));
            items.addObject().put("statement", redacted(text));
        }
        ObjectNode parameters = mapper.createObjectNode();
        parameters.set("requestItems", items);
        if ("BatchExecuteStatement".equals(action)) {
            parameters.put("returnConsumedCapacity", JsonNodes.asText(request.path("ReturnConsumedCapacity"), "NONE"));
        }
        return new Parameters(parameters, List.copyOf(named));
    }

    private ObjectNode withRequestItems(ObjectNode members, ArrayNode items) {
        ObjectNode parameters = mapper.createObjectNode();
        parameters.set("requestItems", items);
        for (Map.Entry<String, JsonNode> member : members.properties()) {
            if (!Set.of("requestItems", "transactItems", "clientRequestToken").contains(member.getKey())) {
                parameters.set(member.getKey(), member.getValue());
            }
        }
        return parameters;
    }

    /**
     * The partition key value a {@code Query}'s key condition names, by its expression or its legacy
     * {@code KeyConditions}, as {@code {"<name>": "<value>"}}.
     */
    private Optional<ObjectNode> queryKey(JsonNode request, String table) {
        List<String> keys = indexKeyNames(table, JsonNodes.asText(request.path("IndexName"), null));
        if (keys.isEmpty()) {
            return Optional.empty();
        }
        String partitionKey = keys.getFirst();
        String expression = JsonNodes.asText(request.path("KeyConditionExpression"), null);
        if (expression != null) {
            Matcher equality = EQUALITY.matcher(expression);
            while (equality.find()) {
                String name = equality.group(1).startsWith("#")
                        ? JsonNodes.asText(request.path("ExpressionAttributeNames").path(equality.group(1)), "")
                        : equality.group(1);
                JsonNode value = request.path("ExpressionAttributeValues").path(equality.group(2));
                if (partitionKey.equals(name) && value.isObject()) {
                    return Optional.of(mapper.createObjectNode().put(name, plain(value)));
                }
            }
            return Optional.empty();
        }
        JsonNode condition = request.path("KeyConditions").path(partitionKey);
        if ("EQ".equals(JsonNodes.asText(condition.path("ComparisonOperator"), null))
                && condition.path("AttributeValueList").path(0).isObject()) {
            return Optional.of(mapper.createObjectNode().put(partitionKey,
                    plain(condition.path("AttributeValueList").path(0))));
        }
        return Optional.empty();
    }

    private void putAfterTableName(ObjectNode parameters, ObjectNode key) {
        ObjectNode ordered = mapper.createObjectNode();
        if (parameters.has("tableName")) {
            ordered.set("tableName", parameters.get("tableName"));
        }
        ordered.set("key", key);
        for (Map.Entry<String, JsonNode> member : parameters.properties()) {
            if (!ordered.has(member.getKey())) {
                ordered.set(member.getKey(), member.getValue());
            }
        }
        parameters.removeAll();
        parameters.setAll(ordered);
    }

    /** The key attributes of {@code item}, in the table's key order when the table is known. */
    private ObjectNode keyOf(JsonNode item, List<String> keys) {
        ObjectNode key = mapper.createObjectNode();
        if (keys.isEmpty()) {
            for (Map.Entry<String, JsonNode> attribute : item.properties()) {
                key.put(attribute.getKey(), plain(attribute.getValue()));
            }
            return key;
        }
        for (String name : keys) {
            if (item.path(name).isObject()) {
                key.put(name, plain(item.path(name)));
            }
        }
        return key;
    }

    /**
     * A key value as a record writes it, its type left out: a string as itself, a number in its shortest form, as
     * records of 2026 write {@code "sk": "1.25"} for {@code {"N": "1.250"}}, a binary as sent.
     */
    private static String plain(JsonNode value) {
        if (value.has("N")) {
            try {
                return new BigDecimal(JsonNodes.asText(value.path("N"), "")).stripTrailingZeros().toPlainString();
            } catch (NumberFormatException e) {
                return JsonNodes.asText(value.path("N"), "");
            }
        }
        if (value.has("S")) {
            return JsonNodes.asText(value.path("S"), "");
        }
        return JsonNodes.asText(value.path("B"), "");
    }

    private List<String> keyNames(String table) {
        return indexKeyNames(table, null);
    }

    private List<String> indexKeyNames(String table, String index) {
        if (table == null) {
            return List.of();
        }
        Optional<TableDefinition> definition = tables.apply(table);
        if (definition.isEmpty()) {
            return List.of();
        }
        List<KeySchemaElement> schema = definition.get().getKeySchema();
        if (index != null) {
            schema = null;
            for (GlobalSecondaryIndex global : nonNull(definition.get().getGlobalSecondaryIndexes())) {
                if (index.equals(global.getIndexName())) {
                    schema = global.getKeySchema();
                }
            }
            for (LocalSecondaryIndex local : nonNull(definition.get().getLocalSecondaryIndexes())) {
                if (index.equals(local.getIndexName())) {
                    schema = local.getKeySchema();
                }
            }
        }
        if (schema == null) {
            return List.of();
        }
        List<String> names = new ArrayList<>();
        schema.stream().filter(element -> "HASH".equals(element.getKeyType()))
                .forEach(element -> names.add(element.getAttributeName()));
        schema.stream().filter(element -> !"HASH".equals(element.getKeyType()))
                .forEach(element -> names.add(element.getAttributeName()));
        return names;
    }

    private static <T> List<T> nonNull(List<T> list) {
        return list == null ? List.of() : list;
    }

    private String redacted(String statement) {
        List<String> table = statementTable(statement);
        return DynamoDbPartiQLRedaction.redact(statement,
                table.isEmpty() ? Set.of() : Set.copyOf(keyNames(table.getFirst())));
    }

    private static List<String> statementTable(String statement) {
        return DynamoDbPartiQLParser.target(statement).map(target -> List.of(target.table())).orElse(List.of());
    }

    private static String lowerFirst(String name) {
        return Character.toLowerCase(name.charAt(0)) + name.substring(1);
    }
}
