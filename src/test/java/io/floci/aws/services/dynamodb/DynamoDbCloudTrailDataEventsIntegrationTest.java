package io.floci.aws.services.dynamodb;

import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.ValidatableResponse;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;

/**
 * DynamoDB's item, PartiQL and Streams read calls reach a trail's log files as CloudTrail data events when a
 * selector selects their table or stream, without the values of the attributes that are not keys. The expected
 * records follow the DynamoDB guide's log entries and records captured in 2026.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class DynamoDbCloudTrailDataEventsIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String KEY_SCHEMA = "\"AttributeDefinitions\": [{\"AttributeName\": \"pk\", "
            + "\"AttributeType\": \"S\"}, {\"AttributeName\": \"sk\", \"AttributeType\": \"N\"}], "
            + "\"KeySchema\": [{\"AttributeName\": \"pk\", \"KeyType\": \"HASH\"}, "
            + "{\"AttributeName\": \"sk\", \"KeyType\": \"RANGE\"}], \"BillingMode\": \"PAY_PER_REQUEST\"";
    private static final String REDACTED = "***(Redacted)";

    @TestHTTPResource("/")
    static URI baseUri;

    @Inject
    CloudTrailLogWriter writer;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void itemCallsAreRecordedWithTheirKeysAndWithoutTheirValues() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String table = "ct-ddbd-" + suffix;
        String logs = "ct-ddbd-logs-" + suffix;
        String secret = "zz" + suffix + "zz";
        String tableArn = createTable(account, table, false);
        startTrail(account, "ct-ddbd-" + suffix, logs, tableSelector(tableArn), null);

        dynamoDb(account, "PutItem", """
                {"TableName": "%s", "Item": {"pk": {"S": "public"}, "sk": {"N": "1.250"},
                 "secret": {"S": "private-%s"}, "other": {"N": "42"}}, "ReturnConsumedCapacity": "TOTAL"}"""
                .formatted(table, secret)).statusCode(200);
        dynamoDb(account, "PutItem", """
                {"TableName": "%s", "Item": {"pk": {"S": "public"}, "sk": {"N": "1.25"}, "secret": {"S": "x"}},
                 "ConditionExpression": "attribute_not_exists(pk)", "ReturnValuesOnConditionCheckFailure": "ALL_OLD"}"""
                .formatted(table)).statusCode(400);
        dynamoDb(account, "GetItem", """
                {"TableName": "%s", "Key": {"pk": {"S": "public"}, "sk": {"N": "1.25"}}, "ConsistentRead": true}"""
                .formatted(table)).statusCode(200);
        dynamoDb(account, "UpdateItem", """
                {"TableName": "%s", "Key": {"pk": {"S": "public"}, "sk": {"N": "1.25"}},
                 "UpdateExpression": "SET secret = :v, #c = #c + :one", "ExpressionAttributeNames": {"#c": "other"},
                 "ExpressionAttributeValues": {":v": {"S": "updated-%s"}, ":one": {"N": "1"}},
                 "ReturnValues": "ALL_NEW"}""".formatted(table, secret)).statusCode(200);
        dynamoDb(account, "Query", """
                {"TableName": "%s", "KeyConditionExpression": "#p = :p AND #s BETWEEN :lo AND :hi",
                 "FilterExpression": "#v = :v", "ProjectionExpression": "#p,#s,#v",
                 "ExpressionAttributeNames": {"#p": "pk", "#s": "sk", "#v": "secret"},
                 "ExpressionAttributeValues": {":p": {"S": "public"}, ":lo": {"N": "1"}, ":hi": {"N": "2"},
                 ":v": {"S": "updated-%s"}}}""".formatted(table, secret)).statusCode(200);
        dynamoDb(account, "Scan", """
                {"TableName": "%s", "FilterExpression": "#v = :v", "ExpressionAttributeNames": {"#v": "secret"},
                 "ExpressionAttributeValues": {":v": {"S": "updated-%s"}}}""".formatted(table, secret))
                .statusCode(200);
        dynamoDb(account, "BatchWriteItem", """
                {"RequestItems": {"%s": [
                 {"PutRequest": {"Item": {"pk": {"S": "batch"}, "sk": {"N": "1"}, "secret": {"S": "b-%s"}}}},
                 {"DeleteRequest": {"Key": {"pk": {"S": "gone"}, "sk": {"N": "2"}}}}]}}"""
                .formatted(table, secret)).statusCode(200);
        dynamoDb(account, "BatchGetItem", """
                {"RequestItems": {"%s": {"Keys": [{"pk": {"S": "batch"}, "sk": {"N": "1"}}], "ConsistentRead": true}}}"""
                .formatted(table)).statusCode(200);
        dynamoDb(account, "TransactWriteItems", """
                {"TransactItems": [{"Put": {"TableName": "%s",
                 "Item": {"pk": {"S": "tx"}, "sk": {"N": "1"}, "secret": {"S": "t-%s"}}}}]}"""
                .formatted(table, secret)).statusCode(200);
        dynamoDb(account, "TransactGetItems", """
                {"TransactItems": [{"Get": {"TableName": "%s", "Key": {"pk": {"S": "tx"}, "sk": {"N": "1"}}}}]}"""
                .formatted(table)).statusCode(200);
        dynamoDb(account, "DeleteItem", """
                {"TableName": "%s", "Key": {"pk": {"S": "public"}, "sk": {"N": "1.25"}}, "ReturnValues": "ALL_OLD"}"""
                .formatted(table)).statusCode(200);

        List<JsonNode> records = dynamoDbRecords(account, logs);
        for (JsonNode record : records) {
            assertThat(record.toString(), record.toString().contains(secret), equalTo(false));
            assertThat(record.path("eventCategory").asString(), equalTo("Data"));
            assertThat(record.path("managementEvent").asBoolean(), equalTo(false));
            assertThat(record.path("apiVersion").asString(), equalTo("2012-08-10"));
            assertThat(record.path("responseElements").isNull(), equalTo(true));
            assertThat(record.path("resources").toString(), equalTo("""
                    [{"accountId":"%s","type":"AWS::DynamoDB::Table","ARN":"%s"}]""".formatted(account, tableArn)));
        }

        JsonNode put = only(records, "PutItem", false);
        assertThat(put.path("readOnly").asBoolean(), equalTo(false));
        assertThat(put.path("requestParameters").path("tableName").asString(), equalTo(table));
        assertThat(put.path("requestParameters").path("key").toString(), equalTo("{\"pk\":\"public\",\"sk\":\"1.25\"}"));
        assertThat(put.path("requestParameters").path("items").toString(),
                equalTo("[\"pk\",\"sk\",\"secret\",\"other\"]"));
        assertThat(put.path("requestParameters").path("returnConsumedCapacity").asString(), equalTo("TOTAL"));

        JsonNode refused = only(records, "PutItem", true);
        assertThat(refused.path("errorCode").asString(), equalTo("ConditionalCheckFailedException"));
        assertThat(refused.path("errorMessage").asString(), equalTo("The conditional request failed"));
        assertThat(refused.path("requestParameters").path("conditionExpression").asString(),
                equalTo("attribute_not_exists(pk)"));
        assertThat(refused.path("requestParameters").path("returnValuesOnConditionCheckFailure").asString(),
                equalTo("ALL_OLD"));

        JsonNode got = only(records, "GetItem", false);
        assertThat(got.path("readOnly").asBoolean(), equalTo(true));
        assertThat(got.path("requestParameters").path("consistentRead").asBoolean(), equalTo(true));

        JsonNode updated = only(records, "UpdateItem", false);
        assertThat(updated.path("requestParameters").path("updateExpression").asString(),
                equalTo("SET secret = :v, #c = #c + :one"));
        assertThat(updated.path("requestParameters").path("expressionAttributeNames").toString(),
                equalTo("{\"#c\":\"other\"}"));
        assertThat(updated.path("requestParameters").has("expressionAttributeValues"), equalTo(false));
        assertThat(updated.path("requestParameters").path("returnValue").asString(), equalTo("ALL_NEW"));

        JsonNode queried = only(records, "Query", false);
        assertThat(queried.path("readOnly").asBoolean(), equalTo(true));
        assertThat(queried.path("requestParameters").path("key").toString(), equalTo("{\"pk\":\"public\"}"));
        assertThat(queried.path("requestParameters").path("keyConditionExpression").asString(),
                equalTo("#p = :p AND #s BETWEEN :lo AND :hi"));
        assertThat(queried.path("requestParameters").path("filterExpression").asString(), equalTo("#v = :v"));
        assertThat(queried.path("requestParameters").has("expressionAttributeValues"), equalTo(false));

        assertThat(only(records, "Scan", false).path("readOnly").asBoolean(), equalTo(true));

        assertThat(only(records, "BatchWriteItem", false).path("requestParameters").path("requestItems").toString(),
                equalTo("""
                        [{"operation":"Put","tableName":"%s","key":{"pk":"batch","sk":"1"},"items":["pk","sk","secret"]},\
                        {"operation":"Delete","tableName":"%s","key":{"pk":"gone","sk":"2"}}]""".formatted(table, table)));
        JsonNode batchGet = only(records, "BatchGetItem", false);
        assertThat(batchGet.path("readOnly").asBoolean(), equalTo(true));
        assertThat(batchGet.path("requestParameters").path("requestItems").toString(), equalTo("""
                [{"tableName":"%s","keys":[{"pk":"batch","sk":"1"}],"consistentRead":true}]""".formatted(table)));
        assertThat(only(records, "TransactWriteItems", false).path("requestParameters").path("requestItems")
                .toString(), equalTo("""
                [{"operation":"Put","tableName":"%s","key":{"pk":"tx","sk":"1"},"items":["pk","sk","secret"]}]"""
                .formatted(table)));
        JsonNode transactGet = only(records, "TransactGetItems", false);
        assertThat(transactGet.path("readOnly").asBoolean(), equalTo(true));
        assertThat(transactGet.path("requestParameters").path("requestItems").toString(), equalTo("""
                [{"operation":"Get","tableName":"%s","key":{"pk":"tx","sk":"1"}}]""".formatted(table)));

        assertThat(only(records, "DeleteItem", false).path("requestParameters").path("returnValue").asString(),
                equalTo("ALL_OLD"));
    }

    @Test
    void partiQlStatementsAreRecordedWithTheValuesOfOtherAttributesRedacted() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String table = "ct-ddbp-" + suffix;
        String logs = "ct-ddbp-logs-" + suffix;
        String secret = "zz" + suffix + "zz";
        String tableArn = createTable(account, table, false);
        startTrail(account, "ct-ddbp-" + suffix, logs, tableSelector(tableArn), null);

        String insert = "INSERT INTO \"" + table + "\" VALUE {'pk':'public', 'sk':2.500, 'secret':'" + secret + "'}";
        statement(account, insert, null).statusCode(200);
        statement(account, "UPDATE \"" + table + "\" SET secret='" + secret + "', other=-42 WHERE pk='public' "
                + "AND sk=2.500", null).statusCode(200);
        statement(account, "SELECT * FROM \"" + table + "\" WHERE pk=? AND sk=?",
                "[{\"S\": \"public\"}, {\"N\": \"2.5\"}]").statusCode(200);
        dynamoDb(account, "BatchExecuteStatement", """
                {"Statements": [{"Statement": "SELECT * FROM \\"%s\\" WHERE pk='public' AND sk=2.500"}]}"""
                .formatted(table)).statusCode(200);
        dynamoDb(account, "ExecuteTransaction", """
                {"TransactStatements": [{"Statement": "SELECT * FROM \\"%s\\" WHERE pk='public' AND sk=2.500"}]}"""
                .formatted(table)).statusCode(200);

        List<JsonNode> records = dynamoDbRecords(account, logs);
        for (JsonNode record : records) {
            // Every PartiQL record of 2026 is a write, SELECT included.
            assertThat(record.path("readOnly").asBoolean(), equalTo(false));
            assertThat(record.toString(), record.toString().contains(secret), equalTo(false));
            assertThat(record.path("resources").get(0).path("ARN").asString(), equalTo(tableArn));
        }
        List<String> statements = named(records, "ExecuteStatement").stream()
                .map(record -> record.path("requestParameters").path("statement").asString()).toList();
        assertThat(statements, containsInAnyOrder(
                "INSERT INTO \"" + table + "\" VALUE {'pk':'public', 'sk':2.500, 'secret':" + REDACTED + "}",
                "UPDATE \"" + table + "\" SET secret=" + REDACTED + ", other=-" + REDACTED
                        + " WHERE pk='public' AND sk=2.500",
                "SELECT * FROM \"" + table + "\" WHERE pk=? AND sk=?"));
        for (JsonNode record : named(records, "ExecuteStatement")) {
            assertThat(record.path("requestParameters").size(), equalTo(1));
        }
        assertThat(only(records, "BatchExecuteStatement", false).path("requestParameters").toString(), equalTo("""
                {"requestItems":[{"statement":"SELECT * FROM \\"%s\\" WHERE pk='public' AND sk=2.500"}],\
                "returnConsumedCapacity":"NONE"}""".formatted(table)));
        assertThat(only(records, "ExecuteTransaction", false).path("requestParameters").toString(), equalTo("""
                {"requestItems":[{"statement":"SELECT * FROM \\"%s\\" WHERE pk='public' AND sk=2.500"}]}"""
                .formatted(table)));
    }

    @Test
    void aCallIamEnforcementRefusesIsRecordedWithItsParameters() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String table = "ct-ddbr-" + suffix;
        String logs = "ct-ddbr-logs-" + suffix;
        String secret = "zz" + suffix + "zz";
        String tableArn = createTable(account, table, false);
        startTrail(account, "ct-ddbr-" + suffix, logs, tableSelector(tableArn), null);
        String user = "ct-ddbr-user-" + suffix;
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);

        String select = "SELECT * FROM \"" + table + "\" WHERE pk='public' AND sk=1.250 AND secret='" + secret + "'";
        String answer = dynamoDb(credentials.accessKeyId(), "ExecuteStatement",
                "{\"Statement\": \"" + select.replace("\"", "\\\"") + "\"}")
                .statusCode(400).extract().jsonPath().getString("message");
        dynamoDb(credentials.accessKeyId(), "GetItem", """
                {"TableName": "%s", "Key": {"pk": {"S": "public"}, "sk": {"N": "1.250"}}}""".formatted(table))
                .statusCode(400);

        // Records of 2026 of a PartiQL call IAM refused carry AccessDenied, the refusal's message and the
        // statement as an answered call's record does, its other attributes' values redacted.
        List<JsonNode> records = dynamoDbRecords(account, logs);
        JsonNode refused = only(records, "ExecuteStatement", true);
        assertThat(refused.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refused.path("errorMessage").asString(), equalTo(answer));
        assertThat(refused.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(refused.path("readOnly").asBoolean(), equalTo(false));
        assertThat(refused.path("requestParameters").path("statement").asString(), equalTo(
                "SELECT * FROM \"" + table + "\" WHERE pk='public' AND sk=1.250 AND secret=" + REDACTED));
        assertThat(refused.path("responseElements").isNull(), equalTo(true));
        assertThat(refused.path("resources").toString(), equalTo("""
                [{"accountId":"%s","type":"AWS::DynamoDB::Table","ARN":"%s"}]""".formatted(account, tableArn)));
        assertThat(refused.toString().contains(secret), equalTo(false));
        JsonNode get = only(records, "GetItem", true);
        assertThat(get.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(get.path("requestParameters").path("key").path("pk").asString(), equalTo("public"));
        assertThat(get.path("resources").get(0).path("ARN").asString(), equalTo(tableArn));
    }

    @Test
    void streamReadsNameTheTableAndTheStream() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String table = "ct-ddbs-" + suffix;
        String logs = "ct-ddbs-logs-" + suffix;
        String tableArn = createTable(account, table, true);
        String streamArn = dynamoDb(account, "DescribeTable", "{\"TableName\": \"" + table + "\"}").statusCode(200)
                .extract().path("Table.LatestStreamArn");
        startTrail(account, "ct-ddbs-" + suffix, logs, """
                [{"Name":"streams","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::DynamoDB::Stream"]}]}]""", null);

        dynamoDb(account, "PutItem", """
                {"TableName": "%s", "Item": {"pk": {"S": "a"}, "sk": {"N": "1"}}}""".formatted(table))
                .statusCode(200);
        String shardId = streams(account, "DescribeStream", "{\"StreamArn\": \"" + streamArn + "\"}")
                .statusCode(200).extract().path("StreamDescription.Shards[0].ShardId");
        String iterator = streams(account, "GetShardIterator", "{\"StreamArn\": \"" + streamArn
                + "\", \"ShardId\": \"" + shardId + "\", \"ShardIteratorType\": \"TRIM_HORIZON\"}")
                .statusCode(200).extract().path("ShardIterator");
        streams(account, "GetRecords", "{\"ShardIterator\": \"" + iterator + "\"}").statusCode(200);

        List<JsonNode> records = dynamoDbRecords(account, logs);
        assertThat(named(records, "PutItem"), hasSize(0));
        String resources = """
                [{"accountId":"%s","type":"AWS::DynamoDB::Table","ARN":"%s"},\
                {"accountId":"%s","type":"AWS::DynamoDB::Stream","ARN":"%s"}]"""
                .formatted(account, tableArn, account, streamArn);
        JsonNode shardIterator = only(records, "GetShardIterator", false);
        assertThat(shardIterator.path("readOnly").asBoolean(), equalTo(true));
        assertThat(shardIterator.path("requestParameters").path("streamArn").asString(), equalTo(streamArn));
        assertThat(shardIterator.path("requestParameters").path("shardIteratorType").asString(),
                equalTo("TRIM_HORIZON"));
        assertThat(shardIterator.path("resources").toString(), equalTo(resources));
        JsonNode read = only(records, "GetRecords", false);
        assertThat(read.path("requestParameters").path("shardIterator").asString(), equalTo(iterator));
        assertThat(read.path("responseElements").isNull(), equalTo(true));
        assertThat(read.path("resources").toString(), equalTo(resources));
    }

    @Test
    void aBasicSelectorSelectsEveryTableAndItsReadWriteType() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String table = "ct-ddbb-" + suffix;
        String logs = "ct-ddbb-logs-" + suffix;
        createTable(account, table, false);
        startTrail(account, "ct-ddbb-" + suffix, logs, null, """
                [{"ReadWriteType":"ReadOnly","IncludeManagementEvents":false,
                  "DataResources":[{"Type":"AWS::DynamoDB::Table","Values":["arn:aws:dynamodb"]}]}]""");

        dynamoDb(account, "PutItem", """
                {"TableName": "%s", "Item": {"pk": {"S": "a"}, "sk": {"N": "1"}}}""".formatted(table))
                .statusCode(200);
        dynamoDb(account, "GetItem", """
                {"TableName": "%s", "Key": {"pk": {"S": "a"}, "sk": {"N": "1"}}}""".formatted(table))
                .statusCode(200);

        assertThat(dynamoDbRecords(account, logs).stream().map(r -> r.path("eventName").asString()).toList(),
                containsInAnyOrder("GetItem"));
        // "The CloudTrail Event history doesn't record data events."
        assertThat(CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), "LookupEvents", """
                {"LookupAttributes":[{"AttributeKey":"EventName","AttributeValue":"GetItem"}]}""")
                .then().statusCode(200).extract().jsonPath().getList("Events"), hasSize(0));
    }

    /** An account of its own, so that this test reads only its own records. */
    private static String account() {
        return "6615" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private static String tableSelector(String tableArn) {
        return """
                [{"Name":"table","FieldSelectors":[
                  {"Field":"eventCategory","Equals":["Data"]},
                  {"Field":"resources.type","Equals":["AWS::DynamoDB::Table"]},
                  {"Field":"resources.ARN","Equals":["%s"]}]}]""".formatted(tableArn);
    }

    private String createTable(String account, String table, boolean stream) {
        String streamSpecification = stream
                ? ", \"StreamSpecification\": {\"StreamEnabled\": true, \"StreamViewType\": \"NEW_IMAGE\"}" : "";
        String tableArn = dynamoDb(account, "CreateTable", "{\"TableName\": \"" + table + "\", " + KEY_SCHEMA
                + streamSpecification + "}").statusCode(200).extract().path("TableDescription.TableArn");
        cleanup.register(() -> dynamoDb(account, "DeleteTable", "{\"TableName\": \"" + table + "\"}"));
        return tableArn;
    }

    private void startTrail(String account, String trail, String bucket, String advancedSelectors,
                            String basicSelectors) {
        given().port(baseUri.getPort()).header("Authorization", auth(account, "s3"))
                .when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth(account, "s3"), bucket));
        cloudTrail(account, "CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + bucket + "\"}");
        cleanup.register(() -> cloudTrail(account, "DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        if (advancedSelectors != null) {
            cloudTrail(account, "PutEventSelectors", "{\"TrailName\":\"" + trail + "\",\"AdvancedEventSelectors\":"
                    + advancedSelectors + "}");
        }
        if (basicSelectors != null) {
            cloudTrail(account, "PutEventSelectors", "{\"TrailName\":\"" + trail + "\",\"EventSelectors\":"
                    + basicSelectors + "}");
        }
        cloudTrail(account, "StartLogging", "{\"Name\":\"" + trail + "\"}");
    }

    private static void cloudTrail(String account, String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), action, body).then().statusCode(200);
    }

    private ValidatableResponse statement(String account, String statement, String parameters) {
        String escaped = statement.replace("\\", "\\\\").replace("\"", "\\\"");
        return dynamoDb(account, "ExecuteStatement", "{\"Statement\": \"" + escaped + "\""
                + (parameters == null ? "" : ", \"Parameters\": " + parameters) + "}");
    }

    private ValidatableResponse dynamoDb(String accessKeyId, String action, String body) {
        return call(accessKeyId, "DynamoDB_20120810." + action, body);
    }

    private ValidatableResponse streams(String accessKeyId, String action, String body) {
        return call(accessKeyId, "DynamoDBStreams_20120810." + action, body);
    }

    private ValidatableResponse call(String accessKeyId, String target, String body) {
        return given().port(baseUri.getPort())
                .header("Authorization", auth(accessKeyId, REGION, "dynamodb"))
                .header("X-Amz-Target", target)
                .contentType("application/x-amz-json-1.0")
                .body(body)
                .when().post("/")
                .then();
    }

    /** The DynamoDB records of {@code account}, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> dynamoDbRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> "dynamodb.amazonaws.com".equals(record.path("eventSource").asString()))
                .toList();
    }

    private static List<JsonNode> named(List<JsonNode> records, String eventName) {
        return records.stream().filter(record -> eventName.equals(record.path("eventName").asString())).toList();
    }

    private static JsonNode only(List<JsonNode> records, String eventName, boolean failed) {
        List<JsonNode> found = named(records, eventName).stream()
                .filter(record -> record.has("errorCode") == failed)
                .toList();
        assertThat(eventName + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}
