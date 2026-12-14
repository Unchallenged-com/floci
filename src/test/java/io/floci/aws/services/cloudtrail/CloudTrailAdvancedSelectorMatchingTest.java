package io.floci.aws.services.cloudtrail;

import io.floci.aws.services.cloudtrail.model.AdvancedEventSelector;
import io.floci.aws.services.cloudtrail.model.AdvancedFieldSelector;
import io.floci.aws.services.cloudtrail.model.DataResource;
import io.floci.aws.services.cloudtrail.model.EventSelector;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for {@link CloudTrailService}'s advanced-selector field matcher, the building
 * block for AdvancedEventSelectors evaluation. Full capture/exclusion pipeline coverage lives
 * in {@code CloudTrailAdvancedSelectorsIntegrationTest}.
 */
class CloudTrailAdvancedSelectorMatchingTest {

    private static final String OTHER_BUCKET_ARN = "arn:aws:s3:::other-bucket/key";
    private static final String LOG_BUCKET_ARN = "arn:aws:s3:::log-bucket/some-key";
    private static final String OBJECT_TYPE = "AWS::S3::Object";
    private static final String BUCKET_TYPE = "AWS::S3::Bucket";
    private static final String S3_SOURCE = "s3.amazonaws.com";
    private static final String DYNAMODB_SOURCE = "dynamodb.amazonaws.com";
    private static final String TABLE_TYPE = "AWS::DynamoDB::Table";
    private static final String STREAM_TYPE = "AWS::DynamoDB::Stream";
    private static final String TABLE_ARN = "arn:aws:dynamodb:us-east-1:000000000000:table/music";
    private static final String STREAM_ARN = TABLE_ARN + "/stream/2026-09-17T08:49:39.787";

    @Test
    void eventCategoryEquals_matchesDataEvents() {
        AdvancedFieldSelector fs = new AdvancedFieldSelector(
                "eventCategory", List.of("Data"), null, null, null, null, null);
        assertTrue(CloudTrailService.matchesAdvancedFieldSelector(fs, event(OTHER_BUCKET_ARN, OBJECT_TYPE)));
    }

    @Test
    void eventCategoryEquals_rejectsNonDataValue() {
        AdvancedFieldSelector fs = new AdvancedFieldSelector(
                "eventCategory", List.of("Management"), null, null, null, null, null);
        assertFalse(CloudTrailService.matchesAdvancedFieldSelector(fs, event(OTHER_BUCKET_ARN, OBJECT_TYPE)));
    }

    @Test
    void resourcesTypeEquals_matchesS3Object() {
        AdvancedFieldSelector fs = new AdvancedFieldSelector(
                "resources.type", List.of("AWS::S3::Object"), null, null, null, null, null);
        assertTrue(CloudTrailService.matchesAdvancedFieldSelector(fs, event(OTHER_BUCKET_ARN, OBJECT_TYPE)));
    }

    @Test
    void resourcesTypeEquals_rejectsBucketLevelOperation() {
        // Bucket-level calls (ListObjects, no object key) are AWS::S3::Bucket resources:
        // an AWS::S3::Object DataResource selector must never match them.
        AdvancedFieldSelector fs = new AdvancedFieldSelector(
                "resources.type", List.of("AWS::S3::Object"), null, null, null, null, null);
        assertFalse(CloudTrailService.matchesAdvancedFieldSelector(fs, event("arn:aws:s3:::other-bucket", BUCKET_TYPE)));
    }

    @Test
    void resourcesArnNotStartsWith_excludesMatchingPrefix() {
        AdvancedFieldSelector fs = new AdvancedFieldSelector(
                "resources.ARN", null, null, null, List.of("arn:aws:s3:::log-bucket/"), null, null);
        assertFalse(CloudTrailService.matchesAdvancedFieldSelector(fs, event(LOG_BUCKET_ARN, OBJECT_TYPE)));
        assertTrue(CloudTrailService.matchesAdvancedFieldSelector(fs, event(OTHER_BUCKET_ARN, OBJECT_TYPE)));
    }

    @Test
    void resourcesArnStartsWith_onlyMatchesGivenPrefix() {
        AdvancedFieldSelector fs = new AdvancedFieldSelector(
                "resources.ARN", null, null, List.of("arn:aws:s3:::log-bucket/"), null, null, null);
        assertTrue(CloudTrailService.matchesAdvancedFieldSelector(fs, event(LOG_BUCKET_ARN, OBJECT_TYPE)));
        assertFalse(CloudTrailService.matchesAdvancedFieldSelector(fs, event(OTHER_BUCKET_ARN, OBJECT_TYPE)));
    }

    @Test
    void resourcesArnEndsWithAndNotEndsWith() {
        AdvancedFieldSelector endsWith = new AdvancedFieldSelector(
                "resources.ARN", null, null, null, null, List.of("some-key"), null);
        assertTrue(CloudTrailService.matchesAdvancedFieldSelector(endsWith, event(LOG_BUCKET_ARN, OBJECT_TYPE)));

        AdvancedFieldSelector notEndsWith = new AdvancedFieldSelector(
                "resources.ARN", null, null, null, null, null, List.of("some-key"));
        assertFalse(CloudTrailService.matchesAdvancedFieldSelector(notEndsWith, event(LOG_BUCKET_ARN, OBJECT_TYPE)));
    }

    @Test
    void readOnlyEquals_matchesTheEventsAccessLevel() {
        AdvancedFieldSelector readOnly = new AdvancedFieldSelector(
                "readOnly", List.of("true"), null, null, null, null, null);
        AdvancedFieldSelector writeOnly = new AdvancedFieldSelector(
                "readOnly", List.of("false"), null, null, null, null, null);
        assertTrue(CloudTrailService.matchesAdvancedFieldSelector(readOnly, event("GetObject")));
        assertFalse(CloudTrailService.matchesAdvancedFieldSelector(readOnly, event("PutObject")));
        assertTrue(CloudTrailService.matchesAdvancedFieldSelector(writeOnly, event("PutObject")));
        assertFalse(CloudTrailService.matchesAdvancedFieldSelector(writeOnly, event("GetObject")));
    }

    @Test
    void eventNameEqualsAndNotEquals() {
        AdvancedFieldSelector equals = new AdvancedFieldSelector(
                "eventName", List.of("PutObject", "DeleteObject"), null, null, null, null, null);
        assertTrue(CloudTrailService.matchesAdvancedFieldSelector(equals, event("DeleteObject")));
        assertFalse(CloudTrailService.matchesAdvancedFieldSelector(equals, event("GetObject")));

        AdvancedFieldSelector notEquals = new AdvancedFieldSelector(
                "eventName", null, List.of("GetObject"), null, null, null, null);
        assertFalse(CloudTrailService.matchesAdvancedFieldSelector(notEquals, event("GetObject")));
        assertTrue(CloudTrailService.matchesAdvancedFieldSelector(notEquals, event("PutObject")));
    }

    @Test
    void eventSourceAndEventType_areThoseOfAnS3ApiCall() {
        AdvancedFieldSelector source = new AdvancedFieldSelector(
                "eventSource", List.of("s3.amazonaws.com"), null, null, null, null, null);
        AdvancedFieldSelector notServiceEvents = new AdvancedFieldSelector(
                "eventType", null, List.of("AwsServiceEvent"), null, null, null, null);
        assertTrue(CloudTrailService.matchesAdvancedFieldSelector(source, event("PutObject")));
        assertTrue(CloudTrailService.matchesAdvancedFieldSelector(notServiceEvents, event("PutObject")));
    }

    @Test
    void userIdentityArn_isResolvedOnlyWhenASelectorFiltersOnIt() {
        AtomicInteger lookups = new AtomicInteger();
        CloudTrailService.DataEventFields event = new CloudTrailService.DataEventFields(
                S3_SOURCE, "PutObject", false, OBJECT_TYPE, OTHER_BUCKET_ARN, () -> {
                    lookups.incrementAndGet();
                    return "arn:aws:iam::000000000000:user/alice";
                });
        AdvancedFieldSelector type = new AdvancedFieldSelector(
                "resources.type", List.of(OBJECT_TYPE), null, null, null, null, null);
        assertTrue(CloudTrailService.matchesAdvancedFieldSelector(type, event));
        assertEquals(0, lookups.get());

        AdvancedFieldSelector user = new AdvancedFieldSelector(
                "userIdentity.arn", null, null, null, null, List.of(":user/alice"), null);
        AdvancedFieldSelector notUser = new AdvancedFieldSelector(
                "userIdentity.arn", null, List.of("arn:aws:iam::000000000000:user/alice"),
                null, null, null, null);
        assertTrue(CloudTrailService.matchesAdvancedFieldSelector(user, event));
        assertFalse(CloudTrailService.matchesAdvancedFieldSelector(notUser, event));
        assertEquals(1, lookups.get());
    }

    @Test
    void sessionCredentialFromConsole_isNeverTrueOutsideAConsoleSession() {
        AdvancedFieldSelector console = new AdvancedFieldSelector(
                "sessionCredentialFromConsole", List.of("true"), null, null, null, null, null);
        AdvancedFieldSelector notConsole = new AdvancedFieldSelector(
                "sessionCredentialFromConsole", null, List.of("true"), null, null, null, null);
        assertFalse(CloudTrailService.matchesAdvancedFieldSelector(console, event("PutObject")));
        assertTrue(CloudTrailService.matchesAdvancedFieldSelector(notConsole, event("PutObject")));
    }

    @Test
    void unknownField_neverMatches() {
        AdvancedFieldSelector fs = new AdvancedFieldSelector(
                "requestParameters.key", List.of("key"), null, null, null, null, null);
        assertFalse(CloudTrailService.matchesAdvancedFieldSelector(fs, event(OTHER_BUCKET_ARN, OBJECT_TYPE)));
    }

    @Test
    void aTableSelectorSelectsAStreamEventThroughItsTable() {
        // "If you specify AWS::DynamoDB::Table as a resource type, it will log both DynamoDB table and
        // DynamoDB streams events by default", and a stream event's record names both resources.
        List<CloudTrailService.DataEventFields> getRecords = dynamoDb("GetRecords", true, TABLE_ARN, STREAM_ARN);
        assertTrue(CloudTrailService.matchesAdvancedSelectors(List.of(selector(TABLE_TYPE, TABLE_ARN)), getRecords));
        assertTrue(CloudTrailService.matchesAdvancedSelectors(List.of(selector(STREAM_TYPE, STREAM_ARN)),
                getRecords));
        assertFalse(CloudTrailService.matchesAdvancedSelectors(List.of(selector(STREAM_TYPE, TABLE_ARN)),
                getRecords));
    }

    @Test
    void aStreamSelectorDoesNotSelectAnItemEvent() {
        List<CloudTrailService.DataEventFields> putItem = dynamoDb("PutItem", false, TABLE_ARN, null);
        assertFalse(CloudTrailService.matchesAdvancedSelectors(List.of(selector(STREAM_TYPE, STREAM_ARN)), putItem));
        assertTrue(CloudTrailService.matchesAdvancedSelectors(List.of(selector(TABLE_TYPE, TABLE_ARN)), putItem));
    }

    @Test
    void readOnlyIsTheEventsOwnNotItsName() {
        // PartiQL SELECT statements are recorded with "readOnly": false.
        CloudTrailService.DataEventFields select = new CloudTrailService.DataEventFields(DYNAMODB_SOURCE,
                "ExecuteStatement", false, TABLE_TYPE, TABLE_ARN, () -> "");
        AdvancedFieldSelector reads = new AdvancedFieldSelector(
                "readOnly", List.of("true"), null, null, null, null, null);
        assertFalse(CloudTrailService.matchesAdvancedFieldSelector(reads, select));
        AdvancedFieldSelector source = new AdvancedFieldSelector(
                "eventSource", List.of(DYNAMODB_SOURCE), null, null, null, null, null);
        assertTrue(CloudTrailService.matchesAdvancedFieldSelector(source, select));
    }

    @Test
    void aBasicTableSelectorSelectsEveryTableByThePrefixAndOneTableByItsArn() {
        List<CloudTrailService.DataEventResource> putItem = List.of(
                new CloudTrailService.DataEventResource("000000000000", TABLE_TYPE, TABLE_ARN));
        assertTrue(CloudTrailService.matchesBasicSelectors(List.of(basic("All", "arn:aws:dynamodb")), false,
                putItem));
        assertTrue(CloudTrailService.matchesBasicSelectors(List.of(basic("All", TABLE_ARN)), false, putItem));
        assertFalse(CloudTrailService.matchesBasicSelectors(List.of(basic("All", TABLE_ARN + "2")), false,
                putItem));
        assertFalse(CloudTrailService.matchesBasicSelectors(List.of(basic("ReadOnly", TABLE_ARN)), false,
                putItem));
    }

    @Test
    void aBasicSelectorSelectsNoQueue() {
        // "To log Amazon SQS data events with CloudTrail, you must use advanced event selectors".
        List<CloudTrailService.DataEventResource> sendMessage = List.of(new CloudTrailService.DataEventResource(
                "000000000000", "AWS::SQS::Queue", "arn:aws:sqs:us-east-1:000000000000:q"));
        EventSelector queues = new EventSelector("All", true, List.of(
                new DataResource("AWS::SQS::Queue", List.of("arn:aws:sqs:us-east-1:000000000000:q"))), null);
        assertFalse(CloudTrailService.matchesBasicSelectors(List.of(queues), false, sendMessage));
    }

    private static AdvancedEventSelector selector(String type, String arn) {
        return new AdvancedEventSelector("s", List.of(
                new AdvancedFieldSelector("eventCategory", List.of("Data"), null, null, null, null, null),
                new AdvancedFieldSelector("resources.type", List.of(type), null, null, null, null, null),
                new AdvancedFieldSelector("resources.ARN", List.of(arn), null, null, null, null, null)));
    }

    private static EventSelector basic(String readWriteType, String value) {
        return new EventSelector(readWriteType, true, List.of(new DataResource(TABLE_TYPE, List.of(value))), null);
    }

    private static List<CloudTrailService.DataEventFields> dynamoDb(String eventName, boolean readOnly,
                                                                     String tableArn, String streamArn) {
        List<CloudTrailService.DataEventFields> fields = new ArrayList<>();
        fields.add(new CloudTrailService.DataEventFields(DYNAMODB_SOURCE, eventName, readOnly, TABLE_TYPE, tableArn,
                () -> ""));
        if (streamArn != null) {
            fields.add(new CloudTrailService.DataEventFields(DYNAMODB_SOURCE, eventName, readOnly, STREAM_TYPE,
                    streamArn, () -> ""));
        }
        return fields;
    }

    private static CloudTrailService.DataEventFields event(String arn, String resourceType) {
        return new CloudTrailService.DataEventFields(S3_SOURCE, "PutObject", false, resourceType, arn, () -> "");
    }

    private static CloudTrailService.DataEventFields event(String eventName) {
        return new CloudTrailService.DataEventFields(S3_SOURCE, eventName,
                CloudTrailService.isReadOnlyEvent(eventName), OBJECT_TYPE, OTHER_BUCKET_ARN, () -> "");
    }
}
