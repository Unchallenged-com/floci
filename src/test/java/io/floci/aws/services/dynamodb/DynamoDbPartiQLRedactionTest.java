package io.floci.aws.services.dynamodb;

import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;

/**
 * "Non key attribute values will be redacted in the CloudTrail logs of actions using the PartiQL API"
 * (https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/understanding-ddb-log-entries.html): each
 * statement below is one a 2026 record, or the guide's example, shows, written in place, the rest of the
 * statement as sent.
 */
class DynamoDbPartiQLRedactionTest {

    private static final Set<String> KEYS = Set.of("pk", "sk");

    @Test
    void aComparisonOnAnotherAttributeIsRedactedAndTheKeysAreKept() {
        assertThat(DynamoDbPartiQLRedaction.redact(
                "SELECT * FROM \"t\" WHERE pk='public' AND sk=1.250 AND secret='private-first' ", KEYS),
                equalTo("SELECT * FROM \"t\" WHERE pk='public' AND sk=1.250 AND secret=***(Redacted) "));
    }

    @Test
    void theGuidesExampleIsRedactedAsTheGuideShowsIt() {
        assertThat(DynamoDbPartiQLRedaction.redact("SELECT * FROM Music WHERE Artist = 'No One You Know' AND "
                + "SongTitle = 'Call Me Today' AND nonKeyAttr = 'secret'", Set.of("Artist", "SongTitle")),
                equalTo("SELECT * FROM Music WHERE Artist = 'No One You Know' AND SongTitle = 'Call Me Today' AND "
                        + "nonKeyAttr = ***(Redacted)"));
    }

    @Test
    void anUpdateKeepsTheSignOfARedactedNumber() {
        assertThat(DynamoDbPartiQLRedaction.redact(
                "UPDATE \"t\" SET secret='updated-first', other=-42 WHERE pk='public' AND sk=1.250", KEYS),
                equalTo("UPDATE \"t\" SET secret=***(Redacted), other=-***(Redacted) WHERE pk='public' AND sk=1.250"));
    }

    @Test
    void anInsertKeepsItsAttributeNamesAndItsKeys() {
        assertThat(DynamoDbPartiQLRedaction.redact(
                "INSERT INTO \"t\" VALUE {'pk':'insert-first', 'sk':2.500, 'secret':'insert-private-first'}", KEYS),
                equalTo("INSERT INTO \"t\" VALUE {'pk':'insert-first', 'sk':2.500, 'secret':***(Redacted)}"));
    }

    @Test
    void everyValueOfANestedDocumentIsRedacted() {
        assertThat(DynamoDbPartiQLRedaction.redact(
                "UPDATE \"t\" SET secret={'a':[1,'b',3]} WHERE pk='public' AND sk=1.250", KEYS),
                equalTo("UPDATE \"t\" SET secret={***(Redacted):[***(Redacted),***(Redacted),***(Redacted)]} "
                        + "WHERE pk='public' AND sk=1.250"));
    }

    @Test
    void parametersAndReturningAreKept() {
        String statement = "UPDATE \"t\" SET secret=? WHERE pk=? AND sk=? RETURNING ALL NEW *";
        assertThat(DynamoDbPartiQLRedaction.redact(statement, KEYS), equalTo(statement));
    }

    @Test
    void aQuoteInsideAStringIsPartOfTheString() {
        assertThat(DynamoDbPartiQLRedaction.redact("SELECT * FROM \"t\" WHERE pk='o''neil' AND note='it''s'", KEYS),
                equalTo("SELECT * FROM \"t\" WHERE pk='o''neil' AND note=***(Redacted)"));
    }

    @Test
    void aQuotedAttributeNameIsAKeyToo() {
        assertThat(DynamoDbPartiQLRedaction.redact("SELECT * FROM \"t\" WHERE \"pk\"='a' AND \"v\"='b'", KEYS),
                equalTo("SELECT * FROM \"t\" WHERE \"pk\"='a' AND \"v\"=***(Redacted)"));
    }
}
