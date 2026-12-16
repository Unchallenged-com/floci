package io.floci.aws.services.dynamodb;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Set;

/**
 * A PartiQL statement as CloudTrail records it: "Non key attribute values will be redacted in the CloudTrail logs
 * of actions using the PartiQL API"
 * (https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/understanding-ddb-log-entries.html), each
 * redacted value written {@code ***(Redacted)} in place, the rest of the statement as sent, its spaces included.
 *
 * <p>A value is a key's, and kept, where records of 2026 keep it: compared with a key attribute
 * ({@code WHERE pk='public' AND sk=1.250}), or given to one in the tuple an {@code INSERT} inserts
 * ({@code VALUE {'pk':'public', 'sk':3, 'secret':***(Redacted)}}), whose attribute names stay. Every other string or
 * number is redacted, each value of a document on its own, its map keys included
 * ({@code SET secret={***(Redacted):[***(Redacted),***(Redacted)]}}), and a negative number keeps its sign
 * ({@code other=-***(Redacted)}). Parameters ({@code ?}) are not values of the statement, and stay.
 */
final class DynamoDbPartiQLRedaction {

    static final String REDACTED = "***(Redacted)";

    private static final Set<String> COMPARISONS = Set.of("=", "<>", "!=", "<", "<=", ">", ">=");

    private enum Kind { STRING, NUMBER, NAME, QUOTED_NAME, SYMBOL }

    private record Token(Kind kind, String text, int start, int end) {
        boolean is(String symbol) {
            return kind == Kind.SYMBOL && text.equals(symbol);
        }

        boolean isValue() {
            return kind == Kind.STRING || kind == Kind.NUMBER;
        }

        boolean isName() {
            return kind == Kind.NAME || kind == Kind.QUOTED_NAME;
        }
    }

    private DynamoDbPartiQLRedaction() {
    }

    /** {@code statement} with the values of attributes other than {@code keys} redacted. */
    static String redact(String statement, Set<String> keys) {
        if (statement == null) {
            return null;
        }
        List<Token> tokens = tokenize(statement);
        List<Token> redacted = new ArrayList<>();
        // One entry per open document: whether it is the tuple an INSERT inserts, whose names are attribute names.
        Deque<Boolean> documents = new ArrayDeque<>();
        for (int i = 0; i < tokens.size(); i++) {
            Token token = tokens.get(i);
            if (token.is("{") || token.is("[") || token.is("<<")) {
                boolean inserted = token.is("{") && documents.isEmpty() && i > 0
                        && tokens.get(i - 1).kind() == Kind.NAME && tokens.get(i - 1).text().equalsIgnoreCase("VALUE");
                documents.push(inserted);
                continue;
            }
            if (token.is("}") || token.is("]") || token.is(">>")) {
                if (!documents.isEmpty()) {
                    documents.pop();
                }
                continue;
            }
            if (!token.isValue()) {
                continue;
            }
            if (documents.isEmpty() ? !comparedWithKey(tokens, i, keys) : !insertedKeyOrName(tokens, i, documents, keys)) {
                redacted.add(token);
            }
        }
        StringBuilder written = new StringBuilder(statement);
        for (int i = redacted.size() - 1; i >= 0; i--) {
            written.replace(redacted.get(i).start(), redacted.get(i).end(), REDACTED);
        }
        return written.toString();
    }

    /** Whether the value at {@code i} is compared with a key attribute, on either side of the comparison. */
    private static boolean comparedWithKey(List<Token> tokens, int i, Set<String> keys) {
        int before = i - 1;
        if (before >= 0 && tokens.get(before).is("-")) {
            before--;
        }
        if (before >= 1 && COMPARISONS.contains(tokens.get(before).text()) && tokens.get(before).kind() == Kind.SYMBOL
                && isKey(tokens, before - 1, keys)) {
            return true;
        }
        return i + 2 < tokens.size() && tokens.get(i + 1).kind() == Kind.SYMBOL
                && COMPARISONS.contains(tokens.get(i + 1).text()) && isKey(tokens, i + 2, keys);
    }

    private static boolean isKey(List<Token> tokens, int i, Set<String> keys) {
        Token token = tokens.get(i);
        boolean step = (i > 0 && tokens.get(i - 1).is("."))
                || (i + 1 < tokens.size() && (tokens.get(i + 1).is(".") || tokens.get(i + 1).is("[")));
        return token.isName() && !step && keys.contains(token.text());
    }

    /**
     * Whether the value at {@code i}, in a document, is an attribute name of the tuple an INSERT inserts or the
     * value it gives a key attribute.
     */
    private static boolean insertedKeyOrName(List<Token> tokens, int i, Deque<Boolean> documents, Set<String> keys) {
        if (documents.size() != 1 || !documents.peek()) {
            return false;
        }
        Token token = tokens.get(i);
        boolean name = token.kind() == Kind.STRING && i + 1 < tokens.size() && tokens.get(i + 1).is(":");
        if (name) {
            return true;
        }
        int colon = i - 1;
        if (colon >= 0 && tokens.get(colon).is("-")) {
            colon--;
        }
        return colon >= 1 && tokens.get(colon).is(":") && tokens.get(colon - 1).kind() == Kind.STRING
                && keys.contains(tokens.get(colon - 1).text());
    }

    /** The statement's tokens, each with its span; a string's text is its value, its quotes undone. */
    private static List<Token> tokenize(String statement) {
        List<Token> tokens = new ArrayList<>();
        int n = statement.length();
        int i = 0;
        while (i < n) {
            char c = statement.charAt(i);
            int start = i;
            if (Character.isWhitespace(c)) {
                i++;
            } else if (statement.startsWith("--", i)) {
                while (i < n && statement.charAt(i) != '\n') {
                    i++;
                }
            } else if (statement.startsWith("/*", i)) {
                int end = statement.indexOf("*/", i + 2);
                i = end < 0 ? n : end + 2;
            } else if (c == '\'' || c == '"') {
                StringBuilder text = new StringBuilder();
                i++;
                while (i < n && (statement.charAt(i) != c || (i + 1 < n && statement.charAt(i + 1) == c))) {
                    text.append(statement.charAt(i));
                    i += statement.charAt(i) == c ? 2 : 1;
                }
                i = Math.min(i + 1, n);
                tokens.add(new Token(c == '\'' ? Kind.STRING : Kind.QUOTED_NAME, text.toString(), start, i));
            } else if (Character.isDigit(c) || (c == '.' && i + 1 < n && Character.isDigit(statement.charAt(i + 1))
                    && (tokens.isEmpty() || !endsOperand(tokens.getLast())))) {
                while (i < n && (Character.isDigit(statement.charAt(i)) || statement.charAt(i) == '.')) {
                    i++;
                }
                if (i < n && (statement.charAt(i) == 'e' || statement.charAt(i) == 'E')) {
                    i++;
                    if (i < n && (statement.charAt(i) == '+' || statement.charAt(i) == '-')) {
                        i++;
                    }
                    while (i < n && Character.isDigit(statement.charAt(i))) {
                        i++;
                    }
                }
                tokens.add(new Token(Kind.NUMBER, statement.substring(start, i), start, i));
            } else if (Character.isLetter(c) || c == '_') {
                while (i < n && (Character.isLetterOrDigit(statement.charAt(i)) || statement.charAt(i) == '_')) {
                    i++;
                }
                tokens.add(new Token(Kind.NAME, statement.substring(start, i), start, i));
            } else {
                String two = i + 1 < n ? statement.substring(i, i + 2) : "";
                i += Set.of("<>", "!=", "<=", ">=", "<<", ">>").contains(two) ? 2 : 1;
                tokens.add(new Token(Kind.SYMBOL, statement.substring(start, i), start, i));
            }
        }
        return tokens;
    }

    private static boolean endsOperand(Token token) {
        return token.isName() || token.isValue() || token.is(")") || token.is("]") || token.is("}");
    }
}
