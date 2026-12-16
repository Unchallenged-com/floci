package io.floci.aws.services.cognito.model;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import io.quarkus.runtime.annotations.RegisterForReflection;

/**
 * Where a session's refresh tokens stand once an app client with refresh token rotation has rotated
 * one: the token that refreshes it now, and the token rotated out last, which a retry may still present
 * until its grace period ends. Tokens are kept as their SHA-256 digests. The session's client and issue
 * time tell when none of its tokens can refresh any more, and the entry can go.
 */
@RegisterForReflection
public class RefreshTokenRotation {

    private final String currentTokenHash;
    private final String previousTokenHash;
    private final long previousValidUntil;
    private final String clientId;
    private final long sessionIssuedAt;

    @JsonCreator
    public RefreshTokenRotation(
            @JsonProperty("currentTokenHash") String currentTokenHash,
            @JsonProperty("previousTokenHash") String previousTokenHash,
            @JsonProperty("previousValidUntil") long previousValidUntil,
            @JsonProperty("clientId") String clientId,
            @JsonProperty("sessionIssuedAt") long sessionIssuedAt) {
        this.currentTokenHash = currentTokenHash;
        this.previousTokenHash = previousTokenHash;
        this.previousValidUntil = previousValidUntil;
        this.clientId = clientId;
        this.sessionIssuedAt = sessionIssuedAt;
    }

    public String getCurrentTokenHash() {
        return currentTokenHash;
    }

    public String getPreviousTokenHash() {
        return previousTokenHash;
    }

    /** Epoch milliseconds until which the token rotated out last is still accepted, as a retry. */
    public long getPreviousValidUntil() {
        return previousValidUntil;
    }

    /** The app client the session's tokens were issued to. */
    public String getClientId() {
        return clientId;
    }

    /** Epoch milliseconds at which the session's first refresh token was issued, which its rotations keep. */
    public long getSessionIssuedAt() {
        return sessionIssuedAt;
    }
}
