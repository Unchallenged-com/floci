package io.floci.aws.services.ecr.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import io.floci.aws.services.iam.IamService;
import io.floci.aws.services.iam.TokenCreator;
import io.floci.aws.services.iam.model.SessionCredential;
import io.quarkus.runtime.annotations.RegisterForReflection;

import java.time.Instant;

/**
 * The caller a registry token was issued to under IAM enforcement, whose policies each registry request made with the
 * token is decided on, kept until the token expires. Stored, as the token outlives a restart: the
 * {@link TokenCreator}'s parts, with no caller for one whose uses are not checked.
 */
@RegisterForReflection
@JsonIgnoreProperties(ignoreUnknown = true)
public class RegistryTokenCreator {

    private String tokenId;
    private IamService.CallerArns caller;
    private String accountId;
    private SessionCredential session;
    private Instant expiresAt;

    public RegistryTokenCreator() {}

    public RegistryTokenCreator(String tokenId, TokenCreator creator, Instant expiresAt) {
        this.tokenId = tokenId;
        this.caller = creator.caller();
        this.accountId = creator.accountId();
        this.session = creator.session();
        this.expiresAt = expiresAt;
    }

    /** The creator as a use of the token is decided on: unchecked for a caller whose uses are not checked. */
    public TokenCreator creator() {
        return caller == null ? TokenCreator.unchecked() : new TokenCreator(caller, accountId, session);
    }

    public String getTokenId() { return tokenId; }
    public void setTokenId(String tokenId) { this.tokenId = tokenId; }
    public IamService.CallerArns getCaller() { return caller; }
    public void setCaller(IamService.CallerArns caller) { this.caller = caller; }
    public String getAccountId() { return accountId; }
    public void setAccountId(String accountId) { this.accountId = accountId; }
    public SessionCredential getSession() { return session; }
    public void setSession(SessionCredential session) { this.session = session; }
    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
}
