package io.floci.aws.services.ecr.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import io.quarkus.runtime.annotations.RegisterForReflection;

/**
 * The secrets behind registry authentication, base64url: the key registry tokens are signed with, and the password
 * Floci's own pulls of the images it runs present. Stored rather than held in memory, so that a token issued before a
 * restart is still valid for its 12 hours after it, and the credential an EKS node's registry mirror was given keeps
 * working.
 */
@RegisterForReflection
@JsonIgnoreProperties(ignoreUnknown = true)
public class RegistryTokenKeys {

    private String signingKey;
    private String flociPassword;

    public RegistryTokenKeys() {}

    public RegistryTokenKeys(String signingKey, String flociPassword) {
        this.signingKey = signingKey;
        this.flociPassword = flociPassword;
    }

    public String getSigningKey() { return signingKey; }
    public void setSigningKey(String signingKey) { this.signingKey = signingKey; }
    public String getFlociPassword() { return flociPassword; }
    public void setFlociPassword(String flociPassword) { this.flociPassword = flociPassword; }
}
