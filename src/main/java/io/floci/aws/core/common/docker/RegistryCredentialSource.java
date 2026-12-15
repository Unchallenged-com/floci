package io.floci.aws.core.common.docker;

import com.github.dockerjava.api.model.AuthConfig;

import java.util.Optional;

/**
 * Credentials Floci itself holds for a registry it serves, which its own pulls present there when no credential is
 * configured for that registry ({@code floci.docker.registry-credentials}).
 */
public interface RegistryCredentialSource {

    /** The credential for {@code registryHost}, as an image reference names it, or empty for a registry not served. */
    Optional<AuthConfig> credentialFor(String registryHost);
}
