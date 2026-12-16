package io.floci.aws.services.ecr.registry;

import com.github.dockerjava.api.model.AuthConfig;
import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.Base64Url;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.common.RequestContext;
import io.floci.aws.core.common.docker.RegistryCredentialSource;
import io.floci.aws.services.ecr.model.AuthorizationData;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The registry authorization tokens {@code GetAuthorizationToken} issues while
 * {@code floci.services.ecr.registry-auth-enabled} is on, and the check of the {@code Authorization} header a registry
 * request presents one in.
 *
 * <p>A token is what the API reference says: "a base64 encoded string that can be decoded and used in a docker login
 * command", "presented in the format user:password", valid 12 hours, and it "represents your IAM authentication
 * credentials": each one names the caller whose signed request it was issued for, so a registry request made with it
 * is that caller's. The user guide's regional token is "Valid in the same AWS Region that issued the token", and the
 * troubleshooting page adds that tokens "cannot be used across regions". The password is opaque, as AWS's is ("The
 * size of the authorization token returned by Amazon ECR is not fixed"): the caller, the Region and the expiry, signed
 * with a key this process holds, so a token keeps naming its caller after it expires and needs no store.
 *
 * <p>Floci's own pulls of the images it runs (Lambda, ECS, EMR Serverless) present a credential of their own
 * ({@link #credentialFor}), made by no IAM caller.
 */
@ApplicationScoped
public class EcrRegistryTokens implements RegistryCredentialSource {

    /** "The authorization token is valid for 12 hours." */
    static final Duration VALIDITY = Duration.ofHours(12);
    /** The user name every token carries: "retrieve a base64-encoded authorization token containing the username AWS". */
    static final String USER = "AWS";
    private static final String VERSION = "1";
    private static final String HMAC = "HmacSHA256";
    private static final Pattern REGISTRY_HOST = Pattern.compile(
            "^(?:[0-9]{12}\\.dkr\\.ecr\\.[a-z0-9-]+\\.)?localhost(?:\\.floci\\.io)?:([0-9]+)$");

    /** The IAM caller a registry request is made as, as its token names it. */
    public record RegistryCaller(String accessKeyId, String accountId, String region) {

        /** Floci itself, pulling an image it runs: no IAM caller. */
        public static final RegistryCaller FLOCI = new RegistryCaller(null, null, null);

        public boolean isFloci() {
            return this == FLOCI;
        }
    }

    /** What a registry request's {@code Authorization} header amounts to. */
    public sealed interface Check {
    }

    /** No credentials: the registry answers its challenge. */
    public record Missing() implements Check {
    }

    /** Credentials that are no token Floci issued, or not in the form a client sends one. */
    public record Malformed() implements Check {
    }

    /** A token issued in another Region than the registry's. */
    public record OtherRegion() implements Check {
    }

    /** A token past its expiry. */
    public record Expired() implements Check {
    }

    /** A live token, made by {@code caller}. */
    public record Valid(RegistryCaller caller) implements Check {
    }

    private final EmulatorConfig config;
    private final RequestContext requestContext;
    private final RegionResolver regionResolver;
    private final EcrRegistryManager registryManager;
    private final byte[] key;
    private final String flociPassword;
    private volatile Clock clock = Clock.systemUTC();

    @Inject
    public EcrRegistryTokens(EmulatorConfig config, RequestContext requestContext, RegionResolver regionResolver,
                             EcrRegistryManager registryManager) {
        this.config = config;
        this.requestContext = requestContext;
        this.regionResolver = regionResolver;
        this.registryManager = registryManager;
        SecureRandom random = new SecureRandom();
        this.key = new byte[32];
        random.nextBytes(key);
        byte[] floci = new byte[32];
        random.nextBytes(floci);
        this.flociPassword = Base64Url.encode(floci);
    }

    void setClock(Clock clock) {
        this.clock = clock;
    }

    /** Whether registry requests have to authenticate: {@code floci.services.ecr.registry-auth-enabled}. */
    public boolean enabled() {
        return config.services().ecr().registryAuthEnabled();
    }

    /**
     * A token for the caller of the current API request, in the Region it was signed for, with the
     * {@code proxyEndpoint} the client logs in to.
     */
    public AuthorizationData issue(String proxyEndpoint) {
        Instant expiresAt = clock.instant().plus(VALIDITY);
        String accessKeyId = requestContext.getAccessKeyId();
        String payload = String.join("|", VERSION, accessKeyId == null ? "" : accessKeyId,
                regionResolver.getAccountId(), regionResolver.getRegion(),
                Long.toString(expiresAt.toEpochMilli()));
        String password = Base64Url.encode(payload) + "." + Base64Url.encode(sign(payload));
        String token = Base64.getEncoder().encodeToString((USER + ":" + password).getBytes(StandardCharsets.UTF_8));
        return new AuthorizationData(token, expiresAt, proxyEndpoint);
    }

    /**
     * What {@code authorization}, a registry request's {@code Authorization} header, amounts to for a registry of
     * {@code region}; an empty {@code region}, as a path-style {@code /v2/} request names none, checks none.
     */
    public Check check(String authorization, String region) {
        if (authorization == null || authorization.isBlank()) {
            return new Missing();
        }
        Optional<String> password = basicPassword(authorization);
        if (password.isEmpty()) {
            return new Malformed();
        }
        if (MessageDigest.isEqual(password.get().getBytes(StandardCharsets.UTF_8),
                flociPassword.getBytes(StandardCharsets.UTF_8))) {
            return new Valid(RegistryCaller.FLOCI);
        }
        String[] parts = password.get().split("\\.", -1);
        if (parts.length != 2) {
            return new Malformed();
        }
        String payload;
        byte[] mac;
        try {
            payload = new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8);
            mac = Base64.getUrlDecoder().decode(parts[1]);
        } catch (IllegalArgumentException e) {
            return new Malformed();
        }
        if (!MessageDigest.isEqual(mac, sign(payload))) {
            return new Malformed();
        }
        String[] fields = payload.split("\\|", -1);
        if (fields.length != 5 || !VERSION.equals(fields[0])) {
            return new Malformed();
        }
        RegistryCaller caller = new RegistryCaller(fields[1].isEmpty() ? null : fields[1], fields[2], fields[3]);
        if (!region.isEmpty() && !region.equals(caller.region())) {
            return new OtherRegion();
        }
        if (!clock.instant().isBefore(Instant.ofEpochMilli(Long.parseLong(fields[4])))) {
            return new Expired();
        }
        return new Valid(caller);
    }

    /**
     * The credential Floci's own pulls present to its registry while registry authentication is on, for a registry
     * host it serves on the port it advertises.
     */
    @Override
    public Optional<AuthConfig> credentialFor(String registryHost) {
        if (!enabled() || registryHost == null) {
            return Optional.empty();
        }
        Matcher host = REGISTRY_HOST.matcher(registryHost.toLowerCase(Locale.ROOT));
        if (!host.matches() || Integer.parseInt(host.group(1)) != registryManager.advertisedPort()) {
            return Optional.empty();
        }
        return Optional.of(new AuthConfig().withUsername(USER).withPassword(flociPassword)
                .withRegistryAddress(registryHost));
    }

    /** The password of a {@code Basic} header whose user is {@code AWS}, as {@code docker login --username AWS} sends it. */
    private static Optional<String> basicPassword(String authorization) {
        int space = authorization.indexOf(' ');
        if (space < 0 || !"basic".equalsIgnoreCase(authorization.substring(0, space))) {
            return Optional.empty();
        }
        String decoded;
        try {
            decoded = new String(Base64.getDecoder().decode(authorization.substring(space + 1).trim()),
                    StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
        int colon = decoded.indexOf(':');
        if (colon < 0 || !USER.equals(decoded.substring(0, colon))) {
            return Optional.empty();
        }
        return Optional.of(decoded.substring(colon + 1));
    }

    private byte[] sign(String payload) {
        try {
            Mac mac = Mac.getInstance(HMAC);
            mac.init(new SecretKeySpec(key, HMAC));
            return mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 is unavailable", e);
        }
    }
}
