package io.floci.aws.services.ecr.registry;

import com.github.dockerjava.api.model.AuthConfig;
import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.Base64Url;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.common.RequestContext;
import io.floci.aws.core.common.docker.RegistryCredentialSource;
import io.floci.aws.core.storage.AccountAwareStorageBackend;
import io.floci.aws.core.storage.StorageFactory;
import io.floci.aws.services.ecr.model.AuthorizationData;
import io.floci.aws.services.ecr.model.RegistryTokenKeys;
import io.floci.core.storage.StorageBackend;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import tools.jackson.core.type.TypeReference;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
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
 * size of the authorization token returned by Amazon ECR is not fixed"): the caller, the Region, the expiry and an id
 * its caller's record is kept under ({@link EcrRegistryAuthorizer}), signed with a key Floci stores, so a token keeps
 * naming its caller after it expires, and stays valid for its 12 hours across a restart, as AWS's does.
 *
 * <p>Floci's own pulls of the images it runs (Lambda, ECS, EMR Serverless) present a credential of their own
 * ({@link #credentialFor}), made by no IAM caller, stored beside the key.
 */
@ApplicationScoped
public class EcrRegistryTokens implements RegistryCredentialSource {

    /** "The authorization token is valid for 12 hours." */
    static final Duration VALIDITY = Duration.ofHours(12);
    /** The user name every token carries: "retrieve a base64-encoded authorization token containing the username AWS". */
    static final String USER = "AWS";
    private static final String VERSION = "1";
    private static final String HMAC = "HmacSHA256";
    /**
     * How long a {@code GetDownloadUrlForLayer} URL is valid: the CLI reference's example URL is pre-signed with
     * {@code X-Amz-Expires=3600}.
     */
    static final Duration LAYER_URL_VALIDITY = Duration.ofHours(1);
    private static final DateTimeFormatter AMZ_DATE = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'")
            .withZone(ZoneOffset.UTC);
    /** The one entry of the key store, in the default account: the keys belong to the registry, not to an account. */
    private static final String KEYS_ENTRY = "registry";
    private static final Pattern REGISTRY_HOST = Pattern.compile(
            "^(?:[0-9]{12}\\.dkr\\.ecr\\.[a-z0-9-]+\\.)?localhost(?:\\.floci\\.io)?:([0-9]+)$");

    /** The IAM caller a registry request is made as, as its token names it. */
    public record RegistryCaller(String accessKeyId, String accountId, String region, String tokenId) {

        /** Floci itself, pulling an image it runs: no IAM caller. */
        public static final RegistryCaller FLOCI = new RegistryCaller(null, null, null, null);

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

    /** What a registry request's query amounts to as a layer URL {@link #presignLayerUrl} made. */
    public enum LayerUrlCheck {
        /** The query carries no layer URL signature: the request authenticates as any other. */
        NONE,
        /** A signature this registry made for the request's host and path, within its hour. */
        VALID,
        /** A signature this registry made, past its hour. */
        EXPIRED,
        /** A signature that is not one this registry made for the request's host and path. */
        MISMATCHED
    }

    private final EmulatorConfig config;
    private final RequestContext requestContext;
    private final RegionResolver regionResolver;
    private final EcrRegistryManager registryManager;
    private final StorageBackend<String, RegistryTokenKeys> keyStore;
    private final Instance<EcrRegistryAuthorizer> authorizer;
    private volatile byte[] key;
    private volatile String flociPassword;
    private volatile Clock clock = Clock.systemUTC();

    @Inject
    public EcrRegistryTokens(EmulatorConfig config, RequestContext requestContext, RegionResolver regionResolver,
                             EcrRegistryManager registryManager, StorageFactory storageFactory,
                             Instance<EcrRegistryAuthorizer> authorizer) {
        this(config, requestContext, regionResolver, registryManager, storageFactory.create("ecr",
                "registry-token-keys.json", new TypeReference<Map<String, RegistryTokenKeys>>() {
                }), authorizer);
    }

    /** Over {@code keyStore}, for issuing and checking tokens alone, as a restart reads the stored keys. */
    EcrRegistryTokens(RequestContext requestContext, RegionResolver regionResolver,
                      StorageBackend<String, RegistryTokenKeys> keyStore) {
        this(null, requestContext, regionResolver, null, keyStore, null);
    }

    EcrRegistryTokens(EmulatorConfig config, RequestContext requestContext, RegionResolver regionResolver,
                      EcrRegistryManager registryManager, StorageBackend<String, RegistryTokenKeys> keyStore,
                      Instance<EcrRegistryAuthorizer> authorizer) {
        this.config = config;
        this.requestContext = requestContext;
        this.regionResolver = regionResolver;
        this.registryManager = registryManager;
        this.keyStore = keyStore;
        this.authorizer = authorizer;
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
        byte[] id = new byte[16];
        new SecureRandom().nextBytes(id);
        String tokenId = Base64Url.encode(id);
        String payload = String.join("|", VERSION, accessKeyId == null ? "" : accessKeyId,
                regionResolver.getAccountId(), regionResolver.getRegion(),
                Long.toString(expiresAt.toEpochMilli()), tokenId);
        if (authorizer != null && authorizer.isResolvable()) {
            authorizer.get().recordCreator(tokenId, expiresAt);
        }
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
                flociPassword().getBytes(StandardCharsets.UTF_8))) {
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
        if (fields.length != 6 || !VERSION.equals(fields[0])) {
            return new Malformed();
        }
        RegistryCaller caller = new RegistryCaller(fields[1].isEmpty() ? null : fields[1], fields[2], fields[3],
                fields[5]);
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
        return Optional.of(new AuthConfig().withUsername(USER).withPassword(flociPassword())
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

    /**
     * {@code blobUrl}, a layer's address on the registry endpoint, pre-signed so a client fetches it without a token, as
     * the pre-signed Amazon S3 URL AWS answers {@code GetDownloadUrlForLayer} with is fetched: the request's date and
     * validity in {@code X-Amz-Date} and {@code X-Amz-Expires}, and a signature of the URL's host and path with them
     * in {@code X-Amz-Signature}. Only a {@code GET} of that layer is admitted with it ({@link #checkLayerUrl}).
     */
    public String presignLayerUrl(String blobUrl) {
        URI uri = URI.create(blobUrl);
        String date = AMZ_DATE.format(clock.instant());
        long expires = LAYER_URL_VALIDITY.toSeconds();
        return blobUrl + "?X-Amz-Date=" + date + "&X-Amz-Expires=" + expires + "&X-Amz-Signature="
                + HexFormat.of().formatHex(sign(layerUrlPayload(uri.getRawAuthority(), uri.getPath(), date,
                expires)));
    }

    /**
     * What {@code query}, the query of a {@code GET} of {@code path} on the registry host {@code host}, amounts to as a
     * layer URL {@link #presignLayerUrl} made.
     */
    public LayerUrlCheck checkLayerUrl(String host, String path, String query) {
        String signature = queryParameter(query, "X-Amz-Signature");
        if (signature == null) {
            return LayerUrlCheck.NONE;
        }
        String date = queryParameter(query, "X-Amz-Date");
        String expires = queryParameter(query, "X-Amz-Expires");
        if (date == null || expires == null || host == null || !path.contains("/blobs/")) {
            return LayerUrlCheck.MISMATCHED;
        }
        Instant signedAt;
        long seconds;
        byte[] presented;
        try {
            signedAt = Instant.from(AMZ_DATE.parse(date));
            seconds = Long.parseLong(expires);
            presented = HexFormat.of().parseHex(signature);
        } catch (DateTimeParseException | IllegalArgumentException e) {
            return LayerUrlCheck.MISMATCHED;
        }
        if (!MessageDigest.isEqual(presented, sign(layerUrlPayload(host, decodedPath(path), date, seconds)))) {
            return LayerUrlCheck.MISMATCHED;
        }
        return clock.instant().isBefore(signedAt.plusSeconds(seconds)) ? LayerUrlCheck.VALID : LayerUrlCheck.EXPIRED;
    }

    /**
     * {@code path} with its escapes decoded, so a layer URL is signed and checked on the same characters whether a
     * client sends a digest's colon as is or as {@code %3A}.
     */
    private static String decodedPath(String path) {
        if (path == null || !path.startsWith("/")) {
            return path;
        }
        try {
            return URI.create("http://localhost" + path).getPath();
        } catch (IllegalArgumentException e) {
            return path;
        }
    }

    private static String layerUrlPayload(String host, String path, String date, long expires) {
        return String.join("|", "layer", host.toLowerCase(Locale.ROOT), path, date, Long.toString(expires));
    }

    /** The first value of {@code name} in {@code query}, as sent: a layer URL's parameters need no decoding. */
    private static String queryParameter(String query, String name) {
        if (query == null || query.isEmpty()) {
            return null;
        }
        for (String parameter : query.split("&")) {
            int separator = parameter.indexOf('=');
            if (separator > 0 && name.equals(parameter.substring(0, separator))) {
                return parameter.substring(separator + 1);
            }
        }
        return null;
    }

    /** The password Floci's own pulls present, the same across restarts. */
    String flociPassword() {
        loadKeys();
        return flociPassword;
    }

    /**
     * Reads the stored keys, or makes them on first use and stores them: a token must stay valid across a restart.
     */
    private void loadKeys() {
        if (key != null) {
            return;
        }
        synchronized (this) {
            if (key != null) {
                return;
            }
            String account = regionResolver.getDefaultAccountId();
            RegistryTokenKeys stored = AccountAwareStorageBackend.getInAccount(keyStore, account, KEYS_ENTRY)
                    .orElse(null);
            if (stored == null || stored.getSigningKey() == null || stored.getFlociPassword() == null) {
                SecureRandom random = new SecureRandom();
                byte[] signing = new byte[32];
                random.nextBytes(signing);
                byte[] floci = new byte[32];
                random.nextBytes(floci);
                stored = new RegistryTokenKeys(Base64Url.encode(signing), Base64Url.encode(floci));
                AccountAwareStorageBackend.putInAccount(keyStore, account, KEYS_ENTRY, stored);
            }
            flociPassword = stored.getFlociPassword();
            key = Base64.getUrlDecoder().decode(stored.getSigningKey());
        }
    }

    private byte[] sign(String payload) {
        loadKeys();
        try {
            Mac mac = Mac.getInstance(HMAC);
            mac.init(new SecretKeySpec(key, HMAC));
            return mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 is unavailable", e);
        }
    }
}
