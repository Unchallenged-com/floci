package io.floci.aws.services.ecr.registry;

import io.floci.aws.core.common.AccountResolver;
import io.floci.aws.core.common.IamConditionContextResolver;
import io.floci.aws.core.common.IamEnforcementFilter;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.common.RequestConnection;
import io.floci.aws.core.storage.AccountAwareStorageBackend;
import io.floci.aws.core.storage.StorageFactory;
import io.floci.aws.services.ecr.model.RegistryTokenCreator;
import io.floci.aws.services.iam.RoleResourceAccessAuthorizer;
import io.floci.aws.services.iam.TokenCreator;
import io.floci.core.storage.StorageBackend;
import io.quarkus.vertx.http.runtime.CurrentVertxRequest;
import io.vertx.core.http.HttpMethod;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tools.jackson.core.type.TypeReference;

import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The permissions a registry request needs under IAM enforcement. A token "doesn't give you additional Amazon ECR
 * permissions. You must still have permission to perform the requested Amazon ECR actions" (Private registry
 * authentication), so each request made with one is decided on the policies of the caller it was issued to
 * ({@link TokenCreator}) beside the repository's and the registry's own, on the repository's ARN.
 *
 * <p>The action a request needs is the one the API reference says a Docker client's push or pull calls for it:
 * <ul>
 *   <li>a manifest's {@code GET} or {@code HEAD}, {@code ecr:BatchGetImage}: "When an image is pulled, the
 *   BatchGetImage API is called once to retrieve the image manifest";</li>
 *   <li>a layer's {@code GET}, {@code ecr:GetDownloadUrlForLayer}: "When an image is pulled, the GetDownloadUrlForLayer
 *   API is called once per image layer that is not already cached";</li>
 *   <li>a layer's {@code HEAD}, {@code ecr:BatchCheckLayerAvailability}: "When an image is pushed to a repository, each
 *   image layer is checked to verify if it has been uploaded before";</li>
 *   <li>an upload's {@code POST}, {@code ecr:InitiateLayerUpload}: "When an image is pushed, the InitiateLayerUpload API
 *   is called once per image layer that has not already been uploaded";</li>
 *   <li>an upload's {@code PATCH}, {@code ecr:UploadLayerPart}: "When an image is pushed, each new image layer is
 *   uploaded in parts";</li>
 *   <li>an upload's {@code PUT}, {@code ecr:CompleteLayerUpload}: "When an image is pushed, the CompleteLayerUpload API
 *   is called once per each new image layer to verify that the upload has completed";</li>
 *   <li>a manifest's {@code PUT}, {@code ecr:PutImage}: "When an image is pushed and all new image layers have been
 *   uploaded, the PutImage API is called once to create or update the image manifest".</li>
 * </ul>
 * A refusal answers as ECR's registry does, {@code 403} with a {@code DENIED} error whose message is IAM's access denied
 * message, which Docker prints as {@code denied: User: ... is not authorized to perform: ecr:BatchGetImage on resource:
 * arn:aws:ecr:...:repository/... because no identity-based policy allows the ecr:BatchGetImage action}. The other
 * requests (the {@code /v2/} check, a tag list, a manifest's {@code DELETE}, an upload's status or cancel) name no action
 * in any source, and are not checked. Nothing is checked with IAM enforcement off, nor for Floci's own pulls and
 * layer URLs, which are made by no caller.
 */
@ApplicationScoped
public class EcrRegistryAuthorizer {

    private static final String MANIFESTS = "/manifests/";
    private static final String BLOBS = "/blobs/";
    private static final String UPLOADS = "/blobs/uploads/";

    private final IamEnforcementFilter iamEnforcement;
    private final RoleResourceAccessAuthorizer access;
    private final IamConditionContextResolver conditionContext;
    private final RegionResolver regionResolver;
    private final CurrentVertxRequest currentVertxRequest;
    private final StorageBackend<String, RegistryTokenCreator> creators;
    private volatile Clock clock = Clock.systemUTC();

    @Inject
    public EcrRegistryAuthorizer(IamEnforcementFilter iamEnforcement, RoleResourceAccessAuthorizer access,
                                 IamConditionContextResolver conditionContext, RegionResolver regionResolver,
                                 CurrentVertxRequest currentVertxRequest, StorageFactory storageFactory) {
        this.iamEnforcement = iamEnforcement;
        this.access = access;
        this.conditionContext = conditionContext;
        this.regionResolver = regionResolver;
        this.currentVertxRequest = currentVertxRequest;
        this.creators = storageFactory.create("ecr", "registry-token-creators.json",
                new TypeReference<Map<String, RegistryTokenCreator>>() {
                });
    }

    void setClock(Clock clock) {
        this.clock = clock;
    }

    /**
     * Records the caller who signed the current {@code GetAuthorizationToken} request as the creator of the token
     * {@code tokenId}, valid until {@code expiresAt}, under IAM enforcement; tokens past their expiry are forgotten.
     */
    void recordCreator(String tokenId, Instant expiresAt) {
        if (!iamEnforcement.enforces()) {
            return;
        }
        String account = regionResolver.getDefaultAccountId();
        Instant now = clock.instant();
        for (RegistryTokenCreator expired : AccountAwareStorageBackend.scanInAccount(creators, account,
                key -> true)) {
            if (expired.getExpiresAt() == null || !now.isBefore(expired.getExpiresAt())) {
                AccountAwareStorageBackend.deleteInAccount(creators, account, expired.getTokenId());
            }
        }
        String authorization = currentAuthorization();
        Optional<TokenCreator> creator = authorization == null ? Optional.empty()
                : iamEnforcement.signedCaller(authorization);
        creator.ifPresent(signed -> AccountAwareStorageBackend.putInAccount(creators, account, tokenId,
                new RegistryTokenCreator(tokenId, signed, expiresAt)));
    }

    /**
     * Why the registry request {@code context} carries, made with a token as {@code caller} on {@code request}'s
     * repository, is refused, as the message ECR's {@code DENIED} error carries, or nothing when it is allowed.
     */
    Optional<String> refusal(RoutingContext context, EcrRegistryTokens.RegistryCaller caller,
                             EcrRegistryDataPlane.RegistryRequest request) {
        if (!iamEnforcement.enforces() || caller.isFloci() || request.repositoryName().isEmpty()) {
            return Optional.empty();
        }
        Optional<String> action = actionOf(context.request().method(), context.request().path());
        if (action.isEmpty()) {
            return Optional.empty();
        }
        return refusal(context, caller, action.get(), request, request.repositoryName());
    }

    /**
     * Why {@code caller} may not mount a layer from {@code from}, a repository of {@code request}'s registry, into
     * {@code request}'s: "Users need {@code ecr:GetDownloadUrlForLayer} IAM permission on a repository to mount layers
     * from it" (Blob mounting in Amazon ECR); or nothing when it may.
     */
    Optional<String> mountRefusal(RoutingContext context, EcrRegistryTokens.RegistryCaller caller,
                                  EcrRegistryDataPlane.RegistryRequest request, String from) {
        if (!iamEnforcement.enforces() || caller.isFloci()) {
            return Optional.empty();
        }
        return refusal(context, caller, "ecr:GetDownloadUrlForLayer", request, from);
    }

    private Optional<String> refusal(RoutingContext context, EcrRegistryTokens.RegistryCaller caller, String action,
                                     EcrRegistryDataPlane.RegistryRequest request, String repositoryName) {
        Optional<RegistryTokenCreator> recorded = caller.tokenId() == null ? Optional.empty()
                : AccountAwareStorageBackend.getInAccount(creators, regionResolver.getDefaultAccountId(),
                caller.tokenId());
        if (recorded.isEmpty()) {
            return Optional.of("The authorization token names no caller IAM knows.");
        }
        String resource = regionResolver.buildArn("ecr", request.region(), request.accountId(),
                "repository/" + repositoryName);
        Map<String, List<String>> conditions = new LinkedHashMap<>(
                conditionContext.withResourceContext(Map.of(), action, resource));
        IamConditionContextResolver.putConnectionKeys(conditions, RequestConnection.of(context.request()));
        return access.creatorRefusal(recorded.get().creator(), action, resource, request.region(), conditions);
    }

    /** The action a registry request needs, by its method and path, or none for a request no source names one for. */
    static Optional<String> actionOf(HttpMethod method, String path) {
        if (path.contains(UPLOADS)) {
            if (HttpMethod.POST.equals(method)) {
                return Optional.of("ecr:InitiateLayerUpload");
            }
            if (HttpMethod.PATCH.equals(method)) {
                return Optional.of("ecr:UploadLayerPart");
            }
            if (HttpMethod.PUT.equals(method)) {
                return Optional.of("ecr:CompleteLayerUpload");
            }
            return Optional.empty();
        }
        if (path.contains(BLOBS)) {
            if (HttpMethod.GET.equals(method)) {
                return Optional.of("ecr:GetDownloadUrlForLayer");
            }
            if (HttpMethod.HEAD.equals(method)) {
                return Optional.of("ecr:BatchCheckLayerAvailability");
            }
            return Optional.empty();
        }
        if (path.contains(MANIFESTS)) {
            if (HttpMethod.GET.equals(method) || HttpMethod.HEAD.equals(method)) {
                return Optional.of("ecr:BatchGetImage");
            }
            if (HttpMethod.PUT.equals(method)) {
                return Optional.of("ecr:PutImage");
            }
        }
        return Optional.empty();
    }

    /** The current API request's credential, from its header or, for a pre-signed request, its query string. */
    private String currentAuthorization() {
        RoutingContext current = currentVertxRequest == null ? null : currentVertxRequest.getCurrent();
        if (current == null) {
            return null;
        }
        String header = current.request().getHeader("Authorization");
        if (header != null && !header.isBlank()) {
            return header;
        }
        String credential = current.request().getParam("X-Amz-Credential");
        return credential == null || credential.isBlank() ? null
                : AccountResolver.SIGV4_SCHEME + " Credential=" + credential;
    }
}
