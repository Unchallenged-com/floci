package io.floci.aws.services.ecr.registry;

import io.floci.aws.services.ecr.EcrCloudTrailEvents;
import io.vertx.core.Vertx;
import io.vertx.core.http.HttpClientResponse;
import io.vertx.core.http.HttpMethod;
import io.vertx.core.http.HttpServerRequest;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Records in CloudTrail the calls the registry makes for a Docker client, under the caller of the token the client
 * sent ({@link EcrCloudTrailEvents#recordRegistryCall}), from the request and the registry's answer: a write once the
 * registry has taken it, a read once it has answered it, whether or not it holds what is read, as the API answers a
 * missing image or layer among its {@code failures}. A request made with no caller (registry authentication off, a
 * layer fetched by the URL {@code GetDownloadUrlForLayer} answered, or Floci pulling an image it runs) is recorded by
 * nothing, and neither is a refused one. A manifest {@code HEAD} is not recorded: no source shows what it records.
 */
@ApplicationScoped
public class EcrRegistryCloudTrail {

    private static final Logger LOG = Logger.getLogger(EcrRegistryCloudTrail.class);
    private static final String UPLOADS = "/blobs/uploads/";
    private static final String BLOBS = "/blobs/";
    private static final String MANIFESTS = "/manifests/";
    /** Uploads whose last byte is kept, for the first byte of their next part; the oldest is dropped past these. */
    private static final int TRACKED_UPLOADS = 10_000;

    private final EcrCloudTrailEvents events;
    private final EcrRegistryManager registryManager;
    private final Vertx vertx;
    // The last byte each open upload holds, by its ID, so its next part's first byte is known.
    private final Map<String, Long> uploadedBytes = Collections.synchronizedMap(
            new LinkedHashMap<>(16, 0.75f, false) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Long> eldest) {
                    return size() > TRACKED_UPLOADS;
                }
            });

    @Inject
    public EcrRegistryCloudTrail(EcrCloudTrailEvents events, EcrRegistryManager registryManager, Vertx vertx) {
        this.events = events;
        this.registryManager = registryManager;
        this.vertx = vertx;
    }

    /** Records the call {@code request} made, as the registry answered it, if it was made by a caller. */
    void record(EcrRegistryTokens.RegistryCaller caller, HttpServerRequest client,
                EcrRegistryDataPlane.RegistryRequest request, HttpClientResponse answer) {
        if (caller == null || caller.isFloci() || caller.accessKeyId() == null
                || request.repositoryName().isEmpty()) {
            return;
        }
        HttpMethod method = client.method();
        String path = client.path();
        Optional<String> action = EcrRegistryAuthorizer.actionOf(method, path);
        int status = answer.statusCode();
        boolean write = !HttpMethod.GET.equals(method) && !HttpMethod.HEAD.equals(method);
        boolean answered = status < 400 || (!write && status == 404);
        if (action.isEmpty() || !answered || (path.contains(MANIFESTS) && HttpMethod.HEAD.equals(method))) {
            return;
        }
        Call call = new Call(action.get().substring("ecr:".length()), caller, request);
        switch (call.action) {
            case "InitiateLayerUpload" -> {
                // A POST that mounts a layer from another repository, or sends one whole, opens no upload (201): no
                // source shows what it records.
                if (status != 202) {
                    return;
                }
                call.uploadId = answer.getHeader("Docker-Upload-UUID");
            }
            case "UploadLayerPart" -> {
                call.uploadId = uploadId(path);
                call.partLastByte = lastByte(answer.getHeader("Range"));
                Long previous = uploadedBytes.put(call.uploadId, call.partLastByte);
                call.partFirstByte = previous == null ? 0L : previous + 1;
            }
            case "CompleteLayerUpload" -> {
                call.uploadId = uploadId(path);
                uploadedBytes.remove(call.uploadId);
                call.layerDigest = client.getParam("digest");
            }
            case "BatchCheckLayerAvailability", "GetDownloadUrlForLayer" ->
                    call.layerDigest = decoded(path.substring(path.lastIndexOf('/') + 1));
            case "BatchGetImage" -> {
                reference(call, path);
                List<String> accepted = new ArrayList<>();
                for (String header : client.headers().getAll("Accept")) {
                    for (String type : header.split(",")) {
                        String mediaType = type.split(";", 2)[0].trim();
                        if (!mediaType.isEmpty()) {
                            accepted.add(mediaType);
                        }
                    }
                }
                call.acceptedMediaTypes = accepted;
            }
            case "PutImage" -> {
                reference(call, path);
                call.imageDigest = answer.getHeader("Docker-Content-Digest");
                String contentType = client.getHeader("Content-Type");
                call.imageManifestMediaType = contentType == null ? null : contentType.split(";", 2)[0].trim();
            }
            default -> {
                return;
            }
        }
        // Off the event loop: CloudTrail writes its log files, and a push's manifest is read back from the registry.
        vertx.executeBlocking(() -> {
            if ("PutImage".equals(call.action)) {
                call.imageManifest = manifest(request.storageRepositoryName(), call.imageDigest);
            }
            events.recordRegistryCall(call.build());
            return null;
        }, false).onFailure(e -> LOG.warnv(e, "Failed to record CloudTrail registry call {0}", call.action));
    }

    /** The manifest a push stored: the registry took its bytes, which went to it as they came. */
    private String manifest(String repository, String digest) throws Exception {
        if (digest == null || registryManager.httpClient() == null) {
            return null;
        }
        RegistryHttpClient.ManifestResult manifest = registryManager.httpClient().getManifest(repository, digest,
                null);
        return manifest == null ? null : manifest.body();
    }

    private static void reference(Call call, String path) {
        String reference = decoded(path.substring(path.indexOf(MANIFESTS) + MANIFESTS.length()));
        if (reference.contains(":")) {
            call.imageDigest = reference;
        } else {
            call.imageTag = reference;
        }
    }

    /** A digest or tag as the client named it in its path, which may escape a digest's colon ({@code %3A}). */
    private static String decoded(String segment) {
        return URLDecoder.decode(segment, StandardCharsets.UTF_8);
    }

    private static String uploadId(String path) {
        String rest = path.substring(path.indexOf(UPLOADS) + UPLOADS.length());
        int slash = rest.indexOf('/');
        return slash < 0 ? rest : rest.substring(0, slash);
    }

    /** The last byte a {@code Range: 0-<last>} answer names, as the registry API answers an upload's progress. */
    private static Long lastByte(String range) {
        if (range == null || !range.contains("-")) {
            return null;
        }
        try {
            return Long.parseLong(range.substring(range.indexOf('-') + 1).trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** What one request says of its call, gathered member by member. */
    private static final class Call {
        private final String action;
        private final EcrRegistryTokens.RegistryCaller caller;
        private final EcrRegistryDataPlane.RegistryRequest request;
        private String uploadId;
        private Long partFirstByte;
        private Long partLastByte;
        private String layerDigest;
        private String imageTag;
        private String imageDigest;
        private List<String> acceptedMediaTypes;
        private String imageManifest;
        private String imageManifestMediaType;

        private Call(String action, EcrRegistryTokens.RegistryCaller caller,
                     EcrRegistryDataPlane.RegistryRequest request) {
            this.action = action;
            this.caller = caller;
            this.request = request;
        }

        private EcrCloudTrailEvents.RegistryCall build() {
            return new EcrCloudTrailEvents.RegistryCall(action, caller.accessKeyId(), caller.accountId(),
                    request.accountId(), request.region(), request.repositoryName(), uploadId, partFirstByte,
                    partLastByte, layerDigest, imageTag, imageDigest, acceptedMediaTypes, imageManifest,
                    imageManifestMediaType);
        }
    }
}
