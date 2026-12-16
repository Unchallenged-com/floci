package io.floci.aws.services.ecr;

import io.floci.aws.core.common.AccountResolver;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsErrorResponse;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.RequestContext;
import io.floci.aws.core.common.RequestScopes;
import io.floci.aws.core.common.RequestSourceAddress;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.services.cloudtrail.CloudTrailEventCatalog;
import io.floci.aws.services.cloudtrail.CloudTrailService;
import io.floci.aws.services.cloudtrail.CloudTrailShapes;
import io.floci.aws.services.cloudtrail.ManagementEventSource;
import io.quarkus.vertx.http.runtime.CurrentVertxRequest;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Records Amazon ECR calls as CloudTrail management events: "All Amazon ECR API actions are logged by
 * CloudTrail" (https://docs.aws.amazon.com/AmazonECR/latest/userguide/logging-using-cloudtrail.html).
 * Which calls are recorded, and which are read-only, is the vendored {@code aws/ecr-cloudtrail-events.json}
 * ({@link CloudTrailEventCatalog}): the calls Floci serves, and AWS's Service Reference's access level.
 *
 * <p>A call is recorded whether it succeeds, fails, or is refused by IAM enforcement, a trail or not,
 * since event history keeps every management event. The record follows that page's examples and records
 * of 2026: {@code eventSource} {@code ecr.amazonaws.com}, no {@code apiVersion}, and
 * {@code requestParameters} and {@code responseElements} the request's and the result's members as
 * botocore's model names and types them, each with a lower first letter (a tag's {@code "key"} and
 * {@code "value"}), without a layer part's bytes, and a timestamp to the second
 * ({@code "createdAt": "2026-09-26T14:42:36Z"}). {@code responseElements} is null for a read-only call, as
 * "For readOnly APIs, this field is null"
 * (https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html),
 * for a call that answers nothing and for a failed one. A failed call keeps its members under the error's
 * name ({@code RepositoryNotFoundException}); a refused one is {@code AccessDenied} with
 * {@code "requestParameters": null}.
 *
 * <p>The calls of {@link #REPOSITORY_RESOURCES} name in {@code resources} each repository the request
 * names, by its ARN and account and with no type, as the page's examples and the records of 2026 do,
 * whether the call succeeds, fails or is refused.
 *
 * <p>The calls the registry makes for a Docker client's push or pull are recorded too ({@link #recordRegistryCall}),
 * and a lifecycle policy's expiry is recorded as the service event the page names ({@link #recordPolicyExecution}).
 */
@ApplicationScoped
public class EcrCloudTrailEvents implements ManagementEventSource {

    private static final Logger LOG = Logger.getLogger(EcrCloudTrailEvents.class);
    private static final String SERVICE = "ecr";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    /**
     * How an ECR record writes a call's members: without a blob (an UploadLayerPart record of 2026 carries
     * no {@code layerPartBlob}), and a timestamp in ISO 8601 to the second, as records of 2026 write a
     * repository's {@code "createdAt"}.
     */
    private static final CloudTrailShapes.JsonStyle STYLE = new CloudTrailShapes.JsonStyle(true,
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC));
    /**
     * The calls whose records name the repositories they act on in {@code resources}: those records of 2026
     * show doing so. Their records of lifecycle policy calls, GetDownloadUrlForLayer and
     * GetAuthorizationToken carry none, and no record shows the others' (registry, pull through cache and
     * creation template calls), which are recorded without.
     */
    static final Set<String> REPOSITORY_RESOURCES = Set.of("BatchCheckLayerAvailability", "BatchDeleteImage",
            "BatchGetImage", "BatchGetRepositoryScanningConfiguration", "CompleteLayerUpload", "CreateRepository",
            "DeleteRepository", "DeleteRepositoryPolicy", "DescribeImages", "DescribeRepositories",
            "GetRepositoryPolicy", "InitiateLayerUpload", "ListImages", "ListTagsForResource", "PutImage",
            "PutImageScanningConfiguration", "PutImageTagMutability", "SetRepositoryPolicy", "TagResource",
            "UntagResource", "UploadLayerPart");

    /**
     * Who makes the calls the registry makes for a Docker client, as their records name it: a 2024 record of a push's
     * PutImage carries it as {@code userIdentity.invokedBy}, {@code sourceIPAddress} and {@code userAgent}, and the
     * page's pull example as {@code sourceIPAddress} and {@code userAgent}.
     */
    private static final String REGISTRY = EVENT_SOURCE;
    /**
     * Who a lifecycle policy's service event names, in its {@code userIdentity.invokedBy}, {@code sourceIPAddress} and
     * {@code userAgent}, as the page's lifecycle example and records of 2026 do.
     */
    private static final String AWS_INTERNAL = "AWS Internal";
    /**
     * The most images, expired or not, one {@code PolicyExecutionEvent} names: "for lifecycle policy actions where 10
     * or more images are expired Amazon ECR sends multiple events to CloudTrail" (the page), which says no more of how
     * they are split.
     */
    static final int POLICY_EXECUTION_IMAGES = 9;
    /** "Amazon ECR includes a maximum of 100 tags per image" in a {@code PolicyExecutionEvent} (the page). */
    static final int POLICY_EXECUTION_TAGS = 100;

    private final CloudTrailService cloudTrail;
    private final AccountResolver accounts;
    private final RequestContext requestContext;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public EcrCloudTrailEvents(CloudTrailService cloudTrail, AccountResolver accounts, RequestContext requestContext,
                               CurrentVertxRequest currentRequest, ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.accounts = accounts;
        this.requestContext = requestContext;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
    }

    /** Runs {@code call}, the call {@code action} signed with {@code authorization}, and records it. */
    public Response recorded(String action, JsonNode request, String region, String authorization,
                             Supplier<Response> call) {
        Response response;
        try {
            response = call.get();
        } catch (AwsException e) {
            record(action, request, region, authorization, null, e);
            throw e;
        }
        record(action, request, region, authorization, response, null);
        return response;
    }

    private void record(String action, JsonNode request, String region, String authorization, Response response,
                        AwsException error) {
        CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
        if (!catalog.isManagementEvent(action)) {
            return;
        }
        try {
            CloudTrailShapes shapes = CloudTrailShapes.of(SERVICE);
            String errorCode = error == null ? null : error.jsonType();
            String errorMessage = error == null ? null : error.getMessage();
            ObjectNode result = null;
            if (error == null && response != null) {
                if (response.getEntity() instanceof AwsErrorResponse failure) {
                    errorCode = failure.type();
                    errorMessage = failure.message();
                } else if (response.getStatus() < 400 && response.getEntity() != null
                        && !catalog.isReadOnly(action)) {
                    result = shapes.result(action, mapper.valueToTree(response.getEntity()), STYLE);
                }
            }
            cloudTrail.emitManagementEvent(event(action, shapes.requestParameters(action, request, STYLE),
                    accounts.extractAccessKeyId(authorization), region, currentRequest.getCurrent(), result,
                    errorCode, errorMessage, resources(action, request, region)));
        } catch (RuntimeException e) {
            // The call is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail call {0}", action);
        }
    }

    /**
     * A call ECR's registry made for a Docker client's request to the registry of {@code registryId} in
     * {@code region}, made with a token {@code GetAuthorizationToken} issued to the caller signing with
     * {@code accessKeyId} in {@code callerAccountId}: what the request and the registry's answer say of it. The members
     * a call does not take are null.
     *
     * @param action               the call, as {@code EcrRegistryAuthorizer} names the action a request needs
     * @param uploadId             a layer upload's ID, the registry's {@code Docker-Upload-UUID}
     * @param partFirstByte        the first byte of the part an {@code UploadLayerPart} sent
     * @param partLastByte         the last byte the upload holds once it did
     * @param layerDigest          the layer a call names
     * @param imageTag             the tag a manifest request names
     * @param imageDigest          the digest a manifest request names, or the digest of the manifest a push stored
     * @param acceptedMediaTypes   the media types a manifest read accepts, its {@code Accept} header's
     * @param imageManifest        the manifest a push stored
     * @param imageManifestMediaType its media type
     */
    public record RegistryCall(String action, String accessKeyId, String callerAccountId, String registryId,
                               String region, String repositoryName, String uploadId, Long partFirstByte, Long partLastByte,
                               String layerDigest, String imageTag, String imageDigest,
                               List<String> acceptedMediaTypes, String imageManifest, String imageManifestMediaType) {
    }

    /**
     * Records {@code call} in its caller's account (the registry's owner's copy of a call from another account is not
     * recorded), as the page says a push and a pull are recorded: "When you push an
     * image to a repository, InitiateLayerUpload, UploadLayerPart, CompleteLayerUpload, PutImage ... sections are
     * generated. When you pull an image, GetDownloadUrlForLayer and BatchGetImage sections are generated". The caller
     * is the token's, and ECR makes the call on its behalf ({@link #REGISTRY}). {@code requestParameters} name the
     * registry and the repository, as the page's pull example and the 2024 PutImage record do, and the members each
     * call's records of 2026 carry, made through the API; {@code responseElements} the result those records carry,
     * null for a read-only call. A PutImage's are the 2024 record's: the manifest and its media type, and the image's
     * ID. Repositories are named in {@code resources} as for the API's calls.
     */
    public void recordRegistryCall(RegistryCall call) {
        CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
        if (!catalog.isManagementEvent(call.action())) {
            return;
        }
        try {
            RequestScopes.runAs(call.callerAccountId(), call.region(), () -> {
                ObjectNode identity = cloudTrail.userIdentity(call.accessKeyId()).put("invokedBy", REGISTRY);
                boolean readOnly = catalog.isReadOnly(call.action());
                ObjectNode request = mapper.createObjectNode().put("registryId", call.registryId())
                        .put("repositoryName", call.repositoryName());
                ObjectNode response = mapper.createObjectNode();
                registryMembers(call, request, response);
                cloudTrail.emitManagementEvent(new CloudTrailService.ManagementEventInput(EVENT_SOURCE, call.action(),
                        call.region(), call.accessKeyId(), request, readOnly ? null : response, readOnly, REGISTRY,
                        REGISTRY, null, null, null, false, identity, null,
                        REPOSITORY_RESOURCES.contains(call.action())
                                ? repository(call.region(), call.registryId(), call.repositoryName(), false) : null));
            });
        } catch (RuntimeException e) {
            // The request is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail registry call {0}", call.action());
        }
    }

    private void registryMembers(RegistryCall call, ObjectNode request, ObjectNode response) {
        switch (call.action()) {
            case "InitiateLayerUpload" -> response.put("uploadId", call.uploadId())
                    .put("partSize", EcrLayerUploads.PART_SIZE);
            case "UploadLayerPart" -> {
                request.put("uploadId", call.uploadId()).put("partFirstByte", call.partFirstByte())
                        .put("partLastByte", call.partLastByte());
                response.put("registryId", call.registryId()).put("repositoryName", call.repositoryName())
                        .put("uploadId", call.uploadId()).put("lastByteReceived", call.partLastByte());
            }
            case "CompleteLayerUpload" -> {
                request.put("uploadId", call.uploadId()).putArray("layerDigests").add(call.layerDigest());
                response.put("registryId", call.registryId()).put("repositoryName", call.repositoryName())
                        .put("uploadId", call.uploadId()).put("layerDigest", call.layerDigest());
            }
            case "BatchCheckLayerAvailability" -> request.putArray("layerDigests").add(call.layerDigest());
            case "GetDownloadUrlForLayer" -> request.put("layerDigest", call.layerDigest());
            case "BatchGetImage" -> {
                ObjectNode imageId = request.putArray("imageIds").addObject();
                if (call.imageTag() != null) {
                    imageId.put("imageTag", call.imageTag());
                } else {
                    imageId.put("imageDigest", call.imageDigest());
                }
                if (call.acceptedMediaTypes() != null && !call.acceptedMediaTypes().isEmpty()) {
                    ArrayNode accepted = request.putArray("acceptedMediaTypes");
                    call.acceptedMediaTypes().forEach(accepted::add);
                }
            }
            case "PutImage" -> {
                if (call.imageTag() != null) {
                    request.put("imageTag", call.imageTag());
                }
                request.put("imageManifest", call.imageManifest())
                        .put("imageManifestMediaType", call.imageManifestMediaType());
                ObjectNode image = response.putObject("image").put("registryId", call.registryId())
                        .put("repositoryName", call.repositoryName());
                ObjectNode imageId = image.putObject("imageId").put("imageDigest", call.imageDigest());
                if (call.imageTag() != null) {
                    imageId.put("imageTag", call.imageTag());
                }
                image.put("imageManifest", call.imageManifest())
                        .put("imageManifestMediaType", call.imageManifestMediaType());
            }
            default -> {
            }
        }
    }

    /**
     * An image a lifecycle policy's rule {@code rulePriority} marked: expired, or, when {@code manifestLists} is not
     * empty, kept because the manifest lists it names hold it.
     */
    public record LifecycleImage(String digest, List<String> tags, Instant pushedAt, int rulePriority,
                                 List<String> manifestLists) {
    }

    /**
     * Records what applying {@code policy}, put as {@code policyText}, did to {@code repositoryName} in the current
     * account, as the page's "Image lifecycle policy action" example and records of 2026 show it: a
     * {@code PolicyExecutionEvent}, an {@code AwsServiceEvent} AWS makes ({@link #AWS_INTERNAL}), read-only, naming
     * the repository in {@code resources} by its ARN, account and type, with the policy, the images it expired and those
     * it could not in {@code serviceEventDetails}. Ten images or more are recorded in several events of at most
     * {@link #POLICY_EXECUTION_IMAGES}, each image with at most {@link #POLICY_EXECUTION_TAGS} tags.
     *
     * <p>The policy is written as those records write it: its rules, each an {@code expire} of images of any tag
     * status counted by {@code "Image count more than"}; {@code lastEvaluatedAt}, when the policy was evaluated before,
     * in epoch milliseconds, 0 for never, as the example writes a first evaluation; {@code policyVersion} 1, as every
     * record has it; and a {@code policyId}, which is the same for the same policy put on the same repository. A policy
     * with any other rule is not recorded: no source shows how one is written. An image a manifest list holds is
     * recorded as a failure, {@code ImageReferencedByManifestList}, with the example's reason.
     */
    public void recordPolicyExecution(String accountId, String region, String repositoryName,
                                      EcrLifecyclePolicy policy, String policyText, Instant lastEvaluatedAt,
                                      List<LifecycleImage> marked) {
        if (marked.isEmpty() || !policy.rules().stream().allMatch(EcrCloudTrailEvents::recordable)) {
            return;
        }
        try {
            ObjectNode recordedPolicy = lifecycleEventPolicy(accountId, region, repositoryName, policy, policyText,
                    lastEvaluatedAt);
            ArrayNode resources = repository(region, accountId, repositoryName, true);
            for (int from = 0; from < marked.size(); from += POLICY_EXECUTION_IMAGES) {
                ObjectNode details = mapper.createObjectNode().put("repositoryName", repositoryName);
                details.set("lifecycleEventPolicy", recordedPolicy.deepCopy());
                ArrayNode actions = details.putArray("lifecycleEventImageActions");
                ArrayNode failures = details.putArray("lifecycleEventFailureDetails");
                for (LifecycleImage image : marked.subList(from, Math.min(from + POLICY_EXECUTION_IMAGES,
                        marked.size()))) {
                    ObjectNode entry = image.manifestLists().isEmpty() ? actions.addObject() : failures.addObject();
                    entry.set("lifecycleEventImage", lifecycleEventImage(image));
                    entry.put("rulePriority", image.rulePriority());
                    if (!image.manifestLists().isEmpty()) {
                        entry.put("failureCode", "ImageReferencedByManifestList");
                        entry.put("failureReason", "Requested image referenced by manifest list: "
                                + image.manifestLists());
                    }
                }
                cloudTrail.emitServiceEvent(EVENT_SOURCE, "PolicyExecutionEvent", region, true, AWS_INTERNAL, details,
                        resources);
            }
        } catch (RuntimeException e) {
            // The images are expired either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record the lifecycle policy execution of ECR repository {0}", repositoryName);
        }
    }

    /** Whether a rule is one the records show the form of: an expiry of any image by count, in standard storage. */
    private static boolean recordable(EcrLifecyclePolicy.Rule rule) {
        return rule.tagStatus() == EcrLifecyclePolicy.TagStatus.ANY
                && rule.countType() == EcrLifecyclePolicy.CountType.IMAGE_COUNT_MORE_THAN
                && rule.action() == EcrLifecyclePolicy.ActionType.EXPIRE
                && rule.storageClass() == EcrLifecyclePolicy.StorageClass.STANDARD;
    }

    private ObjectNode lifecycleEventPolicy(String accountId, String region, String repositoryName,
                                           EcrLifecyclePolicy policy, String policyText, Instant lastEvaluatedAt) {
        Map<Integer, String> descriptions = new HashMap<>();
        for (JsonNode rule : mapper.readTree(policyText).path("rules")) {
            String description = JsonNodes.asText(rule.path("description"), null);
            if (description != null) {
                descriptions.put(rule.path("rulePriority").asInt(), description);
            }
        }
        ObjectNode recorded = mapper.createObjectNode();
        ArrayNode rules = recorded.putArray("lifecycleEventRules");
        policy.rules().stream().sorted(Comparator.comparingInt(EcrLifecyclePolicy.Rule::priority))
                .forEach(rule -> {
                    ObjectNode entry = rules.addObject().put("rulePriority", rule.priority());
                    if (descriptions.containsKey(rule.priority())) {
                        entry.put("description", descriptions.get(rule.priority()));
                    }
                    ObjectNode selection = entry.putObject("lifecycleEventSelection").put("tagStatus", "Any");
                    selection.putArray("tagPrefixList");
                    selection.putArray("tagPatternList");
                    selection.put("countType", "Image count more than").put("countNumber", rule.countNumber());
                    entry.put("action", "expire");
                });
        recorded.put("lastEvaluatedAt", lastEvaluatedAt == null ? 0L : lastEvaluatedAt.toEpochMilli());
        recorded.put("policyVersion", 1);
        recorded.put("policyId", UUID.nameUUIDFromBytes((accountId + "/" + region + "/" + repositoryName + "/"
                + policyText).getBytes(StandardCharsets.UTF_8)).toString());
        return recorded;
    }

    private ObjectNode lifecycleEventImage(LifecycleImage image) {
        ObjectNode recorded = mapper.createObjectNode().put("digest", image.digest())
                .put("tagStatus", image.tags().isEmpty() ? "Untagged" : "Tagged");
        ArrayNode tags = recorded.putArray("tagList");
        image.tags().stream().limit(POLICY_EXECUTION_TAGS).forEach(tags::add);
        recorded.put("pushedAt", image.pushedAt().toEpochMilli());
        // Floci keeps every image in standard storage; records of 2026 write the class as "Standard".
        recorded.put("storageClass", "Standard");
        return recorded;
    }

    @Override
    public String credentialScope() {
        return SERVICE;
    }

    /**
     * The record of a call IAM enforcement refused with {@code refusal} before ECR ran it; null for a call
     * that is not a management event.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        return refused(operation, accessKeyId, region, routingContext, refusal, Map.of(), null);
    }

    /**
     * The record of a call IAM enforcement refused with {@code refusal} before ECR ran it, with
     * {@code "requestParameters": null} and the message the refusal answered with, but the repositories
     * {@code jsonBody} names in {@code resources}, as a 2026 record of a refused BatchGetImage does; null
     * for a call that is not a management event.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal,
                                                          Map<String, String> formParameters, JsonNode jsonBody) {
        if (!CloudTrailEventCatalog.of(SERVICE).isManagementEvent(operation)) {
            return null;
        }
        return event(operation, null, accessKeyId, region, routingContext, null, REFUSED, refusalMessage(refusal),
                resources(operation, jsonBody, region));
    }

    /**
     * The repositories {@code request} names, for a call of {@link #REPOSITORY_RESOURCES}: its
     * {@code repositoryName}, its {@code repositoryNames} in order, or its {@code resourceArn}, each in the
     * registry the request names or the caller's own; null for any other call or a request that names none.
     */
    private ArrayNode resources(String action, JsonNode request, String region) {
        if (!REPOSITORY_RESOURCES.contains(action) || request == null || !request.isObject()) {
            return null;
        }
        List<String> arns = new ArrayList<>();
        String resourceArn = JsonNodes.asText(request.path("resourceArn"), null);
        if (resourceArn != null) {
            arns.add(resourceArn);
        }
        String registry = JsonNodes.asText(request.path("registryId"), null);
        String account = registry == null || registry.isBlank() ? requestContext.getAccountId() : registry;
        String name = JsonNodes.asText(request.path("repositoryName"), null);
        if (name != null) {
            arns.add(repositoryArn(region, account, name));
        }
        for (JsonNode each : request.path("repositoryNames")) {
            if (each.isString()) {
                arns.add(repositoryArn(region, account, each.asString()));
            }
        }
        if (arns.isEmpty()) {
            return null;
        }
        ArrayNode resources = mapper.createArrayNode();
        for (String arn : arns) {
            resources.addObject().put("ARN", arn).put("accountId", AwsArnUtils.accountOrDefault(arn, account));
        }
        return resources;
    }

    /**
     * The repository as a record names it in {@code resources}: its ARN and account, and its type when
     * {@code typed}, as the lifecycle example and records of 2026 type it, and the API's records do not.
     */
    private ArrayNode repository(String region, String account, String name, boolean typed) {
        ArrayNode resources = mapper.createArrayNode();
        ObjectNode resource = resources.addObject();
        if (typed) {
            resource.put("accountId", account).put("type", "AWS::ECR::Repository")
                    .put("ARN", repositoryArn(region, account, name));
        } else {
            resource.put("ARN", repositoryArn(region, account, name)).put("accountId", account);
        }
        return resources;
    }

    private static String repositoryArn(String region, String account, String name) {
        return AwsArnUtils.Arn.of(SERVICE, region, account, "repository/" + name).toString();
    }

    private static CloudTrailService.ManagementEventInput event(String action, ObjectNode requestParameters,
                                                                String accessKeyId, String region,
                                                                RoutingContext context, ObjectNode result,
                                                                String errorCode, String errorMessage,
                                                                ArrayNode resources) {
        HttpServerRequest request = context == null ? null : context.request();
        String sourceIp = request == null ? null : RequestSourceAddress.of(request);
        String userAgent = request == null ? null : request.getHeader("User-Agent");
        return new CloudTrailService.ManagementEventInput(EVENT_SOURCE, action, region, accessKeyId,
                requestParameters, result, CloudTrailEventCatalog.of(SERVICE).isReadOnly(action), sourceIp,
                userAgent, null, errorCode, errorMessage, false, null, null, resources);
    }
}
