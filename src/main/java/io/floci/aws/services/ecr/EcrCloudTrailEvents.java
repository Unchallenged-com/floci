package io.floci.aws.services.ecr;

import io.floci.aws.core.common.AccountResolver;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsErrorResponse;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.RequestContext;
import io.floci.aws.core.common.RequestSourceAddress;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.services.cloudtrail.CloudTrailEventCatalog;
import io.floci.aws.services.cloudtrail.CloudTrailService;
import io.floci.aws.services.cloudtrail.CloudTrailShapes;
import io.floci.aws.services.cloudtrail.CloudTrailEventSource;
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

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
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
 */
@ApplicationScoped
public class EcrCloudTrailEvents implements CloudTrailEventSource {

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
