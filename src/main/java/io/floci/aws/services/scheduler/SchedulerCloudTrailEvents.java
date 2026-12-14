package io.floci.aws.services.scheduler;

import io.floci.aws.core.common.AccountResolver;
import io.floci.aws.core.common.AwsErrorResponse;
import io.floci.aws.core.common.IamConditionContextResolver;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.common.RequestSourceAddress;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.services.cloudtrail.CloudTrailEventCatalog;
import io.floci.aws.services.cloudtrail.CloudTrailEventSource;
import io.floci.aws.services.cloudtrail.CloudTrailService;
import io.floci.aws.services.cloudtrail.CloudTrailShapes;
import io.floci.aws.services.iam.IamActionRegistry;
import io.quarkus.vertx.http.runtime.CurrentVertxRequest;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.ext.web.RoutingContext;
import jakarta.annotation.Priority;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ContainerResponseFilter;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;
import org.jboss.logging.Logger;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Map;
import java.util.Set;

/**
 * Records Amazon EventBridge Scheduler calls as CloudTrail management events: "All EventBridge Scheduler API
 * actions are logged by CloudTrail" (https://docs.aws.amazon.com/scheduler/latest/UserGuide/logging-using-cloudtrail.html).
 * Which calls are recorded, and which are read-only, is the vendored {@code aws/scheduler-cloudtrail-events.json}
 * ({@link CloudTrailEventCatalog}): the calls Floci serves, and AWS's Service Reference's access level.
 *
 * <p>Scheduler's API is REST-JSON, so a call is told by its route, and its record is written here, around the
 * controller that serves it, once IAM enforcement has let it through. The record follows records of 2026:
 * <ul>
 *   <li>{@code eventSource} {@code scheduler.amazonaws.com}, no {@code apiVersion} and no {@code resources}.</li>
 *   <li>{@code requestParameters} are the members the call carries in its path, its query and its body, each
 *   with a lower first letter and typed as botocore's Scheduler model types it ({@code "name"},
 *   {@code "groupName"}, {@code "clientToken"}), a timestamp to the second ({@code "startDate":
 *   "2026-09-27T18:52:43Z"}), but without a target's {@code input} and without the tags a call sets or the tag
 *   keys it removes: records of CreateScheduleGroup, TagResource and UntagResource carry none of the tags their
 *   calls sent, and records of CreateSchedule and UpdateSchedule none of their target's input. A ListSchedules
 *   that sends no {@code MaxResults} is recorded with {@code "maxResults": 100}, as its 2026 record is.</li>
 *   <li>{@code responseElements} is the call's answer in the same form ({@code "scheduleArn"}), null for a
 *   read-only call, a call that answers nothing (TagResource) and a failed one.</li>
 *   <li>A failed call keeps its members and is recorded under its error's type ({@code ConflictException},
 *   {@code ResourceNotFoundException}); one IAM enforcement refuses is recorded as {@code AccessDenied} with
 *   {@code "requestParameters": null}.</li>
 * </ul>
 */
@Provider
@Priority(Priorities.USER + 100)
public class SchedulerCloudTrailEvents implements ContainerRequestFilter, ContainerResponseFilter,
        CloudTrailEventSource {

    private static final Logger LOG = Logger.getLogger(SchedulerCloudTrailEvents.class);
    private static final String SERVICE = "scheduler";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    private static final String CALL = SchedulerCloudTrailEvents.class.getName() + ".call";
    private static final CloudTrailShapes.JsonStyle STYLE = new CloudTrailShapes.JsonStyle(false,
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC));
    /** The calls whose records carry no tags and no tag keys, as their 2026 records show. */
    private static final Set<String> TAGS_LEFT_OUT = Set.of("CreateScheduleGroup", "TagResource", "UntagResource");
    /** The calls whose records carry their target without its input, as their 2026 records show. */
    private static final Set<String> TARGET_INPUT_LEFT_OUT = Set.of("CreateSchedule", "UpdateSchedule");
    /** The page size a ListSchedules record gives a request that sends none, as its 2026 record does. */
    private static final int LIST_SCHEDULES_MAX_RESULTS = 100;

    private final CloudTrailService cloudTrail;
    private final AccountResolver accounts;
    private final RegionResolver regions;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public SchedulerCloudTrailEvents(CloudTrailService cloudTrail, AccountResolver accounts, RegionResolver regions,
                                     CurrentVertxRequest currentRequest, ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.accounts = accounts;
        this.regions = regions;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
    }

    /** A Scheduler call a trail records, as its request carried it. */
    private record Call(String operation, Map<String, String> labels, MultivaluedMap<String, String> query,
                        JsonNode body) {
    }

    /**
     * Notes the call a request makes, with its members, before its controller reads them. A request IAM
     * enforcement refused never reaches here: its record is {@link #refused}'s.
     */
    @Override
    public void filter(ContainerRequestContext request) {
        if (!signedForScheduler(request.getHeaderString(HttpHeaders.AUTHORIZATION))) {
            return;
        }
        try {
            String operation = IamActionRegistry.routedOperation(SERVICE, request);
            if (!CloudTrailEventCatalog.of(SERVICE).isManagementEvent(operation)) {
                return;
            }
            byte[] body = IamConditionContextResolver.bufferEntity(request);
            request.setProperty(CALL, new Call(operation, IamActionRegistry.pathLabels(SERVICE, request),
                    request.getUriInfo().getQueryParameters(), json(body)));
        } catch (RuntimeException e) {
            // The call is served either way; a record that could not be prepared is logged, not raised.
            LOG.warnv(e, "Failed to read the Scheduler call for CloudTrail");
        }
    }

    /** Records the call {@link #filter(ContainerRequestContext)} noted, as {@code response} answered it. */
    @Override
    public void filter(ContainerRequestContext request, ContainerResponseContext response) {
        if (!(request.getProperty(CALL) instanceof Call call)) {
            return;
        }
        try {
            CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
            CloudTrailShapes shapes = CloudTrailShapes.of(SERVICE);
            String operation = call.operation();
            JsonNode answer = answer(response.getEntity());
            String errorCode = null;
            String errorMessage = null;
            if (response.getStatus() >= 400) {
                errorCode = answer == null ? null : JsonNodes.asText(answer.path("__type"), null);
                errorMessage = answer == null ? null : JsonNodes.asText(answer.path("message"), null);
            }
            ObjectNode parameters = requestParameters(operation,
                    shapes.requestParameters(operation, call.labels(), call.query(), call.body(), STYLE));
            ObjectNode result = errorCode == null && !catalog.isReadOnly(operation)
                    ? shapes.result(operation, answer, STYLE) : null;
            String authorization = request.getHeaderString(HttpHeaders.AUTHORIZATION);
            RoutingContext context = currentRequest.getCurrent();
            cloudTrail.emitManagementEvent(new CloudTrailService.ManagementEventInput(EVENT_SOURCE, operation,
                    regions.resolveRegionFromAuth(authorization), accounts.extractAccessKeyId(authorization),
                    parameters, result, catalog.isReadOnly(operation), sourceIp(context), userAgent(context), null,
                    errorCode, errorMessage, false, null, null, null));
        } catch (RuntimeException e) {
            // The call is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail call {0}", call.operation());
        }
    }

    @Override
    public String credentialScope() {
        return SERVICE;
    }

    /**
     * The record of a call IAM enforcement refused with {@code refusal} before Scheduler ran it, with
     * {@code "requestParameters": null} and the message the refusal answered with; null for a call that is not a
     * management event.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
        if (!catalog.isManagementEvent(operation)) {
            return null;
        }
        return new CloudTrailService.ManagementEventInput(EVENT_SOURCE, operation, region, accessKeyId, null, null,
                catalog.isReadOnly(operation), sourceIp(routingContext), userAgent(routingContext), null, REFUSED,
                refusalMessage(refusal));
    }

    /** {@code parameters} as a record of {@code operation} writes them: without what its records leave out. */
    private ObjectNode requestParameters(String operation, ObjectNode parameters) {
        ObjectNode read = parameters == null ? mapper.createObjectNode() : parameters;
        if (TAGS_LEFT_OUT.contains(operation)) {
            read.remove("tags");
            read.remove("tagKeys");
        }
        if (TARGET_INPUT_LEFT_OUT.contains(operation) && read.path("target") instanceof ObjectNode target) {
            target.remove("input");
        }
        if ("ListSchedules".equals(operation) && !read.has("maxResults")) {
            read.put("maxResults", LIST_SCHEDULES_MAX_RESULTS);
        }
        return read.isEmpty() ? null : read;
    }

    /** The JSON a controller answered with, whatever form its entity takes; null when it answered nothing. */
    private JsonNode answer(Object entity) {
        if (entity == null) {
            return null;
        }
        if (entity instanceof AwsErrorResponse error) {
            return mapper.createObjectNode().put("__type", error.type()).put("message", error.message());
        }
        if (entity instanceof String text) {
            return text.isBlank() ? null : json(text.getBytes(StandardCharsets.UTF_8));
        }
        if (entity instanceof byte[] bytes) {
            return json(bytes);
        }
        return mapper.valueToTree(entity);
    }

    private JsonNode json(byte[] body) {
        if (body == null || body.length == 0) {
            return null;
        }
        try {
            return mapper.readTree(body);
        } catch (JacksonException e) {
            // A body that is not JSON carries no member the record reads.
            return null;
        }
    }

    /** Whether a request is signed for Scheduler, whose routes another service's requests never take. */
    private static boolean signedForScheduler(String authorization) {
        return authorization != null && authorization.contains("/" + SERVICE + "/aws4_request");
    }

    private static String sourceIp(RoutingContext context) {
        HttpServerRequest request = context == null ? null : context.request();
        return request == null ? null : RequestSourceAddress.of(request);
    }

    private static String userAgent(RoutingContext context) {
        HttpServerRequest request = context == null ? null : context.request();
        return request == null ? null : request.getHeader("User-Agent");
    }
}
