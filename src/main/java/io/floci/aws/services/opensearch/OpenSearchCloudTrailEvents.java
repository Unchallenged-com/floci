package io.floci.aws.services.opensearch;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.floci.aws.core.common.AccountResolver;
import io.floci.aws.core.common.IamConditionContextResolver;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.common.RequestSourceAddress;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.services.cloudtrail.CloudTrailEventCatalog;
import io.floci.aws.services.cloudtrail.CloudTrailService;
import io.floci.aws.services.cloudtrail.CloudTrailShapes;
import io.floci.aws.services.cloudtrail.ManagementEventSource;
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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * Records OpenSearch Service's configuration API calls as CloudTrail management events: "All OpenSearch Service
 * configuration API actions are logged by CloudTrail", while "CloudTrail doesn't capture calls to the OpenSearch
 * APIs, such as {@code _search} and {@code _bulk}"
 * (https://docs.aws.amazon.com/opensearch-service/latest/developerguide/managedomains-cloudtrailauditing.html).
 * Which calls, and which are read-only, is the vendored {@code aws/es-cloudtrail-events.json}
 * ({@link CloudTrailEventCatalog}): the calls Floci serves, of the OpenSearch API (2021-01-01) and of the
 * Elasticsearch API (2015-01-01), both signed for {@code es}.
 *
 * <p>Both APIs are REST-JSON, so a call is told by its route, and its record is written here, around the
 * controller that serves it, once IAM enforcement has let it through:
 * <ul>
 *   <li>from {@code es.amazonaws.com}, under the call's own name ({@code CreateDomain},
 *   {@code CreateElasticsearchDomain}), as the guide's {@code CreateDomain} example writes it;</li>
 *   <li>{@code requestParameters} are the members the call carries in its path, its query and its body, each
 *   with a lower first letter ({@code "domainName"}, {@code "eBSOptions"}, {@code "tagList"}) and typed as
 *   botocore's model of its API types it; a member the model marks sensitive, the master user's name and
 *   password, is written {@code "HIDDEN_DUE_TO_SECURITY_REASONS"}, as CreateDomain records write them;</li>
 *   <li>{@code responseElements} is the call's answer in the same form ({@code "domainStatus"}, its
 *   {@code "aRN"}), null for a read-only call, which changes nothing, for a call that answers nothing and for a
 *   failed one;</li>
 *   <li>a failed call keeps its members and is recorded under its error's type and message; one IAM enforcement
 *   refuses is recorded as {@code AccessDenied}, with the refusal's message and no members.</li>
 * </ul>
 * No record carries {@code resources}, as the guide's example carries none.
 */
@Provider
@Priority(Priorities.USER + 100)
public class OpenSearchCloudTrailEvents implements ContainerRequestFilter, ContainerResponseFilter,
        ManagementEventSource {

    private static final Logger LOG = Logger.getLogger(OpenSearchCloudTrailEvents.class);
    private static final String SERVICE = "es";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    /** The request property that holds the call a request makes until its record is written. */
    private static final String CALL = OpenSearchCloudTrailEvents.class.getName() + ".call";
    /** The path every call of the Elasticsearch API is served under. */
    private static final String ELASTICSEARCH_API = "/2015-01-01/";
    /** What CloudTrail writes in place of a value it keeps out of a record. */
    private static final String HIDDEN = "HIDDEN_DUE_TO_SECURITY_REASONS";
    private static final CloudTrailShapes.JsonStyle STYLE = new CloudTrailShapes.JsonStyle(false, null, HIDDEN);

    private final CloudTrailService cloudTrail;
    private final AccountResolver accounts;
    private final RegionResolver regions;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public OpenSearchCloudTrailEvents(CloudTrailService cloudTrail, AccountResolver accounts,
                                      RegionResolver regions, CurrentVertxRequest currentRequest,
                                      ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.accounts = accounts;
        this.regions = regions;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
    }

    /**
     * An OpenSearch Service call a trail records, as its request carried it, with the shapes of the API it was
     * made through.
     */
    private record Call(String operation, CloudTrailShapes shapes, Map<String, String> labels,
                        MultivaluedMap<String, String> query, JsonNode body) {
    }

    /**
     * Notes the configuration call a request makes, with its members, before its controller reads them. A
     * request IAM enforcement refused never reaches here: its record is {@link #refused}'s.
     */
    @Override
    public void filter(ContainerRequestContext request) {
        if (!signedForOpenSearch(request.getHeaderString(HttpHeaders.AUTHORIZATION))) {
            return;
        }
        try {
            String operation = IamActionRegistry.routedOperation(SERVICE, request);
            if (!CloudTrailEventCatalog.of(SERVICE).isManagementEvent(operation)) {
                return;
            }
            String path = request.getUriInfo().getPath();
            boolean elasticsearch = (path.startsWith("/") ? path : "/" + path).startsWith(ELASTICSEARCH_API);
            CloudTrailShapes shapes = CloudTrailShapes.of(elasticsearch ? "es" : "opensearch");
            byte[] body = IamConditionContextResolver.bufferEntity(request);
            request.setProperty(CALL, new Call(operation, shapes, IamActionRegistry.pathLabels(SERVICE, request),
                    request.getUriInfo().getQueryParameters(), json(body)));
        } catch (RuntimeException e) {
            // The call is served either way; a record that could not be prepared is logged, not raised.
            LOG.warnv(e, "Failed to read the OpenSearch Service call for CloudTrail");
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
            String operation = call.operation();
            boolean readOnly = catalog.isReadOnly(operation);
            JsonNode answer = answer(response.getEntity());
            String errorCode = null;
            String errorMessage = null;
            if (response.getStatus() >= 400) {
                errorCode = answer == null ? null : answer.path("__type").asText(null);
                errorMessage = answer == null ? null : answer.path("message").asText(null);
            }
            ObjectNode parameters = call.shapes().requestParameters(operation, call.labels(), call.query(),
                    call.body(), STYLE);
            ObjectNode result = errorCode != null || readOnly ? null
                    : call.shapes().result(operation, answer, STYLE);
            String authorization = request.getHeaderString(HttpHeaders.AUTHORIZATION);
            RoutingContext context = currentRequest.getCurrent();
            cloudTrail.emitManagementEvent(new CloudTrailService.ManagementEventInput(EVENT_SOURCE,
                    catalog.eventName(operation), regions.resolveRegionFromAuth(authorization),
                    accounts.extractAccessKeyId(authorization), parameters, result, readOnly,
                    sourceIp(context), userAgent(context), null, errorCode, errorMessage));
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
     * The record of a call IAM enforcement refused with {@code refusal} before OpenSearch Service ran it:
     * {@code AccessDenied} with the refusal's message and no members; null for a call that is not a configuration
     * API call.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
        if (!catalog.isManagementEvent(operation)) {
            return null;
        }
        return new CloudTrailService.ManagementEventInput(EVENT_SOURCE, catalog.eventName(operation), region,
                accessKeyId, null, null, catalog.isReadOnly(operation), sourceIp(routingContext),
                userAgent(routingContext), null, REFUSED, refusalMessage(refusal));
    }

    /** The JSON a controller answered with, whatever form its entity takes; null when it answered nothing. */
    private JsonNode answer(Object entity) {
        if (entity == null) {
            return null;
        }
        if (entity instanceof JsonNode node) {
            return node;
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
        } catch (IOException e) {
            // A body that is not JSON carries no member the record reads.
            return null;
        }
    }

    /** Whether a request is signed for OpenSearch Service, whose routes other services' requests may also take. */
    private static boolean signedForOpenSearch(String authorization) {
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
