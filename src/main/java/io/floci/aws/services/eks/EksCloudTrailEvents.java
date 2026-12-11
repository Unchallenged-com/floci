package io.floci.aws.services.eks;

import io.floci.aws.core.common.AccountResolver;
import io.floci.aws.core.common.AwsErrorResponse;
import io.floci.aws.core.common.IamConditionContextResolver;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.common.RequestSourceAddress;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.services.cloudtrail.CloudTrailEventCatalog;
import io.floci.aws.services.cloudtrail.CloudTrailService;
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
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;
import org.jboss.logging.Logger;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/**
 * Records EKS's calls as CloudTrail management events: "CloudTrail captures all API calls for Amazon EKS as
 * events" (https://docs.aws.amazon.com/eks/latest/userguide/logging-using-cloudtrail.html). Which calls, and
 * which are read-only, is the vendored {@code aws/eks-cloudtrail-events.json} ({@link CloudTrailEventCatalog}):
 * the calls Floci serves. Requests to a cluster's Kubernetes API are not EKS API calls, and the endpoints Floci
 * serves its clusters (OIDC discovery, webhooks, Pod Identity credentials) are not signed for EKS, so neither is
 * recorded.
 *
 * <p>EKS's API is REST-JSON, so a call is told by its route. Its record is written as the 2026 records of
 * {@code CreateCluster}, {@code DescribeCluster}, {@code DeleteCluster}, {@code ListAccessPolicies},
 * {@code AssociateAccessPolicy}, {@code DisassociateAccessPolicy}, {@code CreateAddon}, {@code CreateNodegroup}
 * and the Pod Identity association calls write it:
 * <ul>
 *   <li>under the call's own name, from {@code eks.amazonaws.com}, naming no {@code resources};</li>
 *   <li>{@code requestParameters} are the call's members as it sent them: its path labels under the names its
 *   route gives them and as they were encoded ({@code "name"} for the cluster,
 *   {@code "principalArn": "arn%3Aaws%3Aiam%3A%3A..."}), its query parameters as text
 *   ({@code "maxResults": "2"}), and its body;</li>
 *   <li>{@code responseElements} is the answer as sent, null for a read-only call;</li>
 *   <li>a call that fails is recorded under its error's type, with no {@code errorMessage}: a write carries the
 *   error's members, its {@code message} among them, as its {@code responseElements}, a read-only call
 *   none.</li>
 * </ul>
 * A call IAM enforcement refuses keeps its members and is recorded as {@code AccessDenied}, its message written
 * as a failed call's is. The call is therefore read before IAM enforcement runs.
 */
@Provider
@Priority(Priorities.USER - 100)
public class EksCloudTrailEvents implements ContainerRequestFilter, ContainerResponseFilter, ManagementEventSource {

    private static final Logger LOG = Logger.getLogger(EksCloudTrailEvents.class);
    private static final String SERVICE = "eks";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    /** The routing context entry that holds the call a request makes until one record of it is written. */
    private static final String CALL = EksCloudTrailEvents.class.getName() + ".call";

    private final CloudTrailService cloudTrail;
    private final AccountResolver accounts;
    private final RegionResolver regions;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public EksCloudTrailEvents(CloudTrailService cloudTrail, AccountResolver accounts, RegionResolver regions,
                               CurrentVertxRequest currentRequest, ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.accounts = accounts;
        this.regions = regions;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
    }

    /** An EKS call a trail records, with the members its record carries. */
    private record Call(String operation, ObjectNode requestParameters) {
    }

    /** Notes the call a request makes, with its members, before IAM enforcement and the controller. */
    @Override
    public void filter(ContainerRequestContext request) {
        if (!signedForEks(request.getHeaderString(HttpHeaders.AUTHORIZATION))) {
            return;
        }
        RoutingContext context = currentRequest.getCurrent();
        if (context == null) {
            return;
        }
        try {
            String operation = IamActionRegistry.routedOperation(SERVICE, request);
            if (!CloudTrailEventCatalog.of(SERVICE).isManagementEvent(operation)) {
                return;
            }
            context.put(CALL, new Call(operation, requestParameters(request)));
        } catch (RuntimeException e) {
            // The call is served either way; a record that could not be prepared is logged, not raised.
            LOG.warnv(e, "Failed to read the EKS call for CloudTrail");
        }
    }

    /** Records the call {@link #filter(ContainerRequestContext)} noted, as {@code response} answered it. */
    @Override
    public void filter(ContainerRequestContext request, ContainerResponseContext response) {
        RoutingContext context = currentRequest.getCurrent();
        if (context == null || !(context.remove(CALL) instanceof Call call)) {
            return;
        }
        try {
            CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
            boolean readOnly = catalog.isReadOnly(call.operation());
            JsonNode answer = answer(response.getEntity());
            String errorCode = null;
            ObjectNode elements;
            if (response.getStatus() >= 400) {
                errorCode = answer == null ? null : JsonNodes.asText(answer.path("__type"), null);
                if (errorCode == null) {
                    // An answer that names no error type is not one of EKS's errors: no record shows it.
                    return;
                }
                elements = readOnly ? null : errorMembers(answer);
            } else {
                elements = readOnly || !(answer instanceof ObjectNode object) || object.isEmpty() ? null : object;
            }
            String authorization = request.getHeaderString(HttpHeaders.AUTHORIZATION);
            cloudTrail.emitManagementEvent(new CloudTrailService.ManagementEventInput(EVENT_SOURCE,
                    catalog.eventName(call.operation()), regions.resolveRegionFromAuth(authorization),
                    accounts.extractAccessKeyId(authorization), call.requestParameters(), elements, readOnly,
                    sourceIp(context), userAgent(context), null, errorCode, null));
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
     * The record of a call IAM enforcement refused with {@code refusal} before EKS ran it: its members,
     * {@code AccessDenied}, and for a write the refusal's message as its {@code responseElements}, as EKS records
     * the message of a call that fails; null for a call that is not a management event.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
        if (!catalog.isManagementEvent(operation)) {
            return null;
        }
        Object noted = routingContext == null ? null : routingContext.remove(CALL);
        ObjectNode parameters = noted instanceof Call call && call.operation().equals(operation)
                ? call.requestParameters() : null;
        boolean readOnly = catalog.isReadOnly(operation);
        String message = refusalMessage(refusal);
        ObjectNode elements = readOnly || message == null ? null : mapper.createObjectNode().put("message", message);
        return new CloudTrailService.ManagementEventInput(EVENT_SOURCE, catalog.eventName(operation), region,
                accessKeyId, parameters, elements, readOnly, sourceIp(routingContext), userAgent(routingContext),
                null, REFUSED, null);
    }

    /**
     * A call's members as it sent them: its path labels under the names its route gives them, as encoded in its
     * path, its query parameters as text, a list when one is given more than once, then its body's members; null
     * for a call that carries none.
     */
    private ObjectNode requestParameters(ContainerRequestContext request) {
        ObjectNode parameters = mapper.createObjectNode();
        String[] segments = request.getUriInfo().getRequestUri().getRawPath().split("/");
        for (Map.Entry<String, String> label : IamActionRegistry.pathLabels(SERVICE, request).entrySet()) {
            parameters.put(label.getKey(), asSent(label.getValue(), segments));
        }
        for (Map.Entry<String, List<String>> query : request.getUriInfo().getQueryParameters().entrySet()) {
            List<String> values = query.getValue();
            if (values == null || values.isEmpty() || parameters.has(query.getKey())) {
                continue;
            }
            if (values.size() == 1) {
                parameters.put(query.getKey(), values.getFirst());
            } else {
                ArrayNode list = parameters.putArray(query.getKey());
                values.forEach(list::add);
            }
        }
        if (json(IamConditionContextResolver.bufferEntity(request)) instanceof ObjectNode body) {
            for (Map.Entry<String, JsonNode> member : body.properties()) {
                if (!parameters.has(member.getKey())) {
                    parameters.set(member.getKey(), member.getValue());
                }
            }
        }
        return parameters.isEmpty() ? null : parameters;
    }

    /**
     * A label's value as the path carried it, still encoded: the segments of the request's raw path, one or more
     * when the value was sent with its slashes unencoded, that decode to it; as decoded when none does.
     */
    private static String asSent(String decoded, String[] segments) {
        for (int start = 0; start < segments.length; start++) {
            StringBuilder sent = new StringBuilder();
            for (int end = start; end < segments.length; end++) {
                if (end > start) {
                    sent.append('/');
                }
                sent.append(segments[end]);
                String text = URLDecoder.decode(sent.toString().replace("+", "%2B"), StandardCharsets.UTF_8);
                if (decoded.equals(text)) {
                    return sent.toString();
                }
                if (!decoded.startsWith(text)) {
                    break;
                }
            }
        }
        return decoded;
    }

    /** An error's members as EKS answers them, without the type its record names; null when it carries none. */
    private static ObjectNode errorMembers(JsonNode error) {
        if (!(error instanceof ObjectNode object)) {
            return null;
        }
        ObjectNode members = object.deepCopy();
        members.remove("__type");
        return members.isEmpty() ? null : members;
    }

    /** The JSON a controller answered with, whatever form its entity takes; null when it answered nothing. */
    private JsonNode answer(Object entity) {
        if (entity == null) {
            return null;
        }
        if (entity instanceof AwsErrorResponse error) {
            ObjectNode node = mapper.createObjectNode().put("__type", error.type());
            return error.message() == null ? node : node.put("message", error.message());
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
        } catch (JacksonException e) {
            // A body that is not JSON carries no member the record reads.
            return null;
        }
    }

    /** Whether a request is signed for EKS, whose routes other services' requests may also take. */
    private static boolean signedForEks(String authorization) {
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
