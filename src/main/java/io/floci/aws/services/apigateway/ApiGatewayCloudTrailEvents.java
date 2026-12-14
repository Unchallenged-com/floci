package io.floci.aws.services.apigateway;

import io.floci.aws.core.common.AccountResolver;
import io.floci.aws.core.common.AwsErrorResponse;
import io.floci.aws.core.common.IamConditionContextResolver;
import io.floci.aws.core.common.JsonNodes;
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
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Records Amazon API Gateway calls as CloudTrail management events: "Amazon API Gateway logs all API Gateway
 * actions as management events, except for TestInvokeAuthorizer and TestInvokeMethod"
 * (https://docs.aws.amazon.com/apigateway/latest/developerguide/cloudtrail.html), the calls of its REST APIs and
 * of its HTTP and WebSocket APIs (V2) alike. Which calls are recorded, and which are read-only, is the vendored
 * {@code aws/apigateway-cloudtrail-events.json} ({@link CloudTrailEventCatalog}): the calls Floci serves, and the
 * access level AWS's Service Reference gives the HTTP method each is authorized by. The calls an API's clients make
 * to it ({@code execute-api}) are not API Gateway's API, and are not recorded here.
 *
 * <p>API Gateway's API is REST-JSON, so a call is told by its route, and its record is written here, around the
 * controller that serves it, once IAM enforcement has let it through. Both record {@code eventSource}
 * {@code apigateway.amazonaws.com}, no {@code apiVersion} and no {@code resources}, a timestamp to the second
 * ({@code "createdDate": "2026-09-24T20:16:07Z"}) and {@code responseElements} null for a read-only call and for a
 * call that answers nothing. Otherwise the two APIs' records differ, as records of 2026 show:
 * <ul>
 *   <li>A REST API call's {@code requestParameters} are the members its path and its query carry
 *   ({@code "restApiId"}, {@code "resourceId"}, {@code "httpMethod"}), its body as sent under the call's name
 *   ({@code "putIntegrationInput"}), and {@code "template": false}; the body of CreateRestApi is given
 *   {@code "disableExecuteApiEndpoint": false} and that of PutMethod {@code "apiKeyRequired": false} when they do
 *   not send them. Its {@code responseElements} are the answer with the links the records of CreateRestApi,
 *   CreateResource, PutMethod, PutIntegration, CreateDeployment and CreateAuthorizer carry
 *   ({@code "self": {"restApiId": ..., "template": false}}). A failed one is recorded under its error's type with
 *   its message.</li>
 *   <li>A V2 call's {@code requestParameters} are its members by the names its JSON gives them ({@code "apiId"},
 *   {@code "routeKey"}), a path's member as the path carried it ({@code "stageName": "%24default"}), and its
 *   {@code responseElements} the answer, a stage's variables hidden ({@code "stageVariables": "***"}). A failed one
 *   is recorded under its error's type, with no {@code errorMessage}, and, when it is not read-only, its message as
 *   {@code responseElements} ({@code {"message": ...}}).</li>
 *   <li>A call IAM enforcement refuses is recorded as {@code AccessDenied} with {@code "requestParameters": null}.</li>
 * </ul>
 */
@Provider
@Priority(Priorities.USER + 100)
public class ApiGatewayCloudTrailEvents implements ContainerRequestFilter, ContainerResponseFilter,
        ManagementEventSource {

    private static final Logger LOG = Logger.getLogger(ApiGatewayCloudTrailEvents.class);
    private static final String SERVICE = "apigateway";
    /** The botocore model of API Gateway's HTTP and WebSocket APIs, whose shapes are vendored under its name. */
    private static final String V2 = "apigatewayv2";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    private static final String CALL = ApiGatewayCloudTrailEvents.class.getName() + ".call";
    private static final CloudTrailShapes.JsonStyle STYLE = new CloudTrailShapes.JsonStyle(false,
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC));
    /**
     * What a V2 record writes in place of a stage's variables, as the 2026 records of CreateStage and UpdateStage
     * do.
     */
    private static final String HIDDEN_STAGE_VARIABLES = "***";
    /** The REST API calls whose body is a document (OpenAPI, CSV) rather than the call's members. */
    private static final Set<String> DOCUMENT_BODIES = Set.of("ImportApiKeys", "ImportRestApi", "PutRestApi");
    /** The members a REST API record gives a body that does not send them, as the 2026 records do. */
    private static final Map<String, Map<String, Boolean>> BODY_DEFAULTS = Map.of(
            "CreateRestApi", Map.of("disableExecuteApiEndpoint", false),
            "PutMethod", Map.of("apiKeyRequired", false));

    private final CloudTrailService cloudTrail;
    private final AccountResolver accounts;
    private final RegionResolver regions;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public ApiGatewayCloudTrailEvents(CloudTrailService cloudTrail, AccountResolver accounts, RegionResolver regions,
                                      CurrentVertxRequest currentRequest, ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.accounts = accounts;
        this.regions = regions;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
    }

    /** An API Gateway call a trail records, as its request carried it, and whether it is a V2 one. */
    private record Call(String operation, boolean v2, Map<String, String> labels, MultivaluedMap<String, String> query,
                        JsonNode body) {
    }

    /**
     * Notes the call a request makes, with its members, before its controller reads them. A request IAM
     * enforcement refused never reaches here: its record is {@link #refused}'s.
     */
    @Override
    public void filter(ContainerRequestContext request) {
        if (!signedForApiGateway(request.getHeaderString(HttpHeaders.AUTHORIZATION))) {
            return;
        }
        try {
            String operation = IamActionRegistry.routedOperation(SERVICE, request);
            if (!CloudTrailEventCatalog.of(SERVICE).isManagementEvent(operation)) {
                return;
            }
            boolean v2 = V2.equals(IamActionRegistry.routeMembers(SERVICE + ":" + operation, request).model());
            byte[] body = IamConditionContextResolver.bufferEntity(request);
            request.setProperty(CALL, new Call(operation, v2, IamActionRegistry.pathLabels(SERVICE, request),
                    request.getUriInfo().getQueryParameters(), json(body)));
        } catch (RuntimeException e) {
            // The call is served either way; a record that could not be prepared is logged, not raised.
            LOG.warnv(e, "Failed to read the API Gateway call for CloudTrail");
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
            String message = null;
            if (response.getStatus() >= 400) {
                errorCode = answer == null ? null : JsonNodes.asText(answer.path("__type"), null);
                message = answer == null ? null : JsonNodes.asText(answer.path("message"), null);
            }
            ObjectNode parameters;
            ObjectNode result;
            String errorMessage;
            if (call.v2()) {
                CloudTrailShapes shapes = CloudTrailShapes.of(V2);
                parameters = shapes.requestParameters(operation, encoded(call.labels()), call.query(), call.body(),
                        STYLE);
                result = errorCode == null ? v2Result(readOnly ? null : shapes.result(operation, answer, STYLE))
                        : readOnly || message == null ? null : mapper.createObjectNode().put("message", message);
                errorMessage = null;
            } else {
                CloudTrailShapes shapes = CloudTrailShapes.of(SERVICE);
                parameters = restParameters(operation,
                        shapes.requestParameters(operation, call.labels(), call.query(), null, STYLE), call.body());
                result = errorCode == null && !readOnly
                        ? withLinks(operation, parameters, shapes.result(operation, answer, STYLE)) : null;
                errorMessage = message;
            }
            String authorization = request.getHeaderString(HttpHeaders.AUTHORIZATION);
            RoutingContext context = currentRequest.getCurrent();
            cloudTrail.emitManagementEvent(new CloudTrailService.ManagementEventInput(EVENT_SOURCE, operation,
                    regions.resolveRegionFromAuth(authorization), accounts.extractAccessKeyId(authorization),
                    parameters, result, readOnly, sourceIp(context), userAgent(context), null, errorCode,
                    errorMessage, false, null, null, null));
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
     * The record of a call IAM enforcement refused with {@code refusal} before API Gateway ran it, with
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

    /**
     * A REST API record's {@code requestParameters}: the members of its path and its query, its body as sent under
     * the call's name with the defaults its records give it, and {@code "template": false}.
     */
    private ObjectNode restParameters(String operation, ObjectNode located, JsonNode body) {
        ObjectNode parameters = located == null ? mapper.createObjectNode() : located;
        ObjectNode input = body instanceof ObjectNode sent && !DOCUMENT_BODIES.contains(operation)
                ? sent.deepCopy() : mapper.createObjectNode();
        BODY_DEFAULTS.getOrDefault(operation, Map.of()).forEach((member, value) -> {
            if (!input.has(member)) {
                input.put(member, value);
            }
        });
        if (!input.isEmpty()) {
            parameters.set(Character.toLowerCase(operation.charAt(0)) + operation.substring(1) + "Input", input);
        }
        parameters.put("template", false);
        return parameters;
    }

    /** A V2 record's {@code responseElements}: the answer, a stage's variables hidden. */
    private static ObjectNode v2Result(ObjectNode result) {
        if (result != null && result.has("stageVariables")) {
            result.put("stageVariables", HIDDEN_STAGE_VARIABLES);
        }
        return result;
    }

    /** The members of a REST API record's {@code responseElements} that name the resources its answer links to. */
    private enum Id {
        REST_API("restApiId"), RESOURCE("resourceId"), HTTP_METHOD("httpMethod"), DEPLOYMENT("deploymentId"),
        AUTHORIZER("authorizerId"), PARENT("parentId");

        private final String member;

        Id(String member) {
            this.member = member;
        }
    }

    /** What a link carries beside its resource's members, as the 2026 records write it. */
    private enum Extra {
        NONE, SKIP_POSITION, FAIL_ON_WARNINGS, FLATTEN, NAMED
    }

    /** A link a REST API record's {@code responseElements} carry, by its name. */
    private record Link(String name, boolean template, Extra extra, List<Id> ids) {
    }

    private static Link link(String name, boolean template, Id... ids) {
        return new Link(name, template, Extra.NONE, List.of(ids));
    }

    private static Link link(String name, boolean template, Extra extra, Id... ids) {
        return new Link(name, template, extra, List.of(ids));
    }

    /**
     * The links the 2026 records of each REST API call write beside its answer, as they write them. The records of
     * other calls are not known, so their answers are written without links.
     */
    private static final Map<String, List<Link>> LINKS = Map.of(
            "CreateRestApi", List.of(
                    link("self", false, Id.REST_API), link("restapiUpdate", false, Id.REST_API),
                    link("restapiDelete", false, Id.REST_API),
                    link("restapiStages", true, Extra.SKIP_POSITION, Id.REST_API),
                    link("restapiDeployments", true, Extra.SKIP_POSITION, Id.REST_API),
                    link("restapiResources", true, Extra.SKIP_POSITION, Id.REST_API),
                    link("deploymentById", true, Extra.SKIP_POSITION, Id.REST_API),
                    link("restapiAuthorizers", false, Id.REST_API), link("restapiModels", false, Id.REST_API),
                    link("restapiRequestValidators", false, Id.REST_API),
                    link("restapiGatewayResponses", false, Id.REST_API),
                    link("restapiDocumentationParts", false, Id.REST_API),
                    link("restapiDocumentationVersions", false, Id.REST_API),
                    link("stageCreate", false, Id.REST_API), link("deploymentCreate", false, Id.REST_API),
                    link("authorizerCreate", false, Id.REST_API), link("modelCreate", false, Id.REST_API),
                    link("requestvalidatorCreate", false, Id.REST_API),
                    link("documentationpartCreate", false, Id.REST_API),
                    link("documentationversionCreate", false, Id.REST_API),
                    link("resourceCreate", false, Id.PARENT, Id.REST_API),
                    link("documentationpartImport", true, Extra.FAIL_ON_WARNINGS, Id.REST_API),
                    link("modelByName", true, Extra.FLATTEN, Id.REST_API),
                    link("stageByName", true, Id.REST_API), link("authorizerById", true, Id.REST_API),
                    link("resourceById", true, Id.REST_API), link("requestvalidatorById", true, Id.REST_API),
                    link("gatewayresponseByType", true, Id.REST_API), link("gatewayresponsePut", true, Id.REST_API),
                    link("documentationpartById", true, Id.REST_API),
                    link("documentationversionByVersion", true, Id.REST_API)),
            "CreateResource", List.of(
                    link("self", false, Id.REST_API, Id.RESOURCE),
                    link("resourceUpdate", false, Id.REST_API, Id.RESOURCE),
                    link("resourceDelete", false, Id.REST_API, Id.RESOURCE),
                    link("resourceCreateChild", false, Id.PARENT, Id.REST_API),
                    link("methodPut", true, Id.REST_API, Id.RESOURCE),
                    link("methodByHttpMethod", true, Id.REST_API, Id.RESOURCE)),
            "PutMethod", List.of(
                    link("self", false, Extra.NAMED, Id.REST_API, Id.RESOURCE, Id.HTTP_METHOD),
                    link("methodUpdate", false, Id.REST_API, Id.RESOURCE, Id.HTTP_METHOD),
                    link("methodDelete", false, Id.REST_API, Id.RESOURCE, Id.HTTP_METHOD),
                    link("integrationPut", false, Id.REST_API, Id.RESOURCE, Id.HTTP_METHOD),
                    link("methodresponsePut", true, Id.REST_API, Id.RESOURCE, Id.HTTP_METHOD)),
            "PutIntegration", List.of(
                    link("self", false, Id.REST_API, Id.RESOURCE, Id.HTTP_METHOD),
                    link("integrationUpdate", false, Id.REST_API, Id.RESOURCE, Id.HTTP_METHOD),
                    link("integrationDelete", false, Id.REST_API, Id.RESOURCE, Id.HTTP_METHOD),
                    link("integrationresponsePut", true, Id.REST_API, Id.RESOURCE, Id.HTTP_METHOD)),
            "CreateDeployment", List.of(
                    link("self", false, Id.REST_API, Id.DEPLOYMENT),
                    link("deploymentUpdate", false, Id.REST_API, Id.DEPLOYMENT),
                    link("deploymentDelete", false, Id.REST_API, Id.DEPLOYMENT),
                    link("deploymentStages", false, Extra.SKIP_POSITION, Id.REST_API, Id.DEPLOYMENT)),
            "CreateAuthorizer", List.of(
                    link("self", false, Id.REST_API, Id.AUTHORIZER),
                    link("authorizerUpdate", false, Id.REST_API, Id.AUTHORIZER),
                    link("authorizerDelete", false, Id.REST_API, Id.AUTHORIZER)));

    /** The member of each call's answer that names the resource it created, which its links name. */
    private static final Map<String, Id> CREATED = Map.of("CreateRestApi", Id.REST_API, "CreateResource", Id.RESOURCE,
            "CreateDeployment", Id.DEPLOYMENT, "CreateAuthorizer", Id.AUTHORIZER);

    /** {@code result} with the links the records of {@code operation} write beside it. */
    private ObjectNode withLinks(String operation, ObjectNode parameters, ObjectNode result) {
        List<Link> links = LINKS.get(operation);
        if (links == null || result == null) {
            return result;
        }
        Map<Id, String> ids = new EnumMap<>(Id.class);
        for (Id id : List.of(Id.REST_API, Id.RESOURCE, Id.HTTP_METHOD)) {
            String value = JsonNodes.asText(parameters.path(id.member), null);
            if (value != null) {
                ids.put(id, value);
            }
        }
        String created = JsonNodes.asText(result.path("id"), null);
        if (created != null) {
            ids.put(CREATED.getOrDefault(operation, Id.REST_API), created);
        }
        // A new API's first resource is its root; a new resource's first child is its own.
        String parent = "CreateRestApi".equals(operation) ? JsonNodes.asText(result.path("rootResourceId"), null)
                : created;
        if (parent != null) {
            ids.put(Id.PARENT, parent);
        }
        for (Link link : links) {
            ObjectNode node = result.putObject(link.name());
            for (Id id : link.ids()) {
                if (ids.containsKey(id)) {
                    node.put(id.member, ids.get(id));
                }
            }
            switch (link.extra()) {
                case FAIL_ON_WARNINGS -> node.put("failOnWarnings", false);
                case FLATTEN -> node.put("flatten", false);
                default -> {
                    // The others are written after template.
                }
            }
            node.put("template", link.template());
            switch (link.extra()) {
                case SKIP_POSITION -> node.putArray("templateSkipList").add("position");
                case NAMED -> node.put("name", ids.get(Id.HTTP_METHOD)).put("title", ids.get(Id.HTTP_METHOD));
                default -> {
                    // No other member.
                }
            }
        }
        return result;
    }

    /** A path's members as an SDK sends them, percent-encoded, as V2 records write them ({@code "%24default"}). */
    private static Map<String, String> encoded(Map<String, String> labels) {
        Map<String, String> encoded = new LinkedHashMap<>();
        labels.forEach((name, value) -> encoded.put(name, value == null ? null : percentEncoded(value)));
        return encoded;
    }

    /** {@code value} with every byte but RFC 3986's unreserved characters percent-encoded. */
    private static String percentEncoded(String value) {
        StringBuilder out = new StringBuilder();
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            char c = (char) (b & 0xff);
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.'
                    || c == '_' || c == '~') {
                out.append(c);
            } else {
                out.append('%').append(String.format("%02X", b & 0xff));
            }
        }
        return out.toString();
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

    /**
     * Whether a request is signed for API Gateway's API, whose routes another service's requests never take: a
     * call to an API itself is signed for {@code execute-api}, if at all.
     */
    private static boolean signedForApiGateway(String authorization) {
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
