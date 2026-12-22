package io.floci.aws.services.cloudtrail;

import io.floci.aws.core.common.AccountResolver;
import io.floci.aws.core.common.AwsErrorResponse;
import io.floci.aws.core.common.IamConditionContextResolver;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.common.RequestSourceAddress;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.services.iam.IamActionRegistry;
import io.quarkus.vertx.http.runtime.CurrentVertxRequest;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MultivaluedMap;
import org.jboss.logging.Logger;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.function.Consumer;

/**
 * Records a REST-JSON service's calls as CloudTrail management events, for the request and response filters the
 * service puts around its controller. A REST-JSON call is told by the route of botocore's model of its service it
 * matches, as IAM enforcement tells it, and carries its members in its path, its query and its body: this reads
 * them, the answer, the caller's address and user agent, and writes the record, so that a service's filters keep
 * only what its own records add.
 *
 * <p>A record is written as the vendored {@code aws/<service>-cloudtrail-events.json} and
 * {@code aws/<service>-cloudtrail-shapes.json} say ({@link CloudTrailEventCatalog}, {@link CloudTrailShapes}):
 * under the call's event name, from the service's principal, {@code requestParameters} being the call's members
 * as sent, {@code responseElements} its answer for a call that is not read-only and did not fail, and a failed
 * call recorded under its error's type and message.
 */
@ApplicationScoped
public class RestJsonCallRecorder {

    private static final Logger LOG = Logger.getLogger(RestJsonCallRecorder.class);
    /** The routing context entry, one per service, that holds the call a request makes until it is recorded. */
    private static final String CALL = RestJsonCallRecorder.class.getName() + ".call.";

    private final CloudTrailService cloudTrail;
    private final AccountResolver accounts;
    private final RegionResolver regions;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public RestJsonCallRecorder(CloudTrailService cloudTrail, AccountResolver accounts, RegionResolver regions,
                                CurrentVertxRequest currentRequest, ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.accounts = accounts;
        this.regions = regions;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
    }

    /** A call a trail records, as its request carried it. */
    public record Call(String service, String operation, Map<String, String> labels,
                       MultivaluedMap<String, String> query, JsonNode body) {

        /**
         * The members the call carries, named as its JSON names them and typed as botocore's model of its service
         * types them, without the members the model marks sensitive; null for a call that carries none.
         */
        public ObjectNode requestParameters() {
            return CloudTrailShapes.of(service).requestParameters(operation, labels, query, body,
                    CloudTrailShapes.JsonStyle.AS_SENT);
        }
    }

    /**
     * A record about to be written, which a service completes with what its own records add: its
     * {@code requestParameters} and {@code responseElements} as {@link RestJsonCallRecorder} reads them, and no
     * {@code additionalEventData}.
     */
    public static final class Draft {

        private final Call call;
        private final JsonNode answer;
        private final String errorCode;
        private ObjectNode requestParameters;
        private ObjectNode responseElements;
        private ObjectNode additionalEventData;

        private Draft(Call call, JsonNode answer, String errorCode, ObjectNode requestParameters,
                      ObjectNode responseElements) {
            this.call = call;
            this.answer = answer;
            this.errorCode = errorCode;
            this.requestParameters = requestParameters;
            this.responseElements = responseElements;
        }

        public Call call() {
            return call;
        }

        /** The JSON the call was answered with; null when it answered nothing. */
        public JsonNode answer() {
            return answer;
        }

        /** The type of the error the call failed with; null for a call that did not fail. */
        public String errorCode() {
            return errorCode;
        }

        public ObjectNode requestParameters() {
            return requestParameters;
        }

        public void requestParameters(ObjectNode requestParameters) {
            this.requestParameters = requestParameters;
        }

        public ObjectNode responseElements() {
            return responseElements;
        }

        public void responseElements(ObjectNode responseElements) {
            this.responseElements = responseElements;
        }

        public void additionalEventData(ObjectNode additionalEventData) {
            this.additionalEventData = additionalEventData;
        }
    }

    /**
     * Notes the management call {@code request} makes to {@code service}, with its members, for
     * {@link #record}. A request not signed for {@code service}, whose routes another service's requests may
     * take, and a call that is not a management event are not noted.
     */
    public void note(String service, ContainerRequestContext request) {
        if (!signedFor(service, request.getHeaderString(HttpHeaders.AUTHORIZATION))) {
            return;
        }
        RoutingContext context = currentRequest.getCurrent();
        if (context == null) {
            return;
        }
        try {
            String operation = IamActionRegistry.routedOperation(service, request);
            if (!CloudTrailEventCatalog.of(service).isManagementEvent(operation)) {
                return;
            }
            byte[] body = IamConditionContextResolver.bufferEntity(request);
            context.put(CALL + service, new Call(service, operation, IamActionRegistry.pathLabels(service, request),
                    request.getUriInfo().getQueryParameters(), json(body)));
        } catch (RuntimeException e) {
            // The call is served either way; a record that could not be prepared is logged, not raised.
            LOG.warnv(e, "Failed to read the {0} call for CloudTrail", service);
        }
    }

    /**
     * Takes the call {@link #note} noted for {@code service} on the request of {@code context}; null when there is
     * none.
     */
    public Call noted(String service, RoutingContext context) {
        return context != null && context.remove(CALL + service) instanceof Call call ? call : null;
    }

    /**
     * Records the call {@link #note} noted for {@code service}, as {@code response} answered it, its
     * {@code responseElements} written in {@code resultStyle}, once {@code completion} has added what the
     * service's records add. A record that could not be written is logged, not raised: the call is answered
     * either way.
     */
    public void record(String service, ContainerRequestContext request, ContainerResponseContext response,
                       CloudTrailShapes.JsonStyle resultStyle, Consumer<Draft> completion) {
        RoutingContext context = currentRequest.getCurrent();
        Call call = noted(service, context);
        if (call == null) {
            return;
        }
        try {
            CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(service);
            String operation = call.operation();
            boolean readOnly = catalog.isReadOnly(operation);
            JsonNode answer = answer(response.getEntity());
            String errorCode = null;
            String errorMessage = null;
            if (response.getStatus() >= 400) {
                errorCode = answer == null ? null : JsonNodes.asText(answer.path("__type"), null);
                errorMessage = answer == null ? null : JsonNodes.asText(answer.path("message"), null);
            }
            ObjectNode result = errorCode == null && !readOnly
                    ? CloudTrailShapes.of(service).result(operation, answer, resultStyle) : null;
            Draft draft = new Draft(call, answer, errorCode, call.requestParameters(), result);
            completion.accept(draft);
            String authorization = request.getHeaderString(HttpHeaders.AUTHORIZATION);
            cloudTrail.emitManagementEvent(new CloudTrailService.ManagementEventInput(ServicePrincipals.of(service),
                    catalog.eventName(operation), regions.resolveRegionFromAuth(authorization),
                    accounts.extractAccessKeyId(authorization), draft.requestParameters, draft.responseElements,
                    readOnly, sourceIp(context), userAgent(context), null, errorCode, errorMessage, false, null,
                    draft.additionalEventData, null));
        } catch (RuntimeException e) {
            LOG.warnv(e, "Failed to record CloudTrail call {0}", call.operation());
        }
    }

    /**
     * The record of {@code operation}, a call to {@code service} that IAM enforcement refused before the service
     * ran it, recorded as {@link ManagementEventSource#REFUSED} with {@code requestParameters},
     * {@code responseElements} and {@code errorMessage} as the service's records of a refusal write them; null for
     * a call that is not a management event.
     */
    public CloudTrailService.ManagementEventInput refused(String service, String operation, String accessKeyId,
                                                          String region, RoutingContext context,
                                                          ObjectNode requestParameters, ObjectNode responseElements,
                                                          String errorMessage) {
        CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(service);
        if (!catalog.isManagementEvent(operation)) {
            return null;
        }
        return new CloudTrailService.ManagementEventInput(ServicePrincipals.of(service),
                catalog.eventName(operation), region, accessKeyId, requestParameters, responseElements,
                catalog.isReadOnly(operation), sourceIp(context), userAgent(context), null,
                ManagementEventSource.REFUSED, errorMessage);
    }

    /** The JSON a controller answered with, whatever form its entity takes; null when it answered nothing. */
    private JsonNode answer(Object entity) {
        if (entity == null) {
            return null;
        }
        if (entity instanceof JsonNode node) {
            return node;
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

    private static boolean signedFor(String service, String authorization) {
        return authorization != null && authorization.contains("/" + service + "/aws4_request");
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
