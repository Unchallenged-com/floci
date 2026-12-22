package io.floci.aws.services.eventbridgev2;

import io.floci.aws.core.common.AccountResolver;
import io.floci.aws.core.common.AwsErrorResponse;
import io.floci.aws.core.common.AwsException;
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
import tools.jackson.databind.node.ObjectNode;

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Records EventBridge V2 calls as CloudTrail management events: "CloudTrail records Custom Event Bus API calls with
 * the event source {@code eventsv2.amazonaws.com}. {@code PutEvents} and {@code PutRawEvents} publish events to a
 * bus. Every other Custom Event Bus API operation is a management event"
 * (https://docs.aws.amazon.com/eventbridge/latest/userguide/logging-using-cloudtrail.html). Which those are, and
 * which are read-only, is the vendored {@code aws/eventsv2-cloudtrail-events.json} ({@link CloudTrailEventCatalog}):
 * every other operation of botocore's model, and AWS's Service Reference's access level for the {@code events}
 * action of the same name.
 *
 * <p>The record follows the page's {@code PutResourcePolicy} example: {@code requestParameters} and
 * {@code responseElements} the request's and the result's members as botocore's model names and types them
 * ({@code "resourceArn"}, {@code "policyName"}), and no {@code apiVersion}. A timestamp is written in ISO 8601 to
 * the second, as eventVersion 1.11 records of EventBridge's own calls write one, and a member the model marks
 * sensitive, such as a subscriber's target parameters or a webhook's secret, is left out. {@code responseElements}
 * is null for a read-only call, for a call that answers nothing and for a failed one. A call IAM enforcement refuses
 * is recorded as {@code AccessDenied}, with {@code "requestParameters": null}, as EventBridge records one.
 *
 * <p>EventBridge V2 signs with EventBridge's {@code events} scope, so both recorders are asked about a refused
 * request; this one records only a request to the Custom Event Bus API's own path.
 */
@ApplicationScoped
public class EventBridgeV2CloudTrailEvents implements ManagementEventSource {

    private static final Logger LOG = Logger.getLogger(EventBridgeV2CloudTrailEvents.class);
    /** The vendored files' name, and the event source's: {@code eventsv2.amazonaws.com}. */
    private static final String SERVICE = "eventsv2";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    /** The scope EventBridge V2 signs with, which is EventBridge's: botocore's {@code signingName}. */
    private static final String CREDENTIAL_SCOPE = "events";
    /** The RPC v2 path of an EventBridge V2 call, {@code /service/AWSEventsV2/operation/<Operation>}. */
    private static final Pattern OPERATION_PATH = Pattern.compile("(?:.*/)?service/AWSEventsV2/operation/([^/]+)/?$");
    private static final CloudTrailShapes.JsonStyle STYLE = new CloudTrailShapes.JsonStyle(false,
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC));

    private final CloudTrailService cloudTrail;
    private final AccountResolver accounts;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public EventBridgeV2CloudTrailEvents(CloudTrailService cloudTrail, AccountResolver accounts,
                                         CurrentVertxRequest currentRequest, ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.accounts = accounts;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
    }

    /** Runs {@code call}, the call {@code operation} signed with {@code authorization}, and records it. */
    public Response recorded(String operation, JsonNode request, String region, String authorization,
                             Supplier<Response> call) {
        Response response;
        try {
            response = call.get();
        } catch (AwsException e) {
            record(operation, request, region, authorization, null, e);
            throw e;
        }
        record(operation, request, region, authorization, response, null);
        return response;
    }

    private void record(String operation, JsonNode request, String region, String authorization, Response response,
                        AwsException error) {
        CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
        if (!catalog.isManagementEvent(operation)) {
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
                        && !catalog.isReadOnly(operation)) {
                    result = shapes.result(operation, mapper.valueToTree(response.getEntity()), STYLE);
                }
            }
            cloudTrail.emitManagementEvent(event(operation, shapes.requestParameters(operation, request, STYLE),
                    accounts.extractAccessKeyId(authorization), region, currentRequest.getCurrent(), result,
                    errorCode, errorMessage));
        } catch (RuntimeException e) {
            // The call is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail call {0}", operation);
        }
    }

    @Override
    public String credentialScope() {
        return CREDENTIAL_SCOPE;
    }

    /**
     * The record of a Custom Event Bus API call IAM enforcement refused with {@code refusal}; null for a request to
     * another API that signs as {@code events}, and for a call that is not a management event. The operation is the
     * one the request's path names: an RPC v2 request carries no {@code X-Amz-Target}.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        String named = pathOperation(routingContext);
        if (named == null || !CloudTrailEventCatalog.of(SERVICE).isManagementEvent(named)) {
            return null;
        }
        return event(named, null, accessKeyId, region, routingContext, null, REFUSED, refusalMessage(refusal));
    }

    /**
     * Whether {@code context} is a call to the Custom Event Bus API, named by its RPC v2 path: it signs as
     * {@code events}, as EventBridge's calls do, and is recorded here only.
     */
    public static boolean isCustomEventBusCall(RoutingContext context) {
        return pathOperation(context) != null;
    }

    private static String pathOperation(RoutingContext context) {
        if (context == null || context.request() == null || context.request().path() == null) {
            return null;
        }
        Matcher matcher = OPERATION_PATH.matcher(context.request().path());
        return matcher.matches() ? matcher.group(1) : null;
    }

    private static CloudTrailService.ManagementEventInput event(String operation, ObjectNode requestParameters,
                                                                String accessKeyId, String region,
                                                                RoutingContext context, ObjectNode result,
                                                                String errorCode, String errorMessage) {
        HttpServerRequest request = context == null ? null : context.request();
        String sourceIp = request == null ? null : RequestSourceAddress.of(request);
        String userAgent = request == null ? null : request.getHeader("User-Agent");
        return new CloudTrailService.ManagementEventInput(EVENT_SOURCE, operation, region, accessKeyId,
                requestParameters, result, CloudTrailEventCatalog.of(SERVICE).isReadOnly(operation), sourceIp,
                userAgent, null, errorCode, errorMessage);
    }
}
