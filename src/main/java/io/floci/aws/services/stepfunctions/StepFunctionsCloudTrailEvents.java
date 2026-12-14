package io.floci.aws.services.stepfunctions;

import io.floci.aws.core.common.AwsErrorResponse;
import io.floci.aws.core.common.AwsException;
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
import tools.jackson.databind.node.ObjectNode;

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.function.Supplier;

/**
 * Records AWS Step Functions calls as CloudTrail management events, as the Step Functions guide lists them
 * under "Management events in CloudTrail"
 * (https://docs.aws.amazon.com/step-functions/latest/dg/procedure-cloud-trail.html). Which calls are recorded,
 * and which are read-only, is the vendored {@code aws/states-cloudtrail-events.json}
 * ({@link CloudTrailEventCatalog}): the guide's calls Floci serves, and AWS's Service Reference's access
 * level. StartSyncExecution and GetActivityTask, data events in that guide, are not recorded.
 *
 * <p>A call is recorded whether it succeeds, fails, or is refused by IAM enforcement, a trail or not, since
 * event history keeps every management event. The record follows the guide's CreateStateMachine example and
 * records of 2026: {@code eventSource} {@code states.amazonaws.com}, no {@code apiVersion}, no
 * {@code resources}, and {@code requestParameters} and {@code responseElements} the request's and the
 * result's members as botocore's model names and types them, a member the model marks sensitive written
 * {@code "HIDDEN_DUE_TO_SECURITY_REASONS"} (a state machine's {@code "definition"}, an execution's
 * {@code "input"}, a stop's {@code "error"} and {@code "cause"}), and a timestamp to the second
 * ({@code "creationDate": "2026-09-23T22:14:57Z"}). {@code responseElements} is null for a read-only call, as
 * "For readOnly APIs, this field is null"
 * (https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html),
 * for a call that answers nothing and for a failed one. A failed call keeps its members under the error's
 * name ({@code StateMachineDoesNotExist}); a refused one is {@code AccessDenied} with
 * {@code "requestParameters": null}.
 */
@ApplicationScoped
public class StepFunctionsCloudTrailEvents implements CloudTrailEventSource {

    private static final Logger LOG = Logger.getLogger(StepFunctionsCloudTrailEvents.class);
    private static final String SERVICE = "states";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    /**
     * How a Step Functions record writes a call's members: a sensitive one hidden, and a timestamp in
     * ISO 8601 to the second, as records of 2026 write a state machine's {@code "creationDate"}.
     */
    private static final CloudTrailShapes.JsonStyle STYLE = new CloudTrailShapes.JsonStyle(false,
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC),
            CloudTrailShapes.HIDDEN);

    private final CloudTrailService cloudTrail;
    private final RequestContext requestContext;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public StepFunctionsCloudTrailEvents(CloudTrailService cloudTrail, RequestContext requestContext,
                                         CurrentVertxRequest currentRequest, ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.requestContext = requestContext;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
    }

    /** Runs {@code call}, the call {@code action} a client made, and records it. */
    public Response recorded(String action, JsonNode request, String region, Supplier<Response> call) {
        Response response;
        try {
            response = call.get();
        } catch (AwsException e) {
            record(action, request, region, null, e);
            throw e;
        }
        record(action, request, region, response, null);
        return response;
    }

    private void record(String action, JsonNode request, String region, Response response, AwsException error) {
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
                    requestContext.getAccessKeyId(), region, currentRequest.getCurrent(), result, errorCode,
                    errorMessage));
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
     * The record of a call IAM enforcement refused with {@code refusal} before Step Functions ran it, with
     * {@code "requestParameters": null} and the message the refusal answered with; null for a call that is
     * not a management event.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        if (!CloudTrailEventCatalog.of(SERVICE).isManagementEvent(operation)) {
            return null;
        }
        return event(operation, null, accessKeyId, region, routingContext, null, REFUSED, refusalMessage(refusal));
    }

    private static CloudTrailService.ManagementEventInput event(String action, ObjectNode requestParameters,
                                                                String accessKeyId, String region,
                                                                RoutingContext context, ObjectNode result,
                                                                String errorCode, String errorMessage) {
        HttpServerRequest request = context == null ? null : context.request();
        String sourceIp = request == null ? null : RequestSourceAddress.of(request);
        String userAgent = request == null ? null : request.getHeader("User-Agent");
        return new CloudTrailService.ManagementEventInput(EVENT_SOURCE, action, region, accessKeyId,
                requestParameters, result, CloudTrailEventCatalog.of(SERVICE).isReadOnly(action), sourceIp,
                userAgent, null, errorCode, errorMessage, false, null, null, null);
    }
}
