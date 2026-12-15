package io.floci.aws.services.applicationautoscaling;

import io.floci.aws.core.common.AccountResolver;
import io.floci.aws.core.common.AwsErrorResponse;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.RequestSourceAddress;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.services.cloudtrail.CloudTrailEventCatalog;
import io.floci.aws.services.cloudtrail.CloudTrailEventSource;
import io.floci.aws.services.cloudtrail.CloudTrailService;
import io.floci.aws.services.cloudtrail.CloudTrailShapes;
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

import java.util.function.Supplier;

/**
 * Records Application Auto Scaling calls as CloudTrail management events: "Application Auto Scaling logs all
 * Application Auto Scaling control plane operations as management events"
 * (https://docs.aws.amazon.com/autoscaling/application/userguide/logging-using-cloudtrail.html). Which calls
 * are recorded, the ones Floci serves, and which are read-only, the Service Reference's access level, is the
 * vendored {@code aws/application-autoscaling-cloudtrail-events.json} ({@link CloudTrailEventCatalog}).
 *
 * <p>A call is recorded whether it succeeds, fails, or is refused by IAM enforcement, a trail or not, since
 * event history keeps every management event. The record follows the guide's DescribeScalableTargets example
 * and records of 2026: {@code eventSource} {@code autoscaling.amazonaws.com}, which Amazon EC2 Auto Scaling's
 * records carry too, {@code "additionalEventData": {"service": "application-autoscaling"}}, which tells them
 * apart, no {@code apiVersion}, no {@code resources}, and {@code requestParameters} and
 * {@code responseElements} the request's and result's members as botocore's model names and types them
 * ({@code "serviceNamespace"}, {@code "minCapacity": 2}, {@code "scalableTargetARN"}).
 * {@code responseElements} is null for a read-only call, for a call that answers nothing and for a failed
 * one. A failed call keeps its members and {@code additionalEventData}; a refused one is
 * {@code AccessDenied}, with {@code "requestParameters": null} and no {@code additionalEventData}, as a 2026
 * record of a refused RegisterScalableTarget writes it.
 */
@ApplicationScoped
public class ApplicationAutoScalingCloudTrailEvents implements CloudTrailEventSource {

    private static final Logger LOG = Logger.getLogger(ApplicationAutoScalingCloudTrailEvents.class);
    /** The name the service is signed, authorized and vendored under. */
    private static final String SERVICE = "application-autoscaling";
    /** The event source its records carry, Amazon EC2 Auto Scaling's. */
    private static final String EVENT_SOURCE = ServicePrincipals.of("autoscaling");

    private final CloudTrailService cloudTrail;
    private final AccountResolver accounts;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public ApplicationAutoScalingCloudTrailEvents(CloudTrailService cloudTrail, AccountResolver accounts,
                                                  CurrentVertxRequest currentRequest, ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.accounts = accounts;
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
                    result = shapes.result(action, mapper.valueToTree(response.getEntity()));
                }
            }
            ObjectNode additional = mapper.createObjectNode().put("service", SERVICE);
            cloudTrail.emitManagementEvent(event(action, shapes.requestParameters(action, request),
                    accounts.extractAccessKeyId(authorization), region, currentRequest.getCurrent(), result,
                    errorCode, errorMessage, additional));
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
     * The record of a call IAM enforcement refused with {@code refusal} before Application Auto Scaling ran it,
     * with {@code "requestParameters": null}, no {@code additionalEventData} and the message the refusal
     * answered with; null for a call that is not a management event.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        if (!CloudTrailEventCatalog.of(SERVICE).isManagementEvent(operation)) {
            return null;
        }
        return event(operation, null, accessKeyId, region, routingContext, null, REFUSED, refusalMessage(refusal),
                null);
    }

    private static CloudTrailService.ManagementEventInput event(String action, ObjectNode requestParameters,
                                                                String accessKeyId, String region,
                                                                RoutingContext context, ObjectNode result,
                                                                String errorCode, String errorMessage,
                                                                ObjectNode additional) {
        HttpServerRequest request = context == null ? null : context.request();
        String sourceIp = request == null ? null : RequestSourceAddress.of(request);
        String userAgent = request == null ? null : request.getHeader("User-Agent");
        return new CloudTrailService.ManagementEventInput(EVENT_SOURCE, action, region, accessKeyId,
                requestParameters, result, CloudTrailEventCatalog.of(SERVICE).isReadOnly(action), sourceIp,
                userAgent, null, errorCode, errorMessage, false, null, additional, null);
    }
}
