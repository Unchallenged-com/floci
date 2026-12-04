package io.floci.aws.services.configservice;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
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

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.concurrent.Callable;

/**
 * Records AWS Config calls as CloudTrail management events: "All AWS Config operations are logged by
 * CloudTrail" (https://docs.aws.amazon.com/config/latest/developerguide/log-api-calls.html). Which calls
 * Floci serves, and which of them are read-only, is the vendored {@code aws/config-cloudtrail-events.json}
 * ({@link CloudTrailEventCatalog}), the access levels AWS's Service Reference gives them.
 *
 * <p>A call is recorded whether it succeeds, fails, or is refused by IAM enforcement, a trail or not,
 * since event history keeps every management event. The record follows that page's examples and a
 * {@code StopConfigurationRecorder} record of 2024: {@code eventSource} {@code config.amazonaws.com},
 * no {@code apiVersion}, and {@code requestParameters} and {@code responseElements} the request's and the
 * result's members as botocore's model names and types them ({@code "configurationRecorderName"},
 * {@code "deliveryChannel": {"s3BucketName": ...}}, {@code "configurationRecorder": {"roleARN": ...}}).
 * A timestamp is written as the page's {@code GetResourceConfigHistory} example writes its
 * {@code laterTime} ({@code "Dec 11, 2014 12:58:42 AM"}). {@code requestParameters} is null for a call
 * that sends nothing, as the {@code DescribeConfigurationRecorderStatus} example shows, and
 * {@code responseElements} null for a read-only call, for a call that answers nothing
 * ({@code PutConfigurationRecorder}, {@code StopConfigurationRecorder}) and for a failed one. A call IAM
 * enforcement refuses is recorded as {@code AccessDenied} with {@code "requestParameters": null} and the
 * message the refusal answers with.
 */
@ApplicationScoped
public class ConfigCloudTrailEvents implements ManagementEventSource {

    private static final Logger LOG = Logger.getLogger(ConfigCloudTrailEvents.class);
    private static final String SERVICE = "config";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    private static final CloudTrailShapes.JsonStyle STYLE = new CloudTrailShapes.JsonStyle(false,
            DateTimeFormatter.ofPattern("MMM d, yyyy h:mm:ss a", Locale.US).withZone(ZoneOffset.UTC));

    private final CloudTrailService cloudTrail;
    private final AccountResolver accounts;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public ConfigCloudTrailEvents(CloudTrailService cloudTrail, AccountResolver accounts,
                                  CurrentVertxRequest currentRequest, ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.accounts = accounts;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
    }

    /** Runs {@code call}, the call {@code action} signed with {@code authorization}, and records it. */
    public Response recorded(String action, JsonNode request, String region, String authorization,
                             Callable<Response> call) throws Exception {
        Response response;
        try {
            response = call.call();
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
                } else if (response.getStatus() < 400 && response.getEntity() != null && !catalog.isReadOnly(action)) {
                    result = shapes.result(action, mapper.valueToTree(response.getEntity()), STYLE);
                }
            }
            cloudTrail.emitManagementEvent(event(action, shapes.requestParameters(action, request, STYLE),
                    accounts.extractAccessKeyId(authorization), region, currentRequest.getCurrent(), result,
                    errorCode, errorMessage));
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
     * The record of a call IAM enforcement refused with {@code refusal} before AWS Config ran it, with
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
