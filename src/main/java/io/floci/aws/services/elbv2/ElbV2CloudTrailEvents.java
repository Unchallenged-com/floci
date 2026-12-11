package io.floci.aws.services.elbv2;

import com.fasterxml.jackson.databind.node.ObjectNode;
import io.floci.aws.core.common.AccountResolver;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.RequestSourceAddress;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.core.common.XmlParser;
import io.floci.aws.services.cloudtrail.CloudTrailEventCatalog;
import io.floci.aws.services.cloudtrail.CloudTrailService;
import io.floci.aws.services.cloudtrail.CloudTrailShapes;
import io.floci.aws.services.cloudtrail.ManagementEventSource;
import io.quarkus.vertx.http.runtime.CurrentVertxRequest;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Records the calls of the Elastic Load Balancing API version 2015-12-01 (Application, Network and Gateway Load
 * Balancers) as CloudTrail management events: "Elastic Load Balancing logs control plane operations as management
 * events" (https://docs.aws.amazon.com/elasticloadbalancing/latest/userguide/cloudtrail-logs.html), the operations
 * of that API reference. Which calls, and which are read-only, is the vendored
 * {@code aws/elasticloadbalancing-cloudtrail-events.json} ({@link CloudTrailEventCatalog}).
 *
 * <p>A call is recorded under its own name, whether it succeeds, fails or is refused, as records of
 * {@code CreateLoadBalancer}, {@code CreateTargetGroup}, {@code CreateRule}, {@code ModifyTargetGroupAttributes},
 * {@code RegisterTargets} and {@code DescribeLoadBalancers} since 2024 write it:
 * <ul>
 *   <li>{@code eventSource} {@code elasticloadbalancing.amazonaws.com}, {@code "apiVersion": "2015-12-01"}, and
 *   {@code requestParameters} the request's members named with a lower first letter and typed as botocore's
 *   {@code elbv2} model types them, a list as a JSON array ({@code "subnets": [...]}, {@code "priority": 20}).</li>
 *   <li>{@code responseElements} the answer in the same form ({@code "loadBalancers": [{"dNSName", ...}]}), a
 *   timestamp to the second ({@code "createdTime": "2026-09-27T03:08:49Z"}) and an empty string as {@code ""};
 *   null for a read-only call, a call that answers nothing and a failed one.</li>
 *   <li>A failed call keeps its members, under the name of the error shape the model gives the code it answered
 *   ({@code LoadBalancerNotFound} as {@code LoadBalancerNotFoundException}), and {@code ValidationError}, which
 *   the model does not declare, as {@code ValidationException}; a call IAM enforcement refuses is recorded as
 *   {@code AccessDenied} with {@code "requestParameters": null}.</li>
 *   <li>No record carries {@code resources}.</li>
 * </ul>
 * A call Floci does not serve is not recorded, since its {@code UnsupportedOperation} answer is Floci's own.
 */
@ApplicationScoped
public class ElbV2CloudTrailEvents implements ManagementEventSource {

    /** The API version a record names, which the requests of this API declare. */
    private static final String API_VERSION = "2015-12-01";

    private static final Logger LOG = Logger.getLogger(ElbV2CloudTrailEvents.class);
    /** The IAM service prefix, which names the events file and the credential scope both ELB APIs sign with. */
    private static final String SERVICE = "elasticloadbalancing";
    /** The botocore model this API's shapes are vendored from. */
    private static final String MODEL = "elbv2";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    /** The API version of Classic Load Balancers, which share the credential scope and are not recorded here. */
    private static final String CLASSIC_API_VERSION = "2012-06-01";
    /** The code Floci answers a call it does not serve with, which AWS never answers a modeled call with. */
    private static final String UNSERVED = "UnsupportedOperation";
    /** The code ELB answers a request that fails validation with, which records name ValidationException. */
    private static final String VALIDATION_ERROR = "ValidationError";
    private static final String VALIDATION_EXCEPTION = "ValidationException";
    private static final CloudTrailShapes.QueryStyle STYLE = new CloudTrailShapes.QueryStyle(null, false,
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ssX").withZone(ZoneOffset.UTC), true);

    private final CloudTrailService cloudTrail;
    private final AccountResolver accounts;
    private final CurrentVertxRequest currentRequest;

    @Inject
    public ElbV2CloudTrailEvents(CloudTrailService cloudTrail, AccountResolver accounts,
                                 CurrentVertxRequest currentRequest) {
        this.cloudTrail = cloudTrail;
        this.accounts = accounts;
        this.currentRequest = currentRequest;
    }

    /**
     * Runs {@code call}, the Query call {@code action} carrying {@code params} signed with {@code authorization},
     * and records it.
     */
    public Response recorded(String action, MultivaluedMap<String, String> params, String region,
                             String authorization, Supplier<Response> call) {
        Response response;
        try {
            response = call.get();
        } catch (AwsException e) {
            record(action, params, null, region, authorization, e.getErrorCode(), e.getMessage());
            throw e;
        }
        String xml = response.getEntity() instanceof String text ? text : null;
        if (response.getStatus() >= 400) {
            XmlParser.XmlElement error = xml == null ? null : XmlParser.extractElementTree(xml, "Error");
            record(action, params, null, region, authorization,
                    error == null || error.child("Code") == null ? null : error.child("Code").text(),
                    error == null || error.child("Message") == null ? null : error.child("Message").text());
        } else {
            record(action, params, xml, region, authorization, null, null);
        }
        return response;
    }

    @Override
    public String credentialScope() {
        return SERVICE;
    }

    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        return refused(operation, accessKeyId, region, routingContext, refusal, Map.of());
    }

    /**
     * The record of a call IAM enforcement refused with {@code refusal} before it ran, with
     * {@code "requestParameters": null} and the code and message the refusal answered with; null for a call that
     * is not a management event, and for a call of the Classic Load Balancer API, which declares its own version.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal,
                                                          Map<String, String> formParameters) {
        if (!CloudTrailEventCatalog.of(SERVICE).isManagementEvent(operation)
                || formParameters != null && CLASSIC_API_VERSION.equals(formParameters.get("Version"))) {
            return null;
        }
        return event(operation, null, null, accessKeyId, region, routingContext, REFUSED, refusalMessage(refusal));
    }

    private void record(String action, MultivaluedMap<String, String> params, String xml, String region,
                        String authorization, String errorCode, String errorMessage) {
        CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
        if (!catalog.isManagementEvent(action) || UNSERVED.equals(errorCode)) {
            return;
        }
        try {
            CloudTrailShapes shapes = CloudTrailShapes.of(MODEL);
            ObjectNode answered = errorCode == null && xml != null && !catalog.isReadOnly(action)
                    ? shapes.result(action, xml, STYLE) : null;
            String recordedCode = VALIDATION_ERROR.equals(errorCode)
                    ? VALIDATION_EXCEPTION : shapes.recordedErrorCode(errorCode);
            cloudTrail.emitManagementEvent(event(action, shapes.requestParameters(action, params, STYLE), answered,
                    accounts.extractAccessKeyId(authorization), region, currentRequest.getCurrent(), recordedCode,
                    errorMessage));
        } catch (RuntimeException e) {
            // The call is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail call {0}", action);
        }
    }

    private static CloudTrailService.ManagementEventInput event(String action, ObjectNode requestParameters,
                                                                ObjectNode result, String accessKeyId, String region,
                                                                RoutingContext context, String errorCode,
                                                                String errorMessage) {
        HttpServerRequest request = context == null ? null : context.request();
        String sourceIp = request == null ? null : RequestSourceAddress.of(request);
        String userAgent = request == null ? null : request.getHeader("User-Agent");
        return new CloudTrailService.ManagementEventInput(EVENT_SOURCE, action, region, accessKeyId,
                requestParameters, result, CloudTrailEventCatalog.of(SERVICE).isReadOnly(action), sourceIp, userAgent,
                null, errorCode, errorMessage, false, null, null, null, API_VERSION);
    }
}
