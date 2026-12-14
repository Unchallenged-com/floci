package io.floci.aws.services.cloudformation;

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
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

import java.util.function.Supplier;

/**
 * Records CloudFormation's API calls as CloudTrail management events: "All CloudFormation actions are logged by
 * CloudTrail and are documented in the AWS CloudFormation API Reference"
 * (https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-api-logging-cloudtrail.html). Which calls, and
 * which are read-only, is the vendored {@code aws/cloudformation-cloudtrail-events.json}
 * ({@link CloudTrailEventCatalog}).
 *
 * <p>A call is recorded under its own name, as the caller's call, whether it succeeds, fails or is refused, as the
 * guide's examples and a {@code CreateStack} and a {@code CreateStackSet} record of 2024 write it:
 * <ul>
 *   <li>{@code eventSource} {@code cloudformation.amazonaws.com}, and {@code requestParameters} the request's members
 *   named with a lower first letter and typed as botocore's CloudFormation model types them
 *   ({@code "stackName"}, {@code "disableRollback": true}, {@code "tags": [{"key", "value"}]}).</li>
 *   <li>"Only the input parameter key names are logged. Parameter values aren't logged": each of
 *   {@code parameters} and {@code parameterOverrides} keeps its {@code parameterKey} alone.</li>
 *   <li>The template body is not written: the 2024 records carry neither {@code templateBody} nor
 *   {@code templateURL}, although either is required, while the guide's examples write a {@code templateURL}.</li>
 *   <li>{@code responseElements} the answer in the same form ({@code "stackId"} for {@code CreateStack} and
 *   {@code UpdateStack}, {@code "stackSetId"} for {@code CreateStackSet}); null for a read-only call, for a call
 *   that answers nothing ({@code DeleteStack}) and for a failed one.</li>
 *   <li>A failed call keeps its members, under the code it answered; one IAM enforcement refuses is recorded as
 *   {@code AccessDenied} with {@code "requestParameters": null}.</li>
 * </ul>
 */
@ApplicationScoped
public class CloudFormationCloudTrailEvents implements ManagementEventSource {

    private static final Logger LOG = Logger.getLogger(CloudFormationCloudTrailEvents.class);
    /** The IAM service prefix, which names the events and shapes files and CloudFormation's credential scope. */
    private static final String SERVICE = "cloudformation";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    /** The code Floci answers a call it does not serve with, which AWS never answers a modeled call with. */
    private static final String UNSERVED = "UnknownAction";
    /** The request members that carry a template's parameters, whose values a record leaves out. */
    private static final String[] PARAMETER_LISTS = {"parameters", "parameterOverrides"};

    private final CloudTrailService cloudTrail;
    private final AccountResolver accounts;
    private final CurrentVertxRequest currentRequest;

    @Inject
    public CloudFormationCloudTrailEvents(CloudTrailService cloudTrail, AccountResolver accounts,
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

    /**
     * The record of a call IAM enforcement refused with {@code refusal} before CloudFormation ran it, with
     * {@code "requestParameters": null} and the code and message the refusal answered with; null for a call
     * that is not a management event.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        if (!CloudTrailEventCatalog.of(SERVICE).isManagementEvent(operation)) {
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
            CloudTrailShapes shapes = CloudTrailShapes.of(SERVICE);
            ObjectNode answered = errorCode == null && xml != null && !catalog.isReadOnly(action)
                    ? shapes.result(action, xml) : null;
            cloudTrail.emitManagementEvent(event(action, withoutTemplate(shapes.requestParameters(action, params)),
                    answered, accounts.extractAccessKeyId(authorization), region, currentRequest.getCurrent(),
                    shapes.recordedErrorCode(errorCode), errorMessage));
        } catch (RuntimeException e) {
            // The call is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail call {0}", action);
        }
    }

    /** {@code requestParameters} without the template body and without the values of its parameters. */
    private static ObjectNode withoutTemplate(ObjectNode requestParameters) {
        if (requestParameters == null) {
            return null;
        }
        requestParameters.remove("templateBody");
        for (String list : PARAMETER_LISTS) {
            for (JsonNode parameter : requestParameters.path(list)) {
                if (parameter instanceof ObjectNode object) {
                    object.remove("parameterValue");
                }
            }
        }
        return requestParameters.isEmpty() ? null : requestParameters;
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
                null, errorCode, errorMessage);
    }
}
