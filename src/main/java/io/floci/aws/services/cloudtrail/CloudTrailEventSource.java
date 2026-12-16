package io.floci.aws.services.cloudtrail;

import io.floci.aws.core.common.AwsErrorResponse;
import io.floci.aws.core.common.CborErrorResponses;
import io.floci.aws.core.common.XmlParser;
import io.vertx.ext.web.RoutingContext;
import jakarta.ws.rs.core.Response;
import tools.jackson.databind.JsonNode;

import java.util.Map;

/**
 * A service whose API calls CloudTrail records as management events, asked for the record of a
 * call IAM enforcement refused before the service ran it, and of a data plane call when it records
 * those as data events. Each such service has one, so the enforcement filter records a refusal without
 * knowing which service's calls are recorded, or how.
 */
public interface CloudTrailEventSource {

    /** The credential scope of the service whose calls this records ({@code iam}, {@code sqs}). */
    String credentialScope();

    /**
     * The record of {@code operation}, which IAM enforcement refused with {@code refusal}, carrying the
     * message the refusal answers with; null for an operation CloudTrail does not record as a management
     * event.
     */
    CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                   RoutingContext routingContext, Response refusal);

    /**
     * As {@link #refused(String, String, String, RoutingContext, Response)}, for a service whose record of
     * a refusal keeps the request's members: {@code formParameters} are the Query request's form members,
     * first value of each.
     */
    default CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                           RoutingContext routingContext, Response refusal,
                                                           Map<String, String> formParameters) {
        return refused(operation, accessKeyId, region, routingContext, refusal);
    }

    /**
     * As {@link #refused(String, String, String, RoutingContext, Response, Map)}, for a service whose record
     * of a refusal names what the request names: {@code jsonBody} is a JSON or CBOR request's body, null
     * for a request that is neither or carries none.
     */
    default CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                           RoutingContext routingContext, Response refusal,
                                                           Map<String, String> formParameters, JsonNode jsonBody) {
        return refused(operation, accessKeyId, region, routingContext, refusal, formParameters);
    }

    /**
     * The data event of {@code operation}, which IAM enforcement refused with {@code refusal}, read from
     * {@code request}, the request's JSON body, and carrying the message the refusal answers with; null for an
     * operation CloudTrail does not record as a data event, and for a request without a JSON body.
     */
    default CloudTrailService.DataEventInput refusedDataEvent(String operation, String accessKeyId, String region,
                                                              RoutingContext routingContext, Response refusal,
                                                              JsonNode request) {
        return null;
    }

    /**
     * The errorCode a call IAM enforcement refused is recorded under, whatever code its service answers it
     * with: records of refused Lambda and CloudWatch calls since 2024 carry {@code "errorCode": "AccessDenied"},
     * as IAM's own refusals do.
     */
    String REFUSED = "AccessDenied";

    /**
     * The message {@code refusal} answers with: a JSON or CBOR error's {@code message} ({@code Message} in Lambda's),
     * or a Query or XML error's {@code Message}; null for one that carries neither.
     */
    default String refusalMessage(Response refusal) {
        if (refusal == null) {
            return null;
        }
        if (refusal.getEntity() instanceof AwsErrorResponse error) {
            return error.message();
        }
        if (refusal.getEntity() instanceof Map<?, ?> error && error.get("Message") instanceof String message) {
            return message;
        }
        if (refusal.getEntity() instanceof byte[] cbor) {
            return CborErrorResponses.messageOf(cbor);
        }
        return refusal.getEntity() instanceof String xml ? XmlParser.extractFirst(xml, "Message", null) : null;
    }
}
