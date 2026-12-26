package io.floci.aws.core.common;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.floci.aws.services.eventbridgev2.EventBridgeV2Handler;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.core.Response;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * The one shape a CBOR error takes: a CBOR-encoded {@link AwsErrorResponse}, the
 * {@code smithy-protocol} header, and the query-error header AWS sends alongside it. Shared so the
 * rpcv2 controller and {@link IamEnforcementFilter} cannot drift into answering the same failure
 * two different ways, which is how a CBOR client ends up unable to decode a rejection.
 * The message is written under the member the service's model names ({@link JsonErrorMessageMembers}).
 * EventBridge V2 sends no query-error header, and writes its modeled errors with their full shape id.
 */
public final class CborErrorResponses {

    public static final String AWS_CBOR_1_1_MEDIA_TYPE = "application/x-amz-cbor-1.1";
    public static final String GENERIC_CBOR_MEDIA_TYPE = "application/cbor";

    // AWS sends no member for an error without a message.
    private static final ObjectMapper CBOR_MAPPER = JacksonConfig.cborMapperBuilder()
            .changeDefaultPropertyInclusion(incl -> incl.withContentInclusion(JsonInclude.Include.NON_NULL).withValueInclusion(JsonInclude.Include.NON_NULL))
            .build();

    private static final ObjectMapper JSON_MAPPER = JacksonConfig.jsonMapper();

    private CborErrorResponses() {
    }

    /** The CBOR media type matching what the request sent, defaulting to the generic one. */
    public static String mediaTypeFor(String requestContentType) {
        return requestContentType != null && requestContentType.contains("x-amz-cbor")
                ? AWS_CBOR_1_1_MEDIA_TYPE
                : GENERIC_CBOR_MEDIA_TYPE;
    }

    public static Response of(AwsException e, String mediaType) {
        return of(e, mediaType, null, null);
    }

    /**
     * As {@link #of(AwsException, String)}, in the envelope the given service writes, null for the generic one, its
     * message under the member the model of {@code serviceName} names: the Smithy service an rpcv2Cbor request's
     * path names, or the prefix of an {@code X-Amz-Target}; null for none.
     */
    public static Response of(AwsException e, String mediaType, ServiceDescriptor service, String serviceName) {
        try {
            boolean eventBridgeV2 = service != null && "eventsv2".equals(service.externalKey());
            String type = eventBridgeV2 && EventBridgeV2Handler.MODELED_ERRORS.contains(e.jsonType())
                    ? EventBridgeV2Handler.ERROR_NAMESPACE + e.jsonType()
                    : e.jsonType();
            Object entity = AwsErrorResponse.omittingNullMessage(type, e.getMessage());
            ObjectNode capitalized = JsonErrorMessageMembers.capitalized(entity,
                    JsonErrorMessageMembers.memberFor(serviceName, e.jsonType()), JSON_MAPPER);
            byte[] body = CBOR_MAPPER.writeValueAsBytes(capitalized != null ? capitalized : entity);
            String fault = e.getHttpStatus() < 500 ? "Sender" : "Receiver";
            Response.ResponseBuilder response = Response.status(e.getHttpStatus())
                    .header("smithy-protocol", "rpc-v2-cbor");
            if (!eventBridgeV2) {
                response.header("x-amzn-query-error", e.getErrorCode() + ";" + fault);
            }
            return response.type(mediaType).entity(body).build();
        } catch (Exception ex) {
            return Response.status(e.getHttpStatus()).build();
        }
    }

    /**
     * The Smithy service an rpcv2Cbor request names in its path, or the prefix of the {@code X-Amz-Target} a CBOR
     * request carries; null for neither.
     */
    public static String serviceName(ContainerRequestContext ctx) {
        String target = ctx.getHeaderString("X-Amz-Target");
        if (target != null && target.lastIndexOf('.') > 0) {
            return target.substring(0, target.lastIndexOf('.'));
        }
        return ProtocolClaimer.rpcV2ServiceName(ctx.getUriInfo() == null ? null : ctx.getUriInfo().getPath());
    }
}
