package io.floci.aws.core.common;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Error responses a filter answers with before any controller runs, built in the envelope the caller's wire protocol
 * reads, since the controller that would otherwise render the error never sees the request.
 */
public final class ProtocolErrorResponses {

    /** The namespace AWS's front end names its own failures in, ahead of the service's model. */
    private static final String CORAL_NAMESPACE = "com.amazon.coral.service#";

    /** The services whose JSON errors name a front-end failure in {@link #CORAL_NAMESPACE}, as CloudWatch's do. */
    private static final Set<String> CORAL_NAMESPACED_JSON_SERVICES = Set.of("monitoring");

    private static final String UNRECOGNIZED_CLIENT = "UnrecognizedClientException";
    private static final String INVALID_SECURITY_TOKEN = "The security token included in the request is invalid.";
    private static final String INVALID_SIGNATURE = "InvalidSignatureException";
    private static final String MISSING_AUTHENTICATION_TOKEN = "MissingAuthenticationTokenException";

    private ProtocolErrorResponses() {
    }

    /**
     * The refusal of an access key AWS does not know, outside S3 and EC2: Query {@code InvalidClientTokenId}, the
     * other protocols {@code UnrecognizedClientException}, in the shape {@link #frontEndRefusal} gives.
     */
    public static Response unrecognizedClient(ContainerRequestContext ctx) {
        return frontEndRefusal(ctx, claim(ctx).service(), "InvalidClientTokenId", UNRECOGNIZED_CLIENT, INVALID_SECURITY_TOKEN);
    }

    /**
     * The refusal of a signature that does not verify, or of a credential scoped to a region or service that is not
     * the request's, outside S3 and EC2: Query {@code SignatureDoesNotMatch}, the other protocols
     * {@code InvalidSignatureException}, in the shape {@link #frontEndRefusal} gives. A REST call is the caller's to
     * answer: no record gives its shape.
     */
    public static Response invalidSignature(ContainerRequestContext ctx, String message) {
        return frontEndRefusal(ctx, claim(ctx).service(), "SignatureDoesNotMatch", INVALID_SIGNATURE, message);
    }

    /**
     * The refusal of an unsigned call on an RPC protocol, outside EC2: Query {@code MissingAuthenticationToken}, the
     * other protocols {@code MissingAuthenticationTokenException}, in the shape {@link #frontEndRefusal} gives. The
     * message is the service's, whatever protocol the call used: "Request is missing Authentication Token" on
     * CloudWatch, a Query service, as on Route 53; "Missing Authentication Token" on CloudWatch Logs, a JSON service,
     * as on Lambda's and API Gateway's REST APIs. Every Query service is given the first and every other service the
     * second. {@code service} is the one the call is for, which an unsigned Query call's claim does not name: its
     * {@code Action} does.
     */
    public static Response missingAuthenticationToken(ContainerRequestContext ctx, ServiceDescriptor service) {
        boolean queryService = service != null
                ? service.defaultProtocol() == ServiceProtocol.QUERY
                : claim(ctx).protocol() == WireProtocol.AWS_QUERY;
        String message = queryService ? "Request is missing Authentication Token" : "Missing Authentication Token";
        return frontEndRefusal(ctx, service, "MissingAuthenticationToken", MISSING_AUTHENTICATION_TOKEN, message);
    }

    /**
     * An authentication failure as AWS's front end answers it, before the service sees the request. Recorded on
     * CloudWatch in its three protocols and on CloudWatch Logs in JSON and CBOR, for an unknown access key, a
     * credential scoped to another service or region, and an unsigned call: Query answers {@code queryCode}, 403, in
     * the service's namespace; awsJson answers {@code jsonCode} with 400, CloudWatch naming it in the Coral
     * namespace, Logs not, with no error type header; rpcv2Cbor answers it with 403, in the Coral namespace. A
     * REST-JSON call, and a CBOR call routed by {@code X-Amz-Target}, keep 403 and the bare name, which no record
     * contradicts.
     */
    private static Response frontEndRefusal(ContainerRequestContext ctx, ServiceDescriptor service, String queryCode,
                                            String jsonCode, String message) {
        WireProtocol protocol = claim(ctx).protocol();
        if (protocol == WireProtocol.RPCV2_CBOR) {
            return cbor(ctx, new AwsException(jsonCode, message, 403) {
                @Override
                public String jsonType() {
                    return CORAL_NAMESPACE + jsonCode;
                }
            });
        }
        if (isCbor(protocol)) {
            return cbor(ctx, jsonCode, message, 403);
        }
        if (protocol == WireProtocol.AWS_QUERY || isFormEncoded(ResteasyRequests.mediaType(ctx))) {
            return queryXml(queryCode, message, 403, "Sender", AwsRequestIds.current(), xmlNamespace(service));
        }
        if (protocol == WireProtocol.AWS_JSON_1_0 || protocol == WireProtocol.AWS_JSON_1_1) {
            String type = service != null && CORAL_NAMESPACED_JSON_SERVICES.contains(service.externalKey())
                    ? CORAL_NAMESPACE + jsonCode : jsonCode;
            return json(type, message, 400);
        }
        return json(jsonCode, message, 403);
    }

    private static ProtocolClaim claim(ContainerRequestContext ctx) {
        return ctx.getProperty(AwsProtocolClaimFilter.CLAIM_PROPERTY) instanceof ProtocolClaim c
                ? c : ProtocolClaim.rest();
    }

    /** The XML namespace of the service the request claims, which a Query error names as its other errors do. */
    private static String xmlNamespace(ServiceDescriptor service) {
        return service == null ? null : service.xmlNamespace();
    }

    /**
     * An error outside S3 and EC2, in the shape the caller's protocol reads: a Query {@code ErrorResponse} for a
     * form-encoded request, in the claimed service's namespace, the request's own encoding for a CBOR call, and JSON
     * otherwise. Query names some failures
     * without the {@code Exception} suffix, and some differently altogether, so it takes its own code.
     */
    public static Response of(WireProtocol protocol, ContainerRequestContext ctx, String queryCode,
                              String code, String message, int status) {
        if (isCbor(protocol)) {
            return cbor(ctx, code, message, status);
        }
        if (protocol == WireProtocol.AWS_QUERY || isFormEncoded(ResteasyRequests.mediaType(ctx))) {
            return queryXml(queryCode, message, status, "Sender", AwsRequestIds.current(),
                    xmlNamespace(claim(ctx).service()));
        }
        return json(code, message, status);
    }

    /** A Query {@code ErrorResponse}, which the REST-XML services other than S3 answer with too. */
    public static Response queryXml(String code, String message, int status) {
        return queryXml(code, message, status, "Sender");
    }

    /** {@link #queryXml(String, String, int)} with the error's {@code Type}, {@code Receiver} for a server fault. */
    public static Response queryXml(String code, String message, int status, String type) {
        return queryXml(code, message, status, type, AwsRequestIds.current());
    }

    /** {@link #queryXml(String, String, int, String)} naming {@code requestId}, the request's ID in its own shape. */
    public static Response queryXml(String code, String message, int status, String type, String requestId) {
        return queryXml(code, message, status, type, requestId, null);
    }

    private static Response queryXml(String code, String message, int status, String type, String requestId,
                                     String xmlns) {
        String xml = new XmlBuilder()
                .start("ErrorResponse", xmlns)
                  .start("Error")
                    .elem("Type", type)
                    .elem("Code", code)
                    .elem("Message", message)
                  .end("Error")
                  .elem("RequestId", requestId)
                .end("ErrorResponse")
                .build();
        return Response.status(status).type(MediaType.APPLICATION_XML).entity(xml).build();
    }

    /** S3's bare {@code <Error>} body, naming the bucket or object in {@code Resource} when given one. */
    public static Response s3Xml(String code, String message, String resourcePath, int status) {
        XmlBuilder xml = new XmlBuilder()
                .raw("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
                .start("Error")
                  .elem("Code", code)
                  .elem("Message", message);
        if (resourcePath != null && !resourcePath.isBlank()) {
            xml.elem("Resource", resourcePath);
        }
        xml.elem("RequestId", AwsRequestIds.s3())
           .end("Error");
        return Response.status(status).type(MediaType.APPLICATION_XML).entity(xml.build()).build();
    }

    /**
     * A JSON error in the shape an OpenAPI definition's error wrapper gives it, its {@code message}, {@code type} and
     * {@code code} held in the member {@code errorWrapperMember}: Apache Iceberg's {@code IcebergErrorResponse} holds
     * them in {@code error}.
     */
    public static Response wrappedJson(String errorWrapperMember, String code, String message, int status) {
        Map<String, Object> error = new LinkedHashMap<>();
        error.put("message", message);
        error.put("type", code);
        error.put("code", status);
        return Response.status(status).type(MediaType.APPLICATION_JSON)
                .entity(Map.of(errorWrapperMember, error)).build();
    }

    /**
     * A REST-JSON error AWS's front end answers before any service sees the request, naming it in the
     * {@code x-amzn-ErrorType} header alone, as the {@code Missing Authentication Token} an unsigned request gets:
     * the body carries its {@code message} and no {@code __type}.
     */
    public static Response restJson(String errorType, String message, int status) {
        return Response.status(status).type(MediaType.APPLICATION_JSON)
                .header("x-amzn-ErrorType", errorType)
                .entity(Map.of("message", message)).build();
    }

    /** A JSON error in the shape {@link AwsExceptionMapper} gives every other JSON failure. */
    public static Response json(String code, String message, int status) {
        return Response.status(status).type(MediaType.APPLICATION_JSON)
                .entity(new AwsErrorResponse(code, message)).build();
    }

    /**
     * A CBOR client cannot read a JSON body, so an error has to arrive in the encoding the request used, the same
     * shape the rpcv2 controller returns for its own errors.
     */
    public static Response cbor(ContainerRequestContext ctx, String code, String message, int status) {
        return cbor(ctx, new AwsException(code, message, status));
    }

    private static Response cbor(ContainerRequestContext ctx, AwsException error) {
        String requestContentType = ctx.getHeaderString(AwsCborContentTypeFilter.ORIGINAL_CONTENT_TYPE_HEADER);
        if (requestContentType == null) {
            requestContentType = ctx.getHeaderString("Content-Type");
        }
        return CborErrorResponses.of(error, CborErrorResponses.mediaTypeFor(requestContentType),
                ProtocolClaim.serviceOf(ctx));
    }

    public static boolean isCbor(WireProtocol protocol) {
        return protocol == WireProtocol.RPCV2_CBOR || protocol == WireProtocol.AWS_CBOR_TARGET;
    }

    public static boolean isFormEncoded(MediaType mediaType) {
        return mediaType != null
                && "application".equalsIgnoreCase(mediaType.getType())
                && "x-www-form-urlencoded".equalsIgnoreCase(mediaType.getSubtype());
    }
}
