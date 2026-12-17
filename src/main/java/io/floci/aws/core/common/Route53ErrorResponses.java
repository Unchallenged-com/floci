package io.floci.aws.core.common;

import jakarta.ws.rs.core.Response;

import java.util.UUID;

/**
 * Route 53's error document, which its API Reference ("REST Responses") gives every failed REST request: "An XML
 * error document as the response body", "Content-Type header: text/xml", and "An appropriate 3xx, 4xx, or 5xx HTTP
 * status code", the document an {@code ErrorResponse} in Route 53's namespace with the {@code Error}'s {@code Type},
 * {@code Code} and {@code Message}, and the {@code RequestId} beside the {@code Error}. Every error Floci answers
 * for Route 53 is the caller's, {@code Sender}: none of Route 53's errors is a server fault in its model.
 */
public final class Route53ErrorResponses {

    /** Route 53's own media type for its error document, with no {@code charset}, as Route 53 sends it. */
    private static final String TEXT_XML = "text/xml";

    private Route53ErrorResponses() {
    }

    /** An error of Route 53 itself, such as {@code NoSuchHostedZone}, or a refusal of a caller it authenticated. */
    public static Response of(String code, String message, int status) {
        return response(new XmlBuilder(), code, message, status);
    }

    /**
     * A refusal of a request Route 53 cannot authenticate, which Route 53 answers with an XML declaration before the
     * document, {@code <?xml version="1.0"?>} on a line of its own, as it answered an unsigned request
     * ({@code MissingAuthenticationToken}) and a signature that did not match ({@code SignatureDoesNotMatch}).
     */
    public static Response unauthenticated(String code, String message, int status) {
        return response(new XmlBuilder().raw("<?xml version=\"1.0\"?>\n"), code, message, status);
    }

    private static Response response(XmlBuilder xml, String code, String message, int status) {
        String body = xml
                .start("ErrorResponse", AwsNamespaces.ROUTE53)
                  .start("Error")
                    .elem("Type", "Sender")
                    .elem("Code", code)
                    .elem("Message", message)
                  .end("Error")
                  .elem("RequestId", UUID.randomUUID().toString())
                .end("ErrorResponse")
                .build();
        return Response.status(status).type(TEXT_XML).entity(body).build();
    }
}
