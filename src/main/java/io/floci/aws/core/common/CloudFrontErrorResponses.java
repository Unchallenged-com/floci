package io.floci.aws.core.common;

import jakarta.ws.rs.core.Response;

import java.util.UUID;

/**
 * CloudFront's error document, which CloudFront answers every failed request of its API with: {@code text/xml}, an
 * XML declaration, {@code <?xml version="1.0"?>} on a line of its own, then an {@code ErrorResponse} in CloudFront's
 * namespace with the {@code Error}'s {@code Type}, {@code Code} and {@code Message}, and the {@code RequestId} beside
 * the {@code Error}. The {@code Type} is {@code Sender} for the caller's errors and {@code Receiver} for a server
 * fault, a 5xx such as {@code TestFunctionFailed}, the only error CloudFront's model marks as a fault.
 */
public final class CloudFrontErrorResponses {

    /** CloudFront's own media type for its error document, with no {@code charset}, as CloudFront sends it. */
    private static final String TEXT_XML = "text/xml";

    private CloudFrontErrorResponses() {
    }

    /** An error of CloudFront itself, such as {@code NoSuchDistribution}, or a refusal before CloudFront serves it. */
    public static Response of(String code, String message, int status) {
        String body = new XmlBuilder()
                .raw("<?xml version=\"1.0\"?>\n")
                .start("ErrorResponse", AwsNamespaces.CLOUDFRONT)
                  .start("Error")
                    .elem("Type", status >= 500 ? "Receiver" : "Sender")
                    .elem("Code", code)
                    // CloudFront omits the element for an empty message (botocore reads it back as "")
                    .elem("Message", message == null || message.isEmpty() ? null : message)
                  .end("Error")
                  .elem("RequestId", UUID.randomUUID().toString())
                .end("ErrorResponse")
                .build();
        return Response.status(status).type(TEXT_XML).entity(body).build();
    }
}
