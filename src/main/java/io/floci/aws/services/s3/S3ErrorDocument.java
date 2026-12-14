package io.floci.aws.services.s3;

import io.floci.aws.core.common.AwsRequestIds;
import io.floci.aws.core.common.XmlBuilder;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * S3's XML error document, as S3 sends it: the XML declaration on a line of its own, then {@code <Error>} with its
 * {@code Code}, its {@code Message}, the details the error names in order, and last the request's ID and its extended
 * ID as {@code HostId}, the two S3 answers in {@code x-amz-request-id} and {@code x-amz-id-2}. "Request IDs come in
 * pairs, are returned in every response that Amazon S3 processes (even the erroneous ones)", an error's in its body as
 * {@code <RequestId>79104EXAMPLEB723</RequestId><HostId>IOWQ4fDEXAMPLEQM+...</HostId></Error>}
 * (https://docs.aws.amazon.com/AmazonS3/latest/userguide/get-request-ids.html). S3's documents captured in 2026 end
 * so, with quotes and apostrophes left as they are:
 * {@code <?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>NoSuchBucket</Code><Message>The specified bucket does
 * not exist</Message><BucketName>...</BucketName><RequestId>NC4PQ56CEBEJE0W2</RequestId><HostId>Z//ilVp...=</HostId>
 * </Error>}.
 */
public final class S3ErrorDocument {

    private static final String DECLARATION = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
    private static final String REQUEST_ID = "x-amz-request-id";
    private static final String EXTENDED_REQUEST_ID = "x-amz-id-2";
    // S3's AccessDenied documents captured in 2026 name no Resource, nor do the sizes its records count.
    private static final String ACCESS_DENIED = "AccessDenied";
    private static final String RESOURCE = "Resource";

    private final String code;
    private final String message;
    private final Map<String, String> details = new LinkedHashMap<>();

    private S3ErrorDocument(String code, String message) {
        this.code = code;
        this.message = message;
    }

    /** The error document of {@code code}, with {@code message}. */
    public static S3ErrorDocument of(String code, String message) {
        return new S3ErrorDocument(code, message);
    }

    /**
     * The document with {@code name} after the details before it; none for a null {@code value}, nor a
     * {@code Resource} in an {@code AccessDenied} document, which S3 does not name.
     */
    public S3ErrorDocument detail(String name, Object value) {
        if (value != null && !(ACCESS_DENIED.equals(code) && RESOURCE.equals(name))) {
            details.put(name, value.toString());
        }
        return this;
    }

    /**
     * The document answered with {@code status}, with the request IDs it names as its headers, which a later filter
     * keeps: a response the request ends with, a HEAD's too, though its body is not sent.
     */
    public Response.ResponseBuilder response(int status) {
        String requestId = AwsRequestIds.s3();
        String extendedRequestId = S3RequestTrace.of(AwsRequestIds.currentRequest()).extendedRequestId();
        XmlBuilder xml = new XmlBuilder()
                .raw(DECLARATION)
                .start("Error")
                .contentElem("Code", code)
                .contentElem("Message", message);
        details.forEach(xml::contentElem);
        String body = xml.contentElem("RequestId", requestId)
                .contentElem("HostId", extendedRequestId)
                .end("Error")
                .build();
        return Response.status(status).type(MediaType.APPLICATION_XML).entity(body)
                .header(REQUEST_ID, requestId)
                .header(EXTENDED_REQUEST_ID, extendedRequestId);
    }
}
