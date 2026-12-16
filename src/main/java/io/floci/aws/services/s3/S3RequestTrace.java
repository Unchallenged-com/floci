package io.floci.aws.services.s3;

import io.vertx.ext.web.RoutingContext;

import java.util.Base64;
import java.util.concurrent.ThreadLocalRandom;

/**
 * When an S3 request started and the extended request ID ({@code x-amz-id-2}) it is answered with, held by the
 * request from the first time something asks, so that its response header and its CloudTrail record name the same
 * ID. S3's records carry both in {@code additionalEventData}, with the time the request ended and the HTTP status it
 * was answered with ({@link Exchange}).
 *
 * @param startTime         when the request started, in epoch milliseconds
 * @param extendedRequestId the {@code x-amz-id-2} the request is answered with
 * @param secure            whether the request was sent over TLS
 */
public record S3RequestTrace(long startTime, String extendedRequestId, boolean secure) {

    private static final String KEY = S3RequestTrace.class.getName();
    // S3's extended request IDs, as its records carry them: 96 base64 characters, 72 bytes.
    private static final int EXTENDED_REQUEST_ID_BYTES = 72;

    /**
     * A request's exchange as its record carries it.
     *
     * @param startTime         when the request started, in epoch milliseconds
     * @param endTime           when it was answered, in epoch milliseconds
     * @param extendedRequestId the {@code x-amz-id-2} it was answered with
     * @param httpStatusCode    the HTTP status it was answered with
     * @param secure            whether it was sent over TLS
     */
    public record Exchange(long startTime, long endTime, String extendedRequestId, int httpStatusCode,
                           boolean secure) {
    }

    /** The trace of {@code request}, started now when nothing asked before; a new one off a request. */
    public static S3RequestTrace of(RoutingContext request) {
        if (request == null) {
            return start();
        }
        if (request.get(KEY) instanceof S3RequestTrace trace) {
            return trace;
        }
        S3RequestTrace trace = start(request.request() == null || request.request().isSSL());
        request.put(KEY, trace);
        return trace;
    }

    /** A request Floci makes itself, over TLS as S3's own clients do, that starts now. */
    public static S3RequestTrace start() {
        return start(true);
    }

    /** A request that starts now, under a new extended request ID, sent over TLS when {@code secure}. */
    private static S3RequestTrace start(boolean secure) {
        byte[] id = new byte[EXTENDED_REQUEST_ID_BYTES];
        // An extended request ID is not a secret, so it does not need SecureRandom.
        ThreadLocalRandom.current().nextBytes(id);
        return new S3RequestTrace(System.currentTimeMillis(), Base64.getEncoder().encodeToString(id), secure);
    }

    /** The exchange as it ends now, answered with {@code httpStatusCode}. */
    public Exchange end(int httpStatusCode) {
        return new Exchange(startTime, Math.max(startTime, System.currentTimeMillis()), extendedRequestId,
                httpStatusCode, secure);
    }
}
