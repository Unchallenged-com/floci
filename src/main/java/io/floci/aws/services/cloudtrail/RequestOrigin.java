package io.floci.aws.services.cloudtrail;

import io.floci.aws.core.common.RequestSourceAddress;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.ext.web.RoutingContext;

/**
 * Where a recorded call came from, as its record's {@code sourceIPAddress} and {@code userAgent} write it: the
 * caller's address ({@link RequestSourceAddress}) and its {@code User-Agent} header, both null for a call that did
 * not come over HTTP.
 */
public record RequestOrigin(String sourceIp, String userAgent) {

    private static final RequestOrigin UNKNOWN = new RequestOrigin(null, null);

    public static RequestOrigin of(HttpServerRequest request) {
        return request == null ? UNKNOWN
                : new RequestOrigin(RequestSourceAddress.of(request), request.getHeader("User-Agent"));
    }

    public static RequestOrigin of(RoutingContext context) {
        return of(context == null ? null : context.request());
    }
}
