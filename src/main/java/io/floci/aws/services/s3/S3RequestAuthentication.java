package io.floci.aws.services.s3;

import io.floci.aws.core.common.AccountResolver;

import java.util.function.Function;

/**
 * How an S3 request authenticated, as S3's server access log and CloudTrail records describe it: the
 * {@code SignatureVersion} ({@code SigV2} or {@code SigV4}) and the {@code AuthenticationMethod}, "{@code AuthHeader}
 * for authentication headers, {@code QueryString} for query string (presigned URL), or a - for unauthenticated
 * requests" (https://docs.aws.amazon.com/AmazonS3/latest/userguide/LogFormat.html). A request is unauthenticated, its
 * caller anonymous, when it carries neither an {@code Authorization} header nor a credential in its query, whether or
 * not Floci checks credentials: the records describe the request, not the checks it passed.
 *
 * @param accessKeyId      the access key the request names; null for none, or one Floci cannot read
 * @param signatureVersion {@code SigV2} or {@code SigV4}; null for an unauthenticated request, or a header of neither
 * @param method           {@code AuthHeader} or {@code QueryString}; null for an unauthenticated request
 */
public record S3RequestAuthentication(String accessKeyId, String signatureVersion, String method) {

    public static final String AUTH_HEADER = "AuthHeader";
    public static final String QUERY_STRING = "QueryString";

    /** An unauthenticated request. */
    public static final S3RequestAuthentication ANONYMOUS = new S3RequestAuthentication(null, null, null);

    /**
     * A request signed with SigV4 in its header by {@code accessKeyId}, as one Floci makes itself is taken to be; a
     * null key names no caller, which a record takes for the account's own.
     */
    public static S3RequestAuthentication header(String accessKeyId) {
        return new S3RequestAuthentication(accessKeyId, "SigV4", AUTH_HEADER);
    }

    /**
     * How the request with {@code authorization} as its {@code Authorization} header and {@code queryParameter} as its
     * query authenticated. A header wins over the query, as S3 reads it.
     */
    public static S3RequestAuthentication of(String authorization, Function<String, String> queryParameter,
                                             AccountResolver accounts) {
        if (authorization != null && !authorization.isBlank()) {
            String scheme = authorization.trim();
            String version = scheme.startsWith("AWS4-") ? "SigV4" : scheme.startsWith("AWS ") ? "SigV2" : null;
            return new S3RequestAuthentication(accounts.extractS3AccessKeyId(authorization), version, AUTH_HEADER);
        }
        String credential = queryParameter.apply("X-Amz-Credential");
        if (credential != null) {
            return new S3RequestAuthentication(accounts.extractPresignedAccessKeyId(credential), "SigV4",
                    QUERY_STRING);
        }
        String legacyKey = queryParameter.apply("AWSAccessKeyId");
        if (legacyKey != null) {
            return new S3RequestAuthentication(legacyKey.isEmpty() ? null : legacyKey, "SigV2", QUERY_STRING);
        }
        return ANONYMOUS;
    }

    /** Whether the request carried no credential at all. */
    public boolean anonymous() {
        return method == null;
    }
}
