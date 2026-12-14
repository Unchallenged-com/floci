package io.floci.aws.services.s3;

import io.floci.aws.core.common.AccountResolver;
import io.floci.aws.core.common.AwsEndpoints;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.AwsRegions;
import io.floci.aws.core.common.AwsRequestIds;
import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.common.RequestContext;
import io.floci.aws.core.common.RequestSourceAddress;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.core.common.XmlParser;
import io.floci.aws.services.cloudtrail.CloudTrailService;
import io.floci.aws.services.s3.model.Part;
import io.floci.aws.services.s3.model.S3Object;
import io.quarkus.vertx.http.runtime.CurrentVertxRequest;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.ext.web.RoutingContext;
import jakarta.inject.Inject;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ContainerResponseFilter;
import jakarta.ws.rs.container.ResourceInfo;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.ext.Provider;
import org.jboss.logging.Logger;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.SequenceInputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Records the S3 requests {@code S3Controller} does not record itself as the CloudTrail events
 * {@link S3CloudTrailEvents} names: the remaining object-level data events, {@code DeleteObjects}
 * with a {@code DeleteObject} for each object it deleted, {@code ListObjectVersions},
 * {@code HeadBucket}, and the bucket-level management events. A request IAM enforcement refused is
 * recorded here too, unless the refusal was recorded when it was made
 * ({@link #RECORDED_PROPERTY}).
 */
@Provider
public class S3CloudTrailFilter implements ContainerRequestFilter, ContainerResponseFilter {

    /** Set on a request whose CloudTrail event was already recorded, such as an IAM refusal. */
    public static final String RECORDED_PROPERTY = S3CloudTrailFilter.class.getName() + ".recorded";
    /** Set on a request IAM enforcement refused, to the refusal its record carries as {@code errorMessage}. */
    public static final String DENIAL_MESSAGE_PROPERTY = S3CloudTrailFilter.class.getName() + ".denialMessage";

    private static final Logger LOG = Logger.getLogger(S3CloudTrailFilter.class);
    private static final String BODY_PROPERTY = S3CloudTrailFilter.class.getName() + ".body";
    private static final String PENDING_KEY = S3CloudTrailFilter.class.getName() + ".pending";
    private static final String EXTENDED_REQUEST_ID = "x-amz-id-2";
    private static final String EVENT_SOURCE = ServicePrincipals.of("s3");
    /** A bucket configuration is small; a larger body is not held to be recorded. */
    private static final int MAX_RECORDED_BODY = 64 * 1024;
    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();

    private final CloudTrailService cloudTrail;
    private final AccountResolver accounts;
    private final RequestContext requestContext;
    private final RegionResolver regionResolver;
    private final CurrentVertxRequest currentRequest;
    private final ResourceInfo resourceInfo;
    private final S3Service s3Service;

    @Inject
    public S3CloudTrailFilter(CloudTrailService cloudTrail, AccountResolver accounts, RequestContext requestContext,
                              RegionResolver regionResolver, CurrentVertxRequest currentRequest,
                              @Context ResourceInfo resourceInfo, S3Service s3Service) {
        this.cloudTrail = cloudTrail;
        this.accounts = accounts;
        this.requestContext = requestContext;
        this.regionResolver = regionResolver;
        this.currentRequest = currentRequest;
        this.resourceInfo = resourceInfo;
        this.s3Service = s3Service;
    }

    /**
     * Holds a bucket configuration's body, which the resource method consumes, so its record can carry it: a
     * sub-resource's, or the {@code CreateBucketConfiguration} naming a new bucket's Region. A management event
     * reaches the event history whether or not the account has a trail.
     */
    @Override
    public void filter(ContainerRequestContext request) throws IOException {
        if (!S3SignatureFilterScope.routedToS3(resourceInfo)) {
            return;
        }
        // The request's start, which its record carries, unless a filter before this one asked first.
        S3RequestTrace.of(currentRequest.getCurrent());
        if (!"PUT".equalsIgnoreCase(request.getMethod())) {
            return;
        }
        S3CloudTrailEvents.Event event = event(request);
        if (event == null || event.category() != S3CloudTrailEvents.Category.MANAGEMENT
                || event.subresource() == null && !"CreateBucket".equals(event.name())) {
            return;
        }
        HeldBody held = hold(request.getEntityStream(), MAX_RECORDED_BODY);
        request.setEntityStream(held.stream());
        if (held.recorded() != null) {
            request.setProperty(BODY_PROPERTY, held.recorded());
        }
    }

    /** A request body as {@link #hold} leaves it: the bytes to record, null for none, and what the handler reads. */
    record HeldBody(byte[] recorded, InputStream stream) {
    }

    /**
     * Reads at most {@code limit + 1} bytes of {@code entity}: a body of at most {@code limit} bytes is held to be
     * recorded; a longer one is not, and the handler reads the bytes read so far followed by the rest of
     * {@code entity}, which is not read here.
     */
    static HeldBody hold(InputStream entity, int limit) throws IOException {
        byte[] head = entity.readNBytes(limit + 1);
        if (head.length <= limit) {
            return new HeldBody(head, new ByteArrayInputStream(head));
        }
        return new HeldBody(null, new SequenceInputStream(new ByteArrayInputStream(head), entity));
    }

    /**
     * Records {@code event}, a data event {@code S3Controller} built while serving the current request, once the
     * request is answered, with the exchange its record carries; at once off a request.
     */
    public static void recordOnResponse(CloudTrailService cloudTrail, RoutingContext request,
                                        CloudTrailService.S3EventInput.Builder event) {
        if (request == null) {
            cloudTrail.emitS3DataEvent(event.build());
            return;
        }
        if (!(request.get(PENDING_KEY) instanceof List<?>)) {
            request.put(PENDING_KEY, new ArrayList<CloudTrailService.S3EventInput.Builder>());
        }
        List<CloudTrailService.S3EventInput.Builder> pending = request.get(PENDING_KEY);
        pending.add(event);
    }

    @Override
    public void filter(ContainerRequestContext request, ContainerResponseContext response) {
        if (!S3SignatureFilterScope.routedToS3(resourceInfo)) {
            return;
        }
        RoutingContext routingContext = currentRequest.getCurrent();
        S3RequestTrace trace = S3RequestTrace.of(routingContext);
        // The ID the request's record carries, whichever filter set the header first.
        response.getHeaders().putSingle(EXTENDED_REQUEST_ID, trace.extendedRequestId());
        S3RequestTrace.Exchange exchange = trace.end(response.getStatus());
        if (routingContext != null && routingContext.get(PENDING_KEY) instanceof List<?> pending) {
            routingContext.remove(PENDING_KEY);
            long errorDocument = errorDocumentSize(response);
            for (Object event : pending) {
                cloudTrail.emitS3DataEvent(((CloudTrailService.S3EventInput.Builder) event).exchange(exchange)
                        .errorDocumentSize(errorDocument).build());
            }
        }
        if (request.getProperty(RECORDED_PROPERTY) != null) {
            return;
        }
        try {
            S3CloudTrailEvents.Event event = event(request);
            // The event history holds management events without a trail; a data event only a trail records.
            if (event == null || event.category() == S3CloudTrailEvents.Category.DATA && !cloudTrail.hasTrails()
                    || S3CloudTrailEvents.RECORDED_BY_CONTROLLER.contains(event.name())
                    || isServiceRootCompanion(request)) {
                return;
            }
            record(request, response, event, exchange);
        } catch (RuntimeException e) {
            // The response is already decided; a record that could not be written is logged, not raised.
            LOG.warnv(e, "CloudTrail: could not record S3 {0} {1}", request.getMethod(),
                    request.getUriInfo().getPath());
        }
    }

    private static S3CloudTrailEvents.Event event(ContainerRequestContext request) {
        MultivaluedMap<String, String> path = request.getUriInfo().getPathParameters();
        return S3CloudTrailEvents.of(request.getMethod(), path.getFirst("bucket"), path.getFirst("key"),
                request.getUriInfo().getQueryParameters().keySet(), request.getHeaderString("x-amz-copy-source"));
    }

    /** The service root also answers SNS's subscription links and Floci's own page, which are no S3 calls. */
    private static boolean isServiceRootCompanion(ContainerRequestContext request) {
        MultivaluedMap<String, String> query = request.getUriInfo().getQueryParameters();
        return request.getUriInfo().getPathParameters().getFirst("bucket") == null
                && (request.getHeaderString("X-Amz-Target") != null || query.containsKey("Action")
                    || request.getHeaderString("Authorization") == null && !query.containsKey("X-Amz-Credential"));
    }

    private void record(ContainerRequestContext request, ContainerResponseContext response,
                        S3CloudTrailEvents.Event event, S3RequestTrace.Exchange exchange) {
        String bucket = request.getUriInfo().getPathParameters().getFirst("bucket");
        RoutingContext routingContext = currentRequest.getCurrent();
        HttpServerRequest http = routingContext == null ? null : routingContext.request();
        String key = objectKey(request, http, bucket);
        S3RequestAuthentication authentication = S3RequestAuthentication.of(request.getHeaderString("Authorization"),
                request.getUriInfo().getQueryParameters()::getFirst, accounts);
        String region = requestContext.getRegion() != null ? requestContext.getRegion()
                : regionResolver.getDefaultRegion();
        String sourceIp = http == null ? null : RequestSourceAddress.of(http);
        String userAgent = S3CloudTrailEvents.recordedUserAgent(request.getHeaderString("User-Agent"));
        String entity = entityText(response.getEntity());
        String errorCode = response.getStatus() >= 400 ? errorCode(entity, response.getStatus()) : null;
        if (response.getStatus() >= 400 && errorCode == null) {
            // A failure without its error, such as a HEAD's, would read as a success.
            return;
        }
        String errorMessage = request.getProperty(DENIAL_MESSAGE_PROPERTY) instanceof String denial ? denial
                : errorCode == null || entity == null ? null : XmlParser.extractFirst(entity, "Message", null);
        Map<String, String> query = S3CloudTrailEvents.recordedQueryParameters(
                request.getUriInfo().getQueryParameters());
        long bytesIn = Math.max(0L, request.getLength());
        long bytesOut = errorCode != null ? errorDocumentSize(response) : Math.max(0L, response.getLength());
        S3CloudTrailEvents.ObjectDetails details = S3CloudTrailEvents.objectDetails(event.name(),
                errorCode == null ? objectSize(event.name(), bucket, key, query, response) : null,
                request::getHeaderString, response::getHeaderString);

        if (event.category() == S3CloudTrailEvents.Category.MANAGEMENT) {
            ObjectNode parameters = MAPPER.createObjectNode();
            if (bucket != null) {
                parameters.put("bucketName", bucket);
            }
            parameters.put("Host", bucket == null ? AwsEndpoints.s3ServiceHost(region)
                    : AwsEndpoints.s3Host(bucket, region));
            // The bucket and host the request was served for stand, whatever its query or body names.
            query.forEach((name, value) -> {
                if (!parameters.has(name)) {
                    parameters.put(name, value);
                }
            });
            parameters.setAll(S3CloudTrailEvents.recordedRequestHeaders(event.name(), request::getHeaderString));
            if (request.getProperty(BODY_PROPERTY) instanceof byte[] body) {
                ObjectNode read = "policy".equals(event.subresource())
                        ? S3CloudTrailEvents.policyBody(body) : S3CloudTrailEvents.xmlBody(body);
                if (read != null && !parameters.has(read.propertyNames().iterator().next())) {
                    parameters.setAll(read);
                }
            }
            ArrayNode resources = null;
            if (bucket != null && !"CreateBucket".equals(event.name())) {
                resources = MAPPER.createArrayNode();
                resources.addObject()
                        .put("accountId", regionResolver.getAccountId())
                        .put("type", "AWS::S3::Bucket")
                        .put("ARN", S3ResourceArns.bucket(AwsRegions.partitionFor(region), bucket));
            }
            cloudTrail.emitManagementEvent(new CloudTrailService.ManagementEventInput(EVENT_SOURCE, event.name(),
                    region, authentication.accessKeyId(), parameters, null, event.readOnly(), sourceIp, userAgent,
                    AwsRequestIds.s3(), errorCode, errorMessage, false,
                    authentication.anonymous() ? cloudTrail.anonymousS3Caller() : null,
                    cloudTrail.s3AdditionalEventData(event.name(), errorCode != null, authentication, bytesIn,
                            bytesOut, exchange, details),
                    resources));
            return;
        }
        cloudTrail.emitS3DataEvent(dataEvent(region, event.name(), bucket, key, authentication, sourceIp, userAgent,
                errorCode, errorMessage).queryParameters(query)
                .requestHeaders(S3CloudTrailEvents.recordedRequestHeaders(event.name(), request::getHeaderString))
                .bytesIn(bytesIn).bytesOut(bytesOut).exchange(exchange).objectDetails(details)
                .objectRetentionInfo(errorCode == null ? objectRetentionInfo(event.name(), bucket, key, query) : null)
                .responseElements(errorCode == null
                        ? S3CloudTrailEvents.responseElements(event.name(), response::getHeaderString, query) : null)
                .build());
        if ("DeleteObjects".equals(event.name()) && errorCode == null) {
            // "the event record for an Amazon S3 DeleteObjects data event includes both the DeleteObjects event
            // and a DeleteObject event for each object deleted as part of that operation", which a quiet answer
            // leaves out of its body.
            for (S3Service.DeleteResult deleted : S3AccessLogFilter.deletedObjects(currentRequest)) {
                cloudTrail.emitS3DataEvent(dataEvent(region, "DeleteObject", bucket, deleted.key(), authentication,
                        sourceIp, userAgent, null, null).exchange(exchange).build());
            }
        }
    }

    /**
     * The key the request named, read from its path as sent, as {@code S3Controller} reads it: the path
     * parameter has its consecutive slashes collapsed, so {@code /bucket//lead.txt} names {@code /lead.txt}.
     */
    private static String objectKey(ContainerRequestContext request, HttpServerRequest http, String bucket) {
        if (bucket == null || request.getUriInfo().getPathParameters().getFirst("key") == null) {
            return null;
        }
        URI requestUri = request.getUriInfo().getRequestUri();
        String sentPath = http != null ? http.path() : requestUri == null ? null : requestUri.getRawPath();
        return S3ObjectKeys.objectKey(sentPath, requestUri == null ? null : requestUri.getPath(),
                request.getUriInfo().getPath(), bucket);
    }

    /**
     * The retention and legal hold an Object Lock call read or left, as S3 records them in
     * {@code additionalEventData.objectRetentionInfo}: a retention call carries the object's
     * {@code retentionInfo}, a legal hold call its {@code legalHoldInfo}, and a retention it sets also
     * the legal hold the object is under, times in epoch milliseconds. Null for any other event.
     */
    private ObjectNode objectRetentionInfo(String eventName, String bucket, String key, Map<String, String> query) {
        boolean retention = "PutObjectLockRetention".equals(eventName) || "GetObjectLockRetention".equals(eventName);
        boolean legalHold = "PutObjectLockLegalHold".equals(eventName) || "GetObjectLockLegalHold".equals(eventName);
        if (!retention && !legalHold) {
            return null;
        }
        S3Object object;
        try {
            object = s3Service.getObjectLockState(bucket, key, query.get("versionId"));
        } catch (AwsException e) {
            LOG.debugv("CloudTrail: no Object Lock state to record for {0}/{1}: {2}", bucket, key, e.getMessage());
            return null;
        }
        ObjectNode info = MAPPER.createObjectNode();
        if (retention && object.getObjectLockMode() != null) {
            ObjectNode retentionInfo = info.putObject("retentionInfo");
            putTime(retentionInfo, "lastModifiedTime", object.getRetentionModifiedAt());
            retentionInfo.put("retainUntilMode", object.getObjectLockMode());
            putTime(retentionInfo, "retainUntilTime", object.getRetainUntilDate());
        }
        boolean recordsLegalHold = legalHold || "PutObjectLockRetention".equals(eventName);
        if (recordsLegalHold && object.getLegalHoldStatus() != null) {
            ObjectNode legalHoldInfo = info.putObject("legalHoldInfo");
            legalHoldInfo.put("isUnderLegalHold", "ON".equals(object.getLegalHoldStatus()));
            putTime(legalHoldInfo, "lastModifiedTime", object.getLegalHoldModifiedAt());
        }
        return info.isEmpty() ? null : info;
    }

    /**
     * The size of the object a successful call read or wrote, as its record carries it in {@code objectSize}: the
     * part's, for a part's upload; the new object's, for a copy or a completed upload; the version's the request
     * named otherwise. Null when it is not found, as for an event whose record carries none.
     */
    private Long objectSize(String eventName, String bucket, String key, Map<String, String> query,
                            ContainerResponseContext response) {
        if (key == null) {
            return null;
        }
        try {
            switch (eventName) {
                case "UploadPart", "UploadPartCopy" -> {
                    Part part = s3Service.listParts(bucket, key, query.get("uploadId")).getParts()
                            .get(Integer.valueOf(query.get("partNumber")));
                    return part == null ? null : part.getSize();
                }
                case "CopyObject", "CompleteMultipartUpload" -> {
                    return s3Service.getObjectMetadata(bucket, key, response.getHeaderString("x-amz-version-id"))
                            .getSize();
                }
                case "RestoreObject", "GetObjectLockLegalHold", "GetObjectLockRetention", "PutObjectLockLegalHold" -> {
                    return s3Service.getObjectMetadata(bucket, key, query.get("versionId")).getSize();
                }
                default -> {
                    return null;
                }
            }
        } catch (AwsException | NumberFormatException e) {
            LOG.debugv("CloudTrail: no object size to record for {0}/{1}: {2}", bucket, key, e.getMessage());
            return null;
        }
    }

    private static void putTime(ObjectNode node, String name, Instant time) {
        if (time != null) {
            node.put(name, time.toEpochMilli());
        }
    }

    private static CloudTrailService.S3EventInput.Builder dataEvent(String region, String name, String bucket,
                                                                    String key, S3RequestAuthentication authentication,
                                                                    String sourceIp, String userAgent,
                                                                    String errorCode, String errorMessage) {
        return CloudTrailService.S3EventInput.builder()
                .region(region)
                .eventName(name)
                .bucketName(bucket)
                .key(key)
                .authentication(authentication)
                .sourceIp(sourceIp)
                .userAgent(userAgent)
                .errorCode(errorCode)
                .errorMessage(errorMessage)
                .eventTimeMillis(System.currentTimeMillis());
    }

    /** The error S3 answered with; a response without a body, as to a HEAD, names none. */
    private static String errorCode(String entity, int status) {
        String code = entity == null ? null : XmlParser.extractFirst(entity, "Code", null);
        if (code != null) {
            return code;
        }
        LOG.debugv("CloudTrail: S3 answered {0} without an error code", status);
        return null;
    }

    /**
     * The size of the error document the request is answered with, which S3 records as a failed call's
     * {@code bytesTransferredOut}; a HEAD's too, though it is sent to a GET alone: S3's records of a HEAD of a missing
     * key carry the size of the {@code NoSuchKey} document a GET of the key is answered with.
     */
    private static long errorDocumentSize(ContainerResponseContext response) {
        String entity = entityText(response.getEntity());
        return entity == null ? Math.max(0L, response.getLength()) : entity.getBytes(StandardCharsets.UTF_8).length;
    }

    private static String entityText(Object entity) {
        if (entity instanceof String text) {
            return text;
        }
        if (entity instanceof byte[] bytes) {
            return new String(bytes, StandardCharsets.UTF_8);
        }
        return null;
    }
}
