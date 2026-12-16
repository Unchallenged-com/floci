package io.floci.aws.services.kinesis;

import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsErrorResponse;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.RequestContext;
import io.floci.aws.core.common.RequestSourceAddress;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.services.cloudtrail.CloudTrailEventCatalog;
import io.floci.aws.services.cloudtrail.CloudTrailEventSource;
import io.floci.aws.services.cloudtrail.CloudTrailService;
import io.floci.aws.services.cloudtrail.CloudTrailShapes;
import io.quarkus.vertx.http.runtime.CurrentVertxRequest;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Records Kinesis Data Streams calls as CloudTrail management events: "CloudTrail captures all API calls for
 * Kinesis Data Streams as events" (https://docs.aws.amazon.com/streams/latest/dev/logging-using-cloudtrail.html).
 * Which are management events, and which are read-only, is the vendored {@code aws/kinesis-cloudtrail-events.json}
 * ({@link CloudTrailEventCatalog}). GetRecords, GetShardIterator, PutRecord, PutRecords and SubscribeToShard
 * are recorded as data events, as records of 2026 write them (below).
 *
 * <p>A call is recorded whether it succeeds, fails, or is refused by IAM enforcement. The record follows that
 * page's examples and the records of 2026:
 * <ul>
 *   <li>{@code eventSource} {@code kinesis.amazonaws.com}, no {@code apiVersion}.</li>
 *   <li>{@code requestParameters} and {@code responseElements} are the request's and the result's members as
 *   botocore's model names and types them, each with a lower first letter ({@code "streamName"},
 *   {@code "shardCount": 1}). A timestamp is written with a comma after the year, in the request
 *   ({@code ListShards}'s {@code "shardFilter": {"timestamp": "Sep 19, 2026, 10:25:04 AM"}}) as in the result
 *   ({@code RegisterStreamConsumer}'s {@code "consumerCreationTimestamp": "Sep 19, 2026, 1:06:15 AM"}).
 *   {@code responseElements} is null for a read-only call, for a call that answers nothing
 *   ({@code CreateStream}) and for a failed one.</li>
 *   <li>A failed call keeps its members under its error's name; a refused one is {@code AccessDenied} with
 *   {@code "requestParameters": null}. Both name in {@code resources} what the request names.</li>
 *   <li>{@code resources} names the stream or the consumer the request names, as {@code AWS::Kinesis::Stream}
 *   or {@code AWS::Kinesis::StreamConsumer}: by its ARN with its {@code accountId} when the request gives an
 *   ARN ({@code StreamARN}, {@code ConsumerARN}, {@code ResourceARN}), a consumer named by its stream's ARN
 *   and its name as {@code <stream ARN>/consumer/<name>}. A stream the request names by {@code StreamName}
 *   is written as those records write it, the name in the account's place, {@code stream/null} after it and
 *   no {@code accountId} ({@code "arn:aws:kinesis:us-east-1:my-stream:stream/null"}). ListStreams carries
 *   none.</li>
 * </ul>
 *
 * <p>A data event reaches only the trails whose advanced event selectors select its stream or consumer
 * ({@link CloudTrailService#emitDataEvent}): "You can use only advanced event selectors" for their resource types,
 * {@code AWS::Kinesis::Stream} and {@code AWS::Kinesis::StreamConsumer}
 * (https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html). As the
 * records of 2026 write it:
 * <ul>
 *   <li>{@code readOnly} is {@code true}, {@code PutRecord} and {@code PutRecords} included, and
 *   {@code responseElements} is null.</li>
 *   <li>A {@code PutRecord} or {@code PutRecords} records neither its records' data nor their keys: only
 *   {@code streamARN}, the ARN of the stream it names by its name or its ARN, and {@code dryRun} when sent. For a
 *   stream that is not there, that ARN is {@code arn:aws:kinesis:<region>:null:stream/null}. The others record
 *   their members as for a management event.</li>
 *   <li>{@code resources} names what the request names, as for a management event, a read by its iterator alone
 *   the iterator's stream as one named by its name; then, when that is not its ARN, the stream it resolves to,
 *   by its ARN with its {@code accountId}, or {@code arn:aws:kinesis:<region>:null:stream/null} with none.</li>
 *   <li>A call IAM enforcement refuses is {@code AccessDenied} with {@code "requestParameters": null} and what
 *   the request names alone in {@code resources} ({@link #refusedDataEvent}).</li>
 * </ul>
 */
@ApplicationScoped
public class KinesisCloudTrailEvents implements CloudTrailEventSource {

    private static final Logger LOG = Logger.getLogger(KinesisCloudTrailEvents.class);
    private static final String SERVICE = "kinesis";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    private static final String STREAM_TYPE = "AWS::Kinesis::Stream";
    private static final String CONSUMER_TYPE = "AWS::Kinesis::StreamConsumer";
    /** The data calls a record writes with the stream's ARN alone, leaving out the records sent. */
    private static final Set<String> PUT_CALLS = Set.of("PutRecord", "PutRecords");
    /** How a Kinesis record writes a call's members: a timestamp with a comma after the year. */
    private static final CloudTrailShapes.JsonStyle STYLE = new CloudTrailShapes.JsonStyle(false,
            CloudTrailShapes.RECORD_TIMESTAMP_WITH_COMMA);

    private final CloudTrailService cloudTrail;
    private final RequestContext requestContext;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;
    private final KinesisService kinesis;

    @Inject
    public KinesisCloudTrailEvents(CloudTrailService cloudTrail, RequestContext requestContext,
                                   CurrentVertxRequest currentRequest, ObjectMapper mapper, KinesisService kinesis) {
        this.cloudTrail = cloudTrail;
        this.requestContext = requestContext;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
        this.kinesis = kinesis;
    }

    /** Runs {@code call}, the call {@code action}, and records it as the caller the request was signed by. */
    Response recorded(String action, JsonNode request, String region, Supplier<Response> call) {
        Response response;
        try {
            response = call.get();
        } catch (AwsException e) {
            record(action, request, region, null, e);
            throw e;
        }
        record(action, request, region, response, null);
        return response;
    }

    private void record(String action, JsonNode request, String region, Response response, AwsException error) {
        CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
        if (catalog.isDataEvent(action)) {
            recordData(action, request, region, response, error);
            return;
        }
        if (!catalog.isManagementEvent(action)) {
            return;
        }
        try {
            CloudTrailShapes shapes = CloudTrailShapes.of(SERVICE);
            String errorCode = error == null ? null : error.jsonType();
            String errorMessage = error == null ? null : error.getMessage();
            ObjectNode result = null;
            if (error == null && response != null) {
                if (response.getEntity() instanceof AwsErrorResponse failure) {
                    errorCode = failure.type();
                    errorMessage = failure.message();
                } else if (response.getStatus() < 400 && response.getEntity() != null
                        && !catalog.isReadOnly(action)) {
                    result = shapes.result(action, mapper.valueToTree(response.getEntity()), STYLE);
                }
            }
            cloudTrail.emitManagementEvent(event(action, shapes.requestParameters(action, request, STYLE),
                    requestContext.getAccessKeyId(), region, currentRequest.getCurrent(), result, errorCode,
                    errorMessage, resources(action, request, region)));
        } catch (RuntimeException e) {
            // The call is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail call {0}", action);
        }
    }

    private void recordData(String action, JsonNode request, String region, Response response, AwsException error) {
        if (!cloudTrail.hasTrails()) {
            return;
        }
        try {
            String errorCode = error == null ? null : error.jsonType();
            String errorMessage = error == null ? null : error.getMessage();
            if (error == null && response != null && response.getEntity() instanceof AwsErrorResponse failure) {
                errorCode = failure.type();
                errorMessage = failure.message();
            }
            ObjectNode requestParameters = CloudTrailShapes.of(SERVICE).requestParameters(action, request, STYLE);
            String resolved = "SubscribeToShard".equals(action) ? null : resolvedStreamArn(action, request, region);
            if (PUT_CALLS.contains(action)) {
                ObjectNode sent = requestParameters;
                requestParameters = mapper.createObjectNode().put("streamARN", resolved);
                if (sent != null && sent.has("dryRun")) {
                    requestParameters.set("dryRun", sent.get("dryRun"));
                }
            }
            List<CloudTrailService.DataEventResource> resources = dataResources(action, request, region);
            if (resolved != null && resources.stream().noneMatch(resource -> resolved.equals(resource.arn()))) {
                resources.add(new CloudTrailService.DataEventResource(
                        resolved.equals(unresolved(region)) ? null : AwsArnUtils.accountOrDefault(resolved, ""),
                        STREAM_TYPE, resolved));
            }
            HttpServerRequest current = currentRequest.getCurrent() == null ? null
                    : currentRequest.getCurrent().request();
            cloudTrail.emitDataEvent(new CloudTrailService.DataEventInput(EVENT_SOURCE, action, region,
                    requestContext.getAccessKeyId(), requestParameters, null,
                    CloudTrailEventCatalog.of(SERVICE).isReadOnly(action),
                    current == null ? null : RequestSourceAddress.of(current),
                    current == null ? null : current.getHeader("User-Agent"), errorCode, errorMessage, resources,
                    null));
        } catch (RuntimeException e) {
            // The call is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail call {0}", action);
        }
    }

    /**
     * The record of a data call IAM enforcement refused with {@code refusal} before Kinesis ran it, with
     * {@code "requestParameters": null} and the message the refusal answered with, and what {@code request}
     * names in {@code resources}, unresolved, as the 2026 records of refused GetRecords, GetShardIterator,
     * PutRecord, PutRecords and SubscribeToShard calls do; null for a call that is not a data event.
     */
    @Override
    public CloudTrailService.DataEventInput refusedDataEvent(String operation, String accessKeyId, String region,
                                                             RoutingContext routingContext, Response refusal,
                                                             JsonNode request) {
        if (!CloudTrailEventCatalog.of(SERVICE).isDataEvent(operation)) {
            return null;
        }
        HttpServerRequest current = routingContext == null ? null : routingContext.request();
        return new CloudTrailService.DataEventInput(EVENT_SOURCE, operation, region, accessKeyId, null, null,
                CloudTrailEventCatalog.of(SERVICE).isReadOnly(operation),
                current == null ? null : RequestSourceAddress.of(current),
                current == null ? null : current.getHeader("User-Agent"), REFUSED, refusalMessage(refusal),
                dataResources(operation, request, region), null);
    }

    /**
     * What a data call names, as a management event names it, a read by its iterator alone the iterator's
     * stream as one named by its name.
     */
    private List<CloudTrailService.DataEventResource> dataResources(String action, JsonNode request, String region) {
        List<CloudTrailService.DataEventResource> resources = new ArrayList<>();
        ArrayNode named = resources(action, request, region);
        if (named == null && "GetRecords".equals(action) && request != null) {
            named = streamNamed(kinesis.streamNameOfIterator(JsonNodes.asText(request.path("ShardIterator"), null)),
                    region);
        }
        if (named != null) {
            for (JsonNode resource : named) {
                resources.add(new CloudTrailService.DataEventResource(
                        JsonNodes.asText(resource.path("accountId"), null),
                        JsonNodes.asText(resource.path("type")), JsonNodes.asText(resource.path("ARN"))));
            }
        }
        return resources;
    }

    /**
     * The ARN of the stream a data call acts on, the one it names by its ARN or its name, or a read's iterator
     * reads; {@code arn:aws:kinesis:<region>:null:stream/null} for one that is not there, as 2026 records of
     * PutRecord calls on a missing stream write it.
     */
    private String resolvedStreamArn(String action, JsonNode request, String region) {
        String streamArn = JsonNodes.asText(request.path("StreamARN"), null);
        String streamName = JsonNodes.asText(request.path("StreamName"), null);
        if (streamName == null && streamArn == null && "GetRecords".equals(action)) {
            streamName = kinesis.streamNameOfIterator(JsonNodes.asText(request.path("ShardIterator"), null));
        }
        try {
            if (streamName != null && !streamName.isBlank()) {
                return kinesis.describeStream(streamName, region).getStreamArn();
            }
            if (streamArn != null) {
                return kinesis.describeStreamByArn(streamArn, region).getStreamArn();
            }
        } catch (AwsException e) {
            return unresolved(region);
        }
        return unresolved(region);
    }

    private static String unresolved(String region) {
        return AwsArnUtils.Arn.of(SERVICE, region, "null", "stream/null").toString();
    }

    /** A stream named by its name, as the records of 2026 write it; null for no name. */
    private ArrayNode streamNamed(String streamName, String region) {
        if (streamName == null) {
            return null;
        }
        ArrayNode resources = mapper.createArrayNode();
        resources.addObject().put("type", STREAM_TYPE)
                .put("ARN", AwsArnUtils.Arn.of(SERVICE, region, streamName, "stream/null").toString());
        return resources;
    }

    @Override
    public String credentialScope() {
        return SERVICE;
    }

    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        return refused(operation, accessKeyId, region, routingContext, refusal, Map.of(), null);
    }

    /**
     * The record of a call IAM enforcement refused with {@code refusal} before Kinesis ran it, with
     * {@code "requestParameters": null} and the message the refusal answered with, but what {@code jsonBody}
     * names in {@code resources}, as the 2026 records of refused AddTagsToStream and DescribeStream calls do; null
     * for a call that is not a management event.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal,
                                                          Map<String, String> formParameters, JsonNode jsonBody) {
        if (!CloudTrailEventCatalog.of(SERVICE).isManagementEvent(operation)) {
            return null;
        }
        return event(operation, null, accessKeyId, region, routingContext, null, REFUSED, refusalMessage(refusal),
                resources(operation, jsonBody, region));
    }

    /**
     * The stream or the consumer {@code request} names; null for a request that names neither. A
     * RegisterStreamConsumer names the stream it registers on, as its 2026 records do.
     */
    private ArrayNode resources(String action, JsonNode request, String region) {
        if (request == null || !request.isObject()) {
            return null;
        }
        String consumerArn = JsonNodes.asText(request.path("ConsumerARN"), null);
        String streamArn = JsonNodes.asText(request.path("StreamARN"), null);
        String consumerName = JsonNodes.asText(request.path("ConsumerName"), null);
        String resourceArn = JsonNodes.asText(request.path("ResourceARN"), null);
        String streamName = JsonNodes.asText(request.path("StreamName"), null);
        ArrayNode resources = mapper.createArrayNode();
        if (consumerArn != null) {
            named(resources, CONSUMER_TYPE, consumerArn);
        } else if (streamArn != null && consumerName != null && !"RegisterStreamConsumer".equals(action)) {
            named(resources, CONSUMER_TYPE, streamArn + "/consumer/" + consumerName);
        } else if (streamArn != null) {
            named(resources, STREAM_TYPE, streamArn);
        } else if (resourceArn != null) {
            named(resources, resourceArn.contains("/consumer/") ? CONSUMER_TYPE : STREAM_TYPE, resourceArn);
        } else if (streamName != null) {
            return streamNamed(streamName, region);
        }
        return resources.isEmpty() ? null : resources;
    }

    private static void named(ArrayNode resources, String type, String arn) {
        resources.addObject().put("accountId", AwsArnUtils.accountOrDefault(arn, "")).put("type", type)
                .put("ARN", arn);
    }

    private static CloudTrailService.ManagementEventInput event(String action, ObjectNode requestParameters,
                                                                String accessKeyId, String region,
                                                                RoutingContext context, ObjectNode result,
                                                                String errorCode, String errorMessage,
                                                                ArrayNode resources) {
        HttpServerRequest request = context == null ? null : context.request();
        String sourceIp = request == null ? null : RequestSourceAddress.of(request);
        String userAgent = request == null ? null : request.getHeader("User-Agent");
        return new CloudTrailService.ManagementEventInput(EVENT_SOURCE, action, region, accessKeyId,
                requestParameters, result, CloudTrailEventCatalog.of(SERVICE).isReadOnly(action), sourceIp,
                userAgent, null, errorCode, errorMessage, false, null, null, resources);
    }
}
