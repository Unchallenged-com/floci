package io.floci.aws.services.sqs;

import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.AwsRegions;
import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.RequestContext;
import io.floci.aws.core.common.RequestScopes;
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

import java.util.List;
import java.util.Set;


/**
 * Records SQS's control plane calls as CloudTrail management events, as the SQS Developer Guide
 * says CloudTrail does: "Amazon SQS logs the following control plane operations to CloudTrail as
 * management events"
 * (https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/logging-using-cloudtrail.html).
 * Which calls those are, and which of them are read-only, is the vendored
 * {@code aws/sqs-cloudtrail-events.json} ({@link CloudTrailEventCatalog}): the guide's list, and AWS's
 * Service Reference's access level ({@code ListMessageMoveTasks} is the only read-only one).
 *
 * <p>A call is recorded whether it succeeds, fails, or is refused by IAM enforcement, a trail or not,
 * since event history keeps every management event. The record
 * follows that page's event example: {@code eventSource} {@code sqs.amazonaws.com},
 * {@code awsRegion} the queue's Region, and {@code requestParameters} and {@code responseElements}
 * the request's and the result's members named with a lower first letter ({@code queueUrl},
 * {@code mD5OfMessageBody}), as botocore's SQS model types them ({@link CloudTrailShapes}). The
 * result is null for a read-only call, as CloudTrail's record contents give {@code responseElements}
 * "For readOnly APIs, this field is null", for a call that answers nothing and for a failed one
 * (https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html).
 * An error is recorded under its shape's name ({@code QueueDoesNotExist}), the {@code __type} the
 * JSON protocol answers with.
 *
 * <p>A {@code CreateQueue} record names the queue it created in {@code resources}, as
 * {@code [{"accountId", "type": "AWS::SQS::Queue", "ARN"}]}, as a 2025 record of that call does. No
 * other record names one: no record of the other calls shows {@code resources}.
 *
 * <p>Its data plane calls, the guide's "Data APIs logged to CloudTrail", are recorded as data events
 * ({@link CloudTrailService#emitDataEvent}), which a trail logs only when an advanced event selector selects
 * the {@code AWS::SQS::Queue} resource type, read-only as the Service Reference's access level gives them
 * ({@code ReceiveMessage} is one, as 2026 records show it). Their record follows the guide's
 * {@code SendMessage} example and records of 2026: it names the queue in {@code resources}, {@code ListQueues}
 * every queue of the account ("the ARN field doesn't include a queue name and uses a wildcard (*) instead"),
 * a message's body is {@code HIDDEN_DUE_TO_SECURITY_REASONS} and its attributes {@code {}}, a receive's
 * {@code messageAttributeNames} are hidden each, and the result is recorded as for a management event, a batch's
 * failed entries in it. A data plane call IAM enforcement refuses is recorded too ({@link #refusedDataEvent}).
 *
 * <p>Only calls made over SQS's JSON protocol are recorded: botocore's SQS model no longer carries
 * the Query protocol's member names, so a Query request cannot be read as the model's members.
 */
@ApplicationScoped
public class SqsCloudTrailEvents implements CloudTrailEventSource {

    private static final Logger LOG = Logger.getLogger(SqsCloudTrailEvents.class);
    private static final String EVENT_SOURCE = ServicePrincipals.of("sqs");
    private static final String QUEUE_TYPE = "AWS::SQS::Queue";
    private static final Set<String> MESSAGE_SENDS = Set.of("SendMessage", "SendMessageBatch");

    private final CloudTrailService cloudTrail;
    private final RequestContext requestContext;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public SqsCloudTrailEvents(CloudTrailService cloudTrail, RequestContext requestContext,
                               CurrentVertxRequest currentRequest, ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.requestContext = requestContext;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
    }

    /** Whether CloudTrail records {@code action} as a management event. */
    static boolean isManagementEvent(String action) {
        return CloudTrailEventCatalog.of("sqs").isManagementEvent(action);
    }

    /** Whether CloudTrail records {@code action} as read-only. */
    static boolean isReadOnly(String action) {
        return CloudTrailEventCatalog.of("sqs").isReadOnly(action);
    }

    /**
     * Records the JSON call {@code response} answered, or that failed with {@code error} when it is
     * set, as the caller the request was signed by.
     */
    void record(String action, JsonNode request, String region, Response response, AwsException error) {
        if (CloudTrailEventCatalog.of("sqs").isDataEvent(action)) {
            recordData(action, request, region, response, error);
            return;
        }
        if (!isManagementEvent(action)) {
            return;
        }
        try {
            CloudTrailShapes shapes = CloudTrailShapes.of("sqs");
            boolean answered = error == null && response != null && response.getStatus() < 400;
            ObjectNode result = answered && !isReadOnly(action) && response.getEntity() != null
                    ? shapes.result(action, mapper.valueToTree(response.getEntity())) : null;
            cloudTrail.emitManagementEvent(event(action, shapes.requestParameters(action, request),
                    requestContext.getAccessKeyId(), region, request(currentRequest.getCurrent()), result,
                    error == null ? null : error.jsonType(), error == null ? null : error.getMessage(),
                    answered ? resources(action, region, response) : null));
        } catch (RuntimeException e) {
            // The call is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail call {0}", action);
        }
    }

    /**
     * Records {@code action}, which a service made in process with {@code request} for the current scope's caller,
     * such as the role session an EventBridge rule sends a message with ({@link RequestScopes#runOnBehalf}), which
     * CloudTrail renders it as: answered with {@code answer}, or failed with {@code error} when it is set.
     */
    public void recordInProcess(String action, JsonNode request, String region, JsonNode answer, AwsException error) {
        record(action, request, region, error == null ? Response.ok(answer).build() : null, error);
    }

    private void recordData(String action, JsonNode request, String region, Response response,
                            AwsException error) {
        try {
            CloudTrailShapes shapes = CloudTrailShapes.of("sqs");
            boolean answered = error == null && response != null && response.getStatus() < 400;
            ObjectNode result = answered && !isReadOnly(action) && response.getEntity() != null
                    ? shapes.result(action, mapper.valueToTree(response.getEntity())) : null;
            HttpServerRequest current = request(currentRequest.getCurrent());
            cloudTrail.emitDataEvent(new CloudTrailService.DataEventInput(EVENT_SOURCE, action, region,
                    requestContext.getAccessKeyId(), hideMessages(action, shapes.requestParameters(action, request)),
                    result, isReadOnly(action), current == null ? null : RequestSourceAddress.of(current),
                    current == null ? null : current.getHeader("User-Agent"),
                    error == null ? null : error.jsonType(), error == null ? null : error.getMessage(),
                    List.of(queue(action, request, region)), null));
        } catch (RuntimeException e) {
            // The call is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail call {0}", action);
        }
    }

    /**
     * {@code parameters} without what a message carries: the guide's {@code SendMessage} example records
     * {@code "messageBody": "HIDDEN_DUE_TO_SECURITY_REASONS"}, and records of 2026 record a sent message's
     * {@code messageAttributes} as {@code {}} and a receive's {@code "messageAttributeNames": ["All"]} as
     * {@code ["HIDDEN_DUE_TO_SECURITY_REASONS"]}.
     */
    private static ObjectNode hideMessages(String action, ObjectNode parameters) {
        if (parameters == null) {
            return null;
        }
        if (MESSAGE_SENDS.contains(action)) {
            hideMessage(parameters);
            for (JsonNode entry : parameters.path("entries")) {
                if (entry instanceof ObjectNode message) {
                    hideMessage(message);
                }
            }
        }
        if ("ReceiveMessage".equals(action) && parameters.path("messageAttributeNames") instanceof ArrayNode names) {
            for (int i = 0; i < names.size(); i++) {
                names.set(i, CloudTrailShapes.HIDDEN);
            }
        }
        return parameters;
    }

    private static void hideMessage(ObjectNode message) {
        if (message.has("messageBody")) {
            message.put("messageBody", CloudTrailShapes.HIDDEN);
        }
        if (message.has("messageAttributes")) {
            message.putObject("messageAttributes");
        }
    }

    /**
     * The queue a data plane call acts on, by its {@code QueueUrl}, or by its {@code QueueName} and owner for
     * {@code GetQueueUrl}; every queue of the account for {@code ListQueues}.
     */
    private CloudTrailService.DataEventResource queue(String action, JsonNode request, String region) {
        String account = requestContext.getAccountId();
        String partition = AwsRegions.partitionFor(region);
        String arn;
        if ("ListQueues".equals(action)) {
            arn = new AwsArnUtils.Arn(partition, "sqs", region, account, "*").toString();
        } else if ("GetQueueUrl".equals(action)) {
            String owner = JsonNodes.asText(request.path("QueueOwnerAWSAccountId"), account);
            arn = new AwsArnUtils.Arn(partition, "sqs", region, owner,
                    JsonNodes.asText(request.path("QueueName"), "")).toString();
        } else {
            arn = SqsService.queueArn(JsonNodes.asText(request.path("QueueUrl"), ""), partition, region, account);
        }
        return new CloudTrailService.DataEventResource(AwsArnUtils.accountOrDefault(arn, account), QUEUE_TYPE, arn);
    }

    @Override
    public String credentialScope() {
        return "sqs";
    }

    /**
     * The record of a call IAM enforcement refused with {@code refusal} before SQS ran it, with
     * {@code "requestParameters": null} as AWS records an authorization refusal and, as {@link #REFUSED}, the
     * message the refusal answered with; null for a call that is not a management event.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        if (!isManagementEvent(operation)) {
            return null;
        }
        return event(operation, null, accessKeyId, region, request(routingContext), null, REFUSED,
                refusalMessage(refusal), null);
    }

    /**
     * The data event of a call IAM enforcement refused with {@code refusal} before SQS ran it, carrying
     * {@code AccessDenied}, the message the refusal answered with and {@code "requestParameters": null}, as SQS
     * records a refused management call and as records since 2024 of other services' refused data calls do, and
     * naming the queue the call was refused on, as those records name their resource; null for a call that is not
     * a data event.
     */
    @Override
    public CloudTrailService.DataEventInput refusedDataEvent(String operation, String accessKeyId, String region,
                                                             RoutingContext routingContext, Response refusal,
                                                             JsonNode request) {
        if (request == null || !CloudTrailEventCatalog.of("sqs").isDataEvent(operation)) {
            return null;
        }
        HttpServerRequest current = request(routingContext);
        return new CloudTrailService.DataEventInput(EVENT_SOURCE, operation, region, accessKeyId, null, null,
                isReadOnly(operation), current == null ? null : RequestSourceAddress.of(current),
                current == null ? null : current.getHeader("User-Agent"), REFUSED, refusalMessage(refusal),
                List.of(queue(operation, request, region)), null);
    }

    /** The queue a {@code CreateQueue} that {@code response} answered created; null for any other call. */
    private ArrayNode resources(String action, String region, Response response) {
        if (!"CreateQueue".equals(action) || response.getEntity() == null) {
            return null;
        }
        String queueUrl = JsonNodes.asText(mapper.valueToTree(response.getEntity()).path("QueueUrl"), null);
        if (queueUrl == null) {
            return null;
        }
        String arn = SqsService.queueArn(queueUrl, AwsRegions.partitionFor(region), region,
                requestContext.getAccountId());
        ArrayNode resources = mapper.createArrayNode();
        resources.addObject().put("accountId", AwsArnUtils.accountOrDefault(arn, "")).put("type", QUEUE_TYPE)
                .put("ARN", arn);
        return resources;
    }

    private static CloudTrailService.ManagementEventInput event(String action, ObjectNode requestParameters,
                                                                String accessKeyId, String region,
                                                                HttpServerRequest request, ObjectNode result,
                                                                String errorCode, String errorMessage,
                                                                ArrayNode resources) {
        String sourceIp = request == null ? null : RequestSourceAddress.of(request);
        String userAgent = request == null ? null : request.getHeader("User-Agent");
        return new CloudTrailService.ManagementEventInput(EVENT_SOURCE, action, region, accessKeyId,
                requestParameters, result, isReadOnly(action), sourceIp, userAgent, null, errorCode, errorMessage,
                resources);
    }

    private static HttpServerRequest request(RoutingContext routingContext) {
        return routingContext == null ? null : routingContext.request();
    }
}
