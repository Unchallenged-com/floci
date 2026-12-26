package io.floci.aws.services.bedrock;

import io.floci.aws.core.common.AccountResolver;
import io.floci.aws.core.common.AwsErrorResponse;
import io.floci.aws.core.common.AwsRequestIds;
import io.floci.aws.core.common.IamConditionContextResolver;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.common.RequestScopes;
import io.floci.aws.core.common.RequestSourceAddress;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.services.cloudtrail.CloudTrailEventCatalog;
import io.floci.aws.services.cloudtrail.CloudTrailService;
import io.floci.aws.services.cloudtrail.CloudTrailShapes;
import io.floci.aws.services.cloudtrail.ManagementEventSource;
import io.floci.aws.services.iam.IamActionRegistry;
import io.quarkus.vertx.http.runtime.CurrentVertxRequest;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.ext.web.RoutingContext;
import jakarta.annotation.Priority;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ContainerResponseFilter;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.StreamingOutput;
import jakarta.ws.rs.ext.Provider;
import org.jboss.logging.Logger;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

/**
 * Records Amazon Bedrock's calls as CloudTrail management events: "Amazon Bedrock logs Amazon Bedrock Runtime
 * API operations ({@code InvokeModel}, {@code InvokeModelWithResponseStream}, {@code Converse}, and
 * {@code ConverseStream}) as management events" and "the remainder of Amazon Bedrock API operations as
 * management events" (https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html).
 * A streamed answer that finishes adds its stream-completion event (below).
 * Which calls, and which are read-only, is the vendored {@code aws/bedrock-cloudtrail-events.json}
 * ({@link CloudTrailEventCatalog}): the calls Floci serves.
 *
 * <p>Both APIs are REST-JSON and signed for {@code bedrock}, so a call is told by its route. Its record is
 * written as the records of {@code InvokeModel} (2024), {@code ConverseStream} (2025),
 * {@code UpdateGuardrail}, {@code DeleteGuardrail} and {@code ListGuardrails} (2025) write it:
 * <ul>
 *   <li>under the call's own name, from {@code bedrock.amazonaws.com}, the runtime's calls too;</li>
 *   <li>a runtime call's {@code requestParameters} are the model it names, as sent ({@code "modelId"}: a model
 *   ID or an inference profile's ARN), and nothing of its body; a control plane call's are the members it
 *   carries in its path, its query and its body, named and typed as botocore's Amazon Bedrock model names and
 *   types them ({@code "guardrailIdentifier"}, {@code "maxResults": 1000}), a member the model marks
 *   sensitive written {@code "HIDDEN_DUE_TO_SECURITY_REASONS"} ({@code "name"}); null for a call that
 *   carries none;</li>
 *   <li>{@code responseElements} is the answer in the same form ({@code UpdateGuardrail}'s
 *   {@code "guardrailArn"}, {@code "updatedAt"} as sent), null for a read-only call, the runtime's included,
 *   for an answer that carries nothing ({@code DeleteGuardrail}) and for a failed call;</li>
 *   <li>a failed call keeps its members and is recorded under its error's type
 *   ({@code ValidationException}, as a failed {@code InvokeModel}'s record of 2024 is) with its message; one
 *   IAM enforcement refuses keeps its members too and is recorded as {@code AccessDenied} with the refusal's
 *   message.</li>
 * </ul>
 * A call is answered in the Region it is made in, so its record carries no {@code additionalEventData}: "If
 * a request was processed without being re-routed, then the additionalEventData will be absent from the
 * event" (https://aws.amazon.com/blogs/machine-learning/getting-started-with-cross-region-inference-in-amazon-bedrock/).
 *
 * <p>The call is read before IAM enforcement runs, so the record of a refusal can carry its members.
 *
 * <p>"When you call {@code InvokeModelWithResponseStream} or {@code ConverseStream}, Amazon Bedrock records an
 * additional CloudTrail event after the response stream finishes", an {@code AwsServiceEvent} that "carries the token
 * counts for the invocation" and "has the same {@code eventName}, {@code eventSource}, {@code userIdentity},
 * {@code sourceIPAddress}, and {@code userAgent} as the API call that produced it" (same guide). It is written as the
 * guide's example of 2026 writes it: read-only, its own {@code requestID}, the call's in
 * {@code serviceEventDetails.parentRequestId}, {@code AdditionalEventData.additionalEntries} with
 * {@code inferenceRegion}, {@code inputTokens} and {@code outputTokens}, and "no {@code requestParameters}": "The model
 * that was invoked is identified by the {@code AWS::Bedrock::Model} entry in the {@code resources} list"
 * ({@link BedrockService#invokedModelArn}). Floci answers in the Region called, which is the {@code inferenceRegion}.
 * The counts are the ones the stream itself reports ({@link BedrockStreamUsage}); a stream that ends on an exception or
 * reports none adds no event.
 */
@Provider
@Priority(Priorities.USER - 100)
public class BedrockCloudTrailEvents implements ContainerRequestFilter, ContainerResponseFilter,
        ManagementEventSource {

    private static final Logger LOG = Logger.getLogger(BedrockCloudTrailEvents.class);
    private static final String SERVICE = "bedrock";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    /** The routing context entry that holds the call a request makes until one record of it is written. */
    private static final String CALL = BedrockCloudTrailEvents.class.getName() + ".call";
    /** The runtime's calls, whose records carry the model they name and nothing of their body. */
    private static final Set<String> RUNTIME_CALLS = Set.of("InvokeModel", "InvokeModelWithResponseStream",
            "Converse", "ConverseStream");
    /** The runtime's calls whose finished stream adds a stream-completion event. */
    private static final Set<String> STREAMED_CALLS = Set.of("InvokeModelWithResponseStream", "ConverseStream");
    private static final String MODEL_RESOURCE_TYPE = "AWS::Bedrock::Model";
    private static final String MODEL_ID = "modelId";
    private static final CloudTrailShapes.JsonStyle STYLE =
            new CloudTrailShapes.JsonStyle(false, null, CloudTrailShapes.HIDDEN);

    private final CloudTrailService cloudTrail;
    private final BedrockService bedrock;
    private final AccountResolver accounts;
    private final RegionResolver regions;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public BedrockCloudTrailEvents(CloudTrailService cloudTrail, BedrockService bedrock, AccountResolver accounts,
                                   RegionResolver regions, CurrentVertxRequest currentRequest, ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.bedrock = bedrock;
        this.accounts = accounts;
        this.regions = regions;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
    }

    /** An Amazon Bedrock call a trail records, as its request carried it. */
    private record Call(String operation, Map<String, String> labels, MultivaluedMap<String, String> query,
                        JsonNode body) {
    }

    /** Notes the management call a request makes, with its members, before IAM enforcement and the controller. */
    @Override
    public void filter(ContainerRequestContext request) {
        if (!signedForBedrock(request.getHeaderString(HttpHeaders.AUTHORIZATION))) {
            return;
        }
        RoutingContext context = currentRequest.getCurrent();
        if (context == null) {
            return;
        }
        try {
            String operation = IamActionRegistry.routedOperation(SERVICE, request);
            if (!CloudTrailEventCatalog.of(SERVICE).isManagementEvent(operation)) {
                return;
            }
            Map<String, String> labels = IamActionRegistry.pathLabels(SERVICE, request);
            // A runtime call's body is the model's prompt, which its record does not carry.
            Call call = RUNTIME_CALLS.contains(operation) ? new Call(operation, labels, null, null)
                    : new Call(operation, labels, request.getUriInfo().getQueryParameters(),
                            json(IamConditionContextResolver.bufferEntity(request)));
            context.put(CALL, call);
        } catch (RuntimeException e) {
            // The call is served either way; a record that could not be prepared is logged, not raised.
            LOG.warnv(e, "Failed to read the Amazon Bedrock call for CloudTrail");
        }
    }

    /** Records the call {@link #filter(ContainerRequestContext)} noted, as {@code response} answered it. */
    @Override
    public void filter(ContainerRequestContext request, ContainerResponseContext response) {
        RoutingContext context = currentRequest.getCurrent();
        if (context == null || !(context.remove(CALL) instanceof Call call)) {
            return;
        }
        try {
            CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
            boolean readOnly = catalog.isReadOnly(call.operation());
            String errorCode = null;
            String errorMessage = null;
            ObjectNode result = null;
            if (response.getStatus() >= 400) {
                JsonNode error = answer(response.getEntity());
                errorCode = error == null ? null : JsonNodes.asText(error.path("__type"), null);
                errorMessage = error == null ? null : JsonNodes.asText(error.path("message"), null);
            } else if (!readOnly) {
                result = CloudTrailShapes.of(SERVICE).result(call.operation(), answer(response.getEntity()), STYLE);
            }
            String authorization = request.getHeaderString(HttpHeaders.AUTHORIZATION);
            CloudTrailService.ManagementEventInput record = new CloudTrailService.ManagementEventInput(EVENT_SOURCE,
                    catalog.eventName(call.operation()), regions.resolveRegionFromAuth(authorization),
                    accounts.extractAccessKeyId(authorization), requestParameters(call), result, readOnly,
                    sourceIp(context), userAgent(context), null, errorCode, errorMessage);
            cloudTrail.emitManagementEvent(record);
            if (STREAMED_CALLS.contains(call.operation()) && response.getStatus() == Response.Status.OK.getStatusCode()
                    && response.getEntity() instanceof StreamingOutput answer) {
                response.setEntity(new BedrockStreamUsage(answer, mapper, completion(record, call)),
                        response.getEntityAnnotations(), response.getMediaType());
            }
        } catch (RuntimeException e) {
            // The call is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail call {0}", call.operation());
        }
    }

    /**
     * Records the stream-completion event of the call {@code call} records, once its answer finishes. What it needs
     * of the request is read now, while the request is current, and the event is written as the caller's account.
     */
    private Consumer<BedrockStreamUsage.Usage> completion(
            CloudTrailService.ManagementEventInput call, Call noted) {
        String accountId = regions.getAccountId();
        String parentRequestId = AwsRequestIds.current();
        String modelId = noted.labels().get(MODEL_ID);
        ArrayNode resources = mapper.createArrayNode();
        if (modelId != null) {
            resources.addObject().put("type", MODEL_RESOURCE_TYPE)
                    .put("ARN", bedrock.invokedModelArn(modelId, call.region()));
        }
        CloudTrailService.ManagementEventInput event = new CloudTrailService.ManagementEventInput(EVENT_SOURCE,
                call.eventName(), call.region(), call.accessKeyId(), null, null, true, call.sourceIp(),
                call.userAgent(), AwsRequestIds.mint(), null, null, false, null, null, resources);
        return usage -> {
            try {
                ObjectNode details = mapper.createObjectNode().put("parentRequestId", parentRequestId);
                // The guide's example capitalizes this one key: "The AdditionalEventData key inside
                // serviceEventDetails is capitalized, unlike the camel-case keys around it."
                details.putObject("AdditionalEventData").putObject("additionalEntries")
                        .put("inferenceRegion", call.region())
                        .put("inputTokens", usage.inputTokens())
                        .put("outputTokens", usage.outputTokens());
                RequestScopes.runAs(accountId, call.region(), () -> cloudTrail.emitServiceEvent(event, details));
            } catch (RuntimeException e) {
                // The caller has its answer; an event that could not be written is logged, not raised.
                LOG.warnv(e, "Failed to record the stream-completion event of {0}", call.eventName());
            }
        };
    }

    @Override
    public String credentialScope() {
        return SERVICE;
    }

    /**
     * The record of a call IAM enforcement refused with {@code refusal} before Amazon Bedrock ran it: its
     * members, {@code AccessDenied} and the refusal's message; null for a call that is not a management event.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
        if (!catalog.isManagementEvent(operation)) {
            return null;
        }
        Object noted = routingContext == null ? null : routingContext.remove(CALL);
        ObjectNode parameters = noted instanceof Call call && call.operation().equals(operation)
                ? requestParameters(call) : null;
        return new CloudTrailService.ManagementEventInput(EVENT_SOURCE, catalog.eventName(operation), region,
                accessKeyId, parameters, null, catalog.isReadOnly(operation), sourceIp(routingContext),
                userAgent(routingContext), null, REFUSED, refusalMessage(refusal));
    }

    private ObjectNode requestParameters(Call call) {
        if (RUNTIME_CALLS.contains(call.operation())) {
            String modelId = call.labels().get(MODEL_ID);
            return modelId == null ? null : mapper.createObjectNode().put(MODEL_ID, modelId);
        }
        return CloudTrailShapes.of(SERVICE).requestParameters(call.operation(), call.labels(), call.query(),
                call.body(), STYLE);
    }

    /** The JSON a controller answered with, whatever form its entity takes; null when it answered nothing. */
    private JsonNode answer(Object entity) {
        if (entity == null) {
            return null;
        }
        if (entity instanceof AwsErrorResponse error) {
            return mapper.createObjectNode().put("__type", error.type()).put("message", error.message());
        }
        if (entity instanceof JsonNode node) {
            return node;
        }
        if (entity instanceof String text) {
            return text.isBlank() ? null : json(text.getBytes(StandardCharsets.UTF_8));
        }
        if (entity instanceof byte[] bytes) {
            return json(bytes);
        }
        return mapper.valueToTree(entity);
    }

    private JsonNode json(byte[] body) {
        if (body == null || body.length == 0) {
            return null;
        }
        try {
            return mapper.readTree(body);
        } catch (JacksonException e) {
            // A body that is not JSON carries no member the record reads.
            return null;
        }
    }

    private static boolean signedForBedrock(String authorization) {
        return authorization != null && authorization.contains("/" + SERVICE + "/aws4_request");
    }

    private static String sourceIp(RoutingContext context) {
        HttpServerRequest request = context == null ? null : context.request();
        return request == null ? null : RequestSourceAddress.of(request);
    }

    private static String userAgent(RoutingContext context) {
        HttpServerRequest request = context == null ? null : context.request();
        return request == null ? null : request.getHeader("User-Agent");
    }
}
