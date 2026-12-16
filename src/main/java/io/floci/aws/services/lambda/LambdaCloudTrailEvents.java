package io.floci.aws.services.lambda;

import io.floci.aws.core.common.AccountResolver;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsErrorResponse;
import io.floci.aws.core.common.AwsRegions;
import io.floci.aws.core.common.IamConditionContextResolver;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.common.RequestScopes;
import io.floci.aws.core.common.RequestSourceAddress;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.services.cloudtrail.CloudTrailEventCatalog;
import io.floci.aws.services.cloudtrail.CloudTrailEventSource;
import io.floci.aws.services.cloudtrail.CloudTrailService;
import io.floci.aws.services.cloudtrail.CloudTrailShapes;
import io.floci.aws.services.iam.IamActionRegistry;
import io.floci.aws.services.lambda.model.EventSourceMapping;
import io.floci.aws.services.lambda.model.InvocationType;
import io.floci.aws.services.lambda.model.LambdaFunction;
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
import jakarta.ws.rs.ext.Provider;
import org.jboss.logging.Logger;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Records Lambda's management calls as CloudTrail management events: "Lambda supports logging the
 * following actions as management events in CloudTrail log files"
 * (https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html). Which calls, which are
 * read-only and the name each record gives its call ({@code CreateFunction20150331}) are the vendored
 * {@code aws/lambda-cloudtrail-events.json} ({@link CloudTrailEventCatalog}).
 *
 * <p>Lambda's API is REST-JSON, so a call is told by its route, and its record is written here, around
 * the controller that serves it, once IAM enforcement has let it through:
 * <ul>
 *   <li>{@code requestParameters} are the members the call carries in its path, its query and its body,
 *   each with a lower first letter and typed as botocore's Lambda model types it
 *   ({@code "functionName"}, {@code "maxItems": 10000}), without the members the model marks sensitive:
 *   "The {@code Environment} and {@code ZipFile} parameters are omitted from the CloudTrail logs", so a
 *   record writes {@code "code": {}} and {@code "environment": {}}, as 2024 records of CreateFunction and
 *   UpdateFunctionConfiguration do. Those two always write {@code "environment": {}}: UpdateFunctionConfiguration's
 *   2024 record does for a request that sends no environment.</li>
 *   <li>UpdateFunctionCode's records (2024, 2023, 2022) name the function by its ARN whatever the request
 *   names it by, add its {@code fullyQualifiedArn} ({@code arnPrefix}, {@code relativeId} and an empty
 *   {@code functionQualifier}), and {@code "dryRun": false} when the request leaves it out.</li>
 *   <li>{@code responseElements} is the call's answer in the same form, null for a read-only call, a call
 *   that answers nothing (DeleteFunction, RemovePermission) and a failed one. A function's configuration
 *   always writes {@code "environment": {}}, as the CreateFunction, UpdateFunctionCode and
 *   UpdateFunctionConfiguration records do for functions without one. A member the model types as a timestamp,
 *   which Lambda answers in epoch seconds, is written with a comma after the year, as eventVersion 1.11 records of
 *   2026 write an event source mapping's {@code "lastModified": "Sep 15, 2026, 2:09:01 PM"}; the dates Lambda answers
 *   as text, such as a function's {@code lastModified}, are written as answered, as the same records write them.</li>
 *   <li>PublishLayerVersion's record (2026) carries {@code "additionalEventData": {"signatureStatus": "VALID"}}.</li>
 *   <li>A failed call keeps its members and is recorded under its error's type
 *   ({@code ResourceNotFoundException}, 2026); one IAM enforcement refuses is recorded as
 *   {@code AccessDenied} with {@code "requestParameters": null}, as 2024 records of refused
 *   AddPermission, CreateFunction and UpdateFunctionCode calls show.</li>
 * </ul>
 *
 * <p>{@code Invoke}, the guide's data event of the {@code AWS::Lambda::Function} resource type, is recorded as a data
 * event ({@link CloudTrailService#emitDataEvent}) for the trails whose selectors select the function, as records of
 * 2026 show it: {@code requestParameters} the function's ARN, followed by the qualifier the call names, the
 * invocation type when the call names one and its {@code Qualifier}, and never the payload;
 * {@code "responseElements": null}; {@code additionalEventData} the version that ran, as
 * {@code functionVersion} ({@code ...:function:name:$LATEST}, an alias's version), with
 * {@code "customerEniId": ""} for a synchronous invocation; and the unqualified function in {@code resources}. A
 * call Lambda refuses or fails is not recorded: no record of 2024 on shows one but a payload that is not JSON, which
 * Floci does not refuse. The record carries the request ID the call was answered with.
 *
 * <p>Lambda records the invocations it makes itself as its own ({@code "type": "AWSService", "invokedBy":
 * "lambda.amazonaws.com"}), as records of 2026 show them, each naming the source of the invocation in
 * {@code sourceArn}, with {@code "logType": "None"}, {@code "contentType": "application/json"} and the account in
 * {@code sourceAccount}:
 * <ul>
 *   <li>{@link #recordInvokeExecution}: each attempt to run an asynchronous invocation is an {@code InvokeExecution}
 *   under the request ID of the {@code Invoke} that queued it, naming the function as that call named it, in
 *   {@code functionName} and {@code sourceArn} both.</li>
 *   <li>{@link #recordMappingInvoke}: each batch an event source mapping delivers is an {@code Invoke} of type
 *   {@code RequestResponse} whose {@code sourceArn} is the mapping's ARN.</li>
 * </ul>
 * Their {@code additionalEventData} carries {@code "customerEniId": ""} when the function ran, which an attempt
 * that found the function's concurrency in use did not.
 */
@Provider
@Priority(Priorities.USER + 100)
public class LambdaCloudTrailEvents implements ContainerRequestFilter, ContainerResponseFilter, CloudTrailEventSource {

    private static final Logger LOG = Logger.getLogger(LambdaCloudTrailEvents.class);
    private static final String SERVICE = "lambda";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    private static final String CALL = LambdaCloudTrailEvents.class.getName() + ".call";
    /** The calls that answer with a function's configuration, which a record writes with {@code "environment": {}}. */
    private static final Set<String> CONFIGURATION_ANSWERS = Set.of("CreateFunction", "PublishVersion",
            "UpdateFunctionCode", "UpdateFunctionConfiguration");
    /** The calls whose {@code requestParameters} always carry {@code "environment": {}}. */
    private static final Set<String> ENVIRONMENT_REQUESTS = Set.of("CreateFunction", "UpdateFunctionConfiguration");
    /** How a record writes a call's answer: a timestamp with a comma after the year. */
    private static final CloudTrailShapes.JsonStyle RESULT_STYLE = new CloudTrailShapes.JsonStyle(false,
            CloudTrailShapes.RECORD_TIMESTAMP_WITH_COMMA);

    private static final String FUNCTION_TYPE = "AWS::Lambda::Function";
    private static final String REQUEST_ID = "X-Amz-Request-Id";

    private final CloudTrailService cloudTrail;
    private final AccountResolver accounts;
    private final RegionResolver regions;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public LambdaCloudTrailEvents(CloudTrailService cloudTrail, AccountResolver accounts, RegionResolver regions,
                                  CurrentVertxRequest currentRequest, ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.accounts = accounts;
        this.regions = regions;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
    }

    /** A Lambda call a trail records, as its request carried it. */
    private record Call(String operation, Map<String, String> labels, MultivaluedMap<String, String> query,
                        JsonNode body) {
    }

    /**
     * Notes the management call a request makes, with its members, before its controller reads them. A request
     * IAM enforcement refused never reaches here: its record is {@link #refused}'s.
     */
    @Override
    public void filter(ContainerRequestContext request) {
        if (!signedForLambda(request.getHeaderString(HttpHeaders.AUTHORIZATION))) {
            return;
        }
        try {
            String operation = IamActionRegistry.routedOperation(SERVICE, request);
            if (CloudTrailEventCatalog.of(SERVICE).isDataEvent(operation)) {
                // The payload is never recorded, so the body is left unread.
                request.setProperty(CALL, new Call(operation, IamActionRegistry.pathLabels(SERVICE, request),
                        request.getUriInfo().getQueryParameters(), null));
                return;
            }
            if (!CloudTrailEventCatalog.of(SERVICE).isManagementEvent(operation)) {
                return;
            }
            byte[] body = IamConditionContextResolver.bufferEntity(request);
            request.setProperty(CALL, new Call(operation, IamActionRegistry.pathLabels(SERVICE, request),
                    request.getUriInfo().getQueryParameters(), json(body)));
        } catch (RuntimeException e) {
            // The call is served either way; a record that could not be prepared is logged, not raised.
            LOG.warnv(e, "Failed to read the Lambda call for CloudTrail");
        }
    }

    /** Records the call {@link #filter(ContainerRequestContext)} noted, as {@code response} answered it. */
    @Override
    public void filter(ContainerRequestContext request, ContainerResponseContext response) {
        if (!(request.getProperty(CALL) instanceof Call call)) {
            return;
        }
        if (CloudTrailEventCatalog.of(SERVICE).isDataEvent(call.operation())) {
            recordInvoke(call, request, response);
            return;
        }
        try {
            CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
            CloudTrailShapes shapes = CloudTrailShapes.of(SERVICE);
            String operation = call.operation();
            JsonNode answer = answer(response.getEntity());
            String errorCode = null;
            String errorMessage = null;
            if (response.getStatus() >= 400) {
                errorCode = answer == null ? null : JsonNodes.asText(answer.path("__type"), null);
                errorMessage = answer == null ? null : JsonNodes.asText(answer.path("message"), null);
            }
            ObjectNode parameters = shapes.requestParameters(operation, call.labels(), call.query(), call.body(),
                    CloudTrailShapes.JsonStyle.AS_SENT);
            parameters = requestParameters(operation, parameters, errorCode == null ? answer : null);
            ObjectNode result = null;
            if (errorCode == null && !catalog.isReadOnly(operation)) {
                result = shapes.result(operation, answer, RESULT_STYLE);
                if (result != null && CONFIGURATION_ANSWERS.contains(operation) && !result.has("environment")) {
                    result.putObject("environment");
                }
            }
            ObjectNode additional = null;
            if (errorCode == null && "PublishLayerVersion".equals(operation)) {
                additional = mapper.createObjectNode().put("signatureStatus", "VALID");
            }
            String authorization = request.getHeaderString(HttpHeaders.AUTHORIZATION);
            RoutingContext context = currentRequest.getCurrent();
            cloudTrail.emitManagementEvent(new CloudTrailService.ManagementEventInput(EVENT_SOURCE,
                    catalog.eventName(operation), regions.resolveRegionFromAuth(authorization),
                    accounts.extractAccessKeyId(authorization), parameters, result, catalog.isReadOnly(operation),
                    sourceIp(context), userAgent(context), null, errorCode, errorMessage, false, null, additional,
                    null));
        } catch (RuntimeException e) {
            // The call is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail call {0}", call.operation());
        }
    }

    /**
     * Records the {@code Invoke} {@code response} answered, naming the function the call's path names and the
     * version the answer's {@code X-Amz-Executed-Version} says ran.
     */
    private void recordInvoke(Call call, ContainerRequestContext request, ContainerResponseContext response) {
        if (response.getStatus() >= 400) {
            return;
        }
        try {
            String authorization = request.getHeaderString(HttpHeaders.AUTHORIZATION);
            String region = regions.resolveRegionFromAuth(authorization);
            String reference = call.labels().get("FunctionName");
            String queryQualifier = call.query().getFirst("Qualifier");
            LambdaArnUtils.ResolvedFunctionRef named = LambdaArnUtils.resolve(reference);
            String functionRegion = named.region() != null ? named.region() : region;
            String functionArn = new AwsArnUtils.Arn(AwsRegions.partitionFor(functionRegion), "lambda", functionRegion,
                    named.account() != null ? named.account() : regions.getAccountId(),
                    "function:" + named.name()).toString();
            String qualifier = queryQualifier != null ? queryQualifier : named.qualifier();
            String invocationType = request.getHeaderString("X-Amz-Invocation-Type");

            ObjectNode parameters = mapper.createObjectNode()
                    .put("functionName", qualifier == null ? functionArn : functionArn + ":" + qualifier);
            if (invocationType != null) {
                parameters.put("invocationType", invocationType);
            }
            if (queryQualifier != null) {
                parameters.put("qualifier", queryQualifier);
            }
            ObjectNode additional = mapper.createObjectNode();
            if (InvocationType.parse(invocationType) == InvocationType.RequestResponse) {
                additional.put("customerEniId", "");
            }
            Object executed = response.getHeaders().getFirst("X-Amz-Executed-Version");
            if (executed != null) {
                additional.put("functionVersion", functionArn + ":" + executed);
            }
            RoutingContext context = currentRequest.getCurrent();
            Object requestId = response.getHeaders().getFirst(REQUEST_ID);
            cloudTrail.emitDataEvent(new CloudTrailService.DataEventInput(EVENT_SOURCE, call.operation(), region,
                    accounts.extractAccessKeyId(authorization), parameters, null, false, sourceIp(context),
                    userAgent(context), null, null, List.of(function(functionArn)), null,
                    additional.isEmpty() ? null : additional, null, requestId == null ? null : requestId.toString(),
                    null));
        } catch (RuntimeException e) {
            // The call is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail call {0}", call.operation());
        }
    }

    /**
     * Records one attempt to run the asynchronous invocation the {@code Invoke} answered with {@code requestId}
     * queued, of the version {@code fn} of the function, named as the call named it ({@code invokedQualifier}).
     * {@code ran} is false for an attempt that found the function's concurrency in use.
     */
    public void recordInvokeExecution(LambdaFunction fn, String invokedQualifier, String requestId, boolean ran) {
        String functionArn = unqualifiedArn(fn);
        String invoked = invokedQualifier == null ? functionArn : functionArn + ":" + invokedQualifier;
        ObjectNode parameters = mapper.createObjectNode().put("functionName", invoked).put("sourceArn", invoked);
        recordInvocation(fn, functionArn, "InvokeExecution", parameters, requestId, ran);
    }

    /** Records the {@code Invoke} with which the event source mapping {@code esm} delivered a batch to {@code fn}. */
    public void recordMappingInvoke(EventSourceMapping esm, LambdaFunction fn) {
        String functionArn = unqualifiedArn(fn);
        ObjectNode parameters = mapper.createObjectNode()
                .put("functionName", esm.getFunctionArn() != null ? esm.getFunctionArn() : functionArn)
                .put("invocationType", InvocationType.RequestResponse.name())
                .put("sourceArn", LambdaArnUtils.eventSourceMappingArn(esm.getRegion(), esm.getAccountId(),
                        esm.getUuid()));
        recordInvocation(fn, functionArn, "Invoke", parameters, null, true);
    }

    private void recordInvocation(LambdaFunction fn, String functionArn, String eventName, ObjectNode parameters,
                                  String requestId, boolean ran) {
        try {
            AwsArnUtils.Arn arn = AwsArnUtils.parse(functionArn);
            parameters.put("logType", "None").put("contentType", "application/json")
                    .put("sourceAccount", arn.accountId());
            ObjectNode additional = mapper.createObjectNode();
            if (ran) {
                additional.put("customerEniId", "");
            }
            additional.put("functionVersion", functionArn + ":" + fn.getVersion());
            RequestScopes.runAs(arn.accountId(), arn.region(), () -> cloudTrail.emitDataEvent(
                    CloudTrailService.DataEventInput.byService(EVENT_SOURCE, EVENT_SOURCE, eventName, arn.region(),
                            parameters, false, List.of(function(functionArn)), additional, requestId)));
        } catch (RuntimeException e) {
            // The invocation runs either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail call {0} of {1}", eventName, functionArn);
        }
    }

    /** The function a version or an alias belongs to, by its ARN without a qualifier. */
    private static String unqualifiedArn(LambdaFunction fn) {
        LambdaArnUtils.ResolvedFunctionRef named = LambdaArnUtils.resolve(fn.getFunctionArn());
        return new AwsArnUtils.Arn(AwsRegions.partitionFor(named.region()), "lambda", named.region(),
                named.account(), "function:" + named.name()).toString();
    }

    private CloudTrailService.DataEventResource function(String functionArn) {
        return new CloudTrailService.DataEventResource(
                AwsArnUtils.accountOrDefault(functionArn, regions.getAccountId()), FUNCTION_TYPE, functionArn);
    }

    @Override
    public String credentialScope() {
        return SERVICE;
    }

    /**
     * The record of a call IAM enforcement refused with {@code refusal} before Lambda ran it, with
     * {@code "requestParameters": null} as the 2024 records of refused Lambda calls show and the code and
     * message the refusal answered with; null for a call that is not a management event.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
        if (!catalog.isManagementEvent(operation)) {
            return null;
        }
        return new CloudTrailService.ManagementEventInput(EVENT_SOURCE, catalog.eventName(operation), region,
                accessKeyId, null, null, catalog.isReadOnly(operation), sourceIp(routingContext),
                userAgent(routingContext), null, REFUSED, refusalMessage(refusal));
    }

    /**
     * {@code parameters} with what a record of {@code operation} adds to the request's members:
     * UpdateFunctionCode's function ARN, {@code fullyQualifiedArn} and default {@code dryRun}, read from the
     * function's ARN in {@code answer}, and CreateFunction's and UpdateFunctionConfiguration's environment.
     */
    private ObjectNode requestParameters(String operation, ObjectNode parameters, JsonNode answer) {
        ObjectNode read = parameters == null ? mapper.createObjectNode() : parameters;
        if (ENVIRONMENT_REQUESTS.contains(operation) && !read.has("environment")) {
            read.putObject("environment");
        }
        if ("UpdateFunctionCode".equals(operation)) {
            String[] arn = answer == null ? new String[0] : JsonNodes.asText(answer.path("FunctionArn"), "").split(":");
            if (arn.length >= 7) {
                String unqualified = String.join(":", arn[0], arn[1], arn[2], arn[3], arn[4], arn[5], arn[6]);
                ObjectNode qualified = read.putObject("fullyQualifiedArn");
                qualified.putObject("arnPrefix").put("partition", arn[1]).put("region", arn[3]).put("account", arn[4]);
                qualified.putObject("relativeId").put("functionName", arn[6]);
                qualified.putObject("functionQualifier");
                read.put("functionName", unqualified);
            }
            if (!read.has("dryRun")) {
                read.put("dryRun", false);
            }
        }
        return read.isEmpty() ? null : read;
    }

    /** The JSON a controller answered with, whatever form its entity takes; null when it answered nothing. */
    private JsonNode answer(Object entity) {
        if (entity == null) {
            return null;
        }
        if (entity instanceof AwsErrorResponse error) {
            return mapper.createObjectNode().put("__type", error.type()).put("message", error.message());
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

    /** Whether a request is signed for Lambda, whose routes another service's requests never take. */
    private static boolean signedForLambda(String authorization) {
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
