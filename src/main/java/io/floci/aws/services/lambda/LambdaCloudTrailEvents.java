package io.floci.aws.services.lambda;

import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.services.cloudtrail.CloudTrailService;
import io.floci.aws.services.cloudtrail.CloudTrailShapes;
import io.floci.aws.services.cloudtrail.ManagementEventSource;
import io.floci.aws.services.cloudtrail.RestJsonCallRecorder;
import io.vertx.ext.web.RoutingContext;
import jakarta.annotation.Priority;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ContainerResponseFilter;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.util.Set;

/**
 * Records Lambda's management calls as CloudTrail management events: "Lambda supports logging the
 * following actions as management events in CloudTrail log files"
 * (https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html). Which calls, which are
 * read-only and the name each record gives its call ({@code CreateFunction20150331}) are the vendored
 * {@code aws/lambda-cloudtrail-events.json} ({@link CloudTrailEventCatalog}).
 *
 * <p>Lambda's API is REST-JSON, so a call is told by its route, and its record is written by
 * {@link RestJsonCallRecorder} around the controller that serves it, once IAM enforcement has let it through:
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
 *   UpdateFunctionConfiguration records do for functions without one.</li>
 *   <li>PublishLayerVersion's record (2026) carries {@code "additionalEventData": {"signatureStatus": "VALID"}}.</li>
 *   <li>A failed call keeps its members and is recorded under its error's type
 *   ({@code ResourceNotFoundException}, 2026); one IAM enforcement refuses is recorded as
 *   {@code AccessDenied} with {@code "requestParameters": null}, as 2024 records of refused
 *   AddPermission, CreateFunction and UpdateFunctionCode calls show.</li>
 * </ul>
 */
@Provider
@Priority(Priorities.USER + 100)
public class LambdaCloudTrailEvents implements ContainerRequestFilter, ContainerResponseFilter, ManagementEventSource {

    private static final String SERVICE = "lambda";
    /** The calls that answer with a function's configuration, which a record writes with {@code "environment": {}}. */
    private static final Set<String> CONFIGURATION_ANSWERS = Set.of("CreateFunction", "PublishVersion",
            "UpdateFunctionCode", "UpdateFunctionConfiguration");
    /** The calls whose {@code requestParameters} always carry {@code "environment": {}}. */
    private static final Set<String> ENVIRONMENT_REQUESTS = Set.of("CreateFunction", "UpdateFunctionConfiguration");

    private final RestJsonCallRecorder recorder;
    private final ObjectMapper mapper;

    @Inject
    public LambdaCloudTrailEvents(RestJsonCallRecorder recorder, ObjectMapper mapper) {
        this.recorder = recorder;
        this.mapper = mapper;
    }

    /**
     * Notes the management call a request makes, with its members, before its controller reads them. A request
     * IAM enforcement refused never reaches here: its record is {@link #refused}'s.
     */
    @Override
    public void filter(ContainerRequestContext request) {
        recorder.note(SERVICE, request);
    }

    /** Records the call {@link #filter(ContainerRequestContext)} noted, as {@code response} answered it. */
    @Override
    public void filter(ContainerRequestContext request, ContainerResponseContext response) {
        recorder.record(SERVICE, request, response, CloudTrailShapes.JsonStyle.AS_SENT, this::complete);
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
        return recorder.refused(SERVICE, operation, accessKeyId, region, routingContext, null, null,
                refusalMessage(refusal));
    }

    /** What a Lambda record adds to {@code draft}: the members and answers the class comment lists. */
    private void complete(RestJsonCallRecorder.Draft draft) {
        String operation = draft.call().operation();
        boolean failed = draft.errorCode() != null;
        draft.requestParameters(requestParameters(operation, draft.requestParameters(),
                failed ? null : draft.answer()));
        ObjectNode result = draft.responseElements();
        if (result != null && CONFIGURATION_ANSWERS.contains(operation) && !result.has("environment")) {
            result.putObject("environment");
        }
        if (!failed && "PublishLayerVersion".equals(operation)) {
            draft.additionalEventData(mapper.createObjectNode().put("signatureStatus", "VALID"));
        }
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
}
