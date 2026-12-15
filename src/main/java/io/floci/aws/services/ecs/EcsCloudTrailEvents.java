package io.floci.aws.services.ecs;

import io.floci.aws.core.common.AccountResolver;
import io.floci.aws.core.common.AwsErrorResponse;
import io.floci.aws.core.common.AwsException;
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
import tools.jackson.databind.node.ObjectNode;

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.function.Supplier;

/**
 * Records Amazon ECS calls as CloudTrail management events: "Amazon Elastic Container Service logs all
 * Amazon ECS control plane operations as management events"
 * (https://docs.aws.amazon.com/AmazonECS/latest/developerguide/logging-using-cloudtrail.html). The data
 * events that page lists ({@code Poll}, {@code StartTelemetrySession}, {@code PutSystemLogEvents}) are
 * not calls Floci serves. Which calls are recorded, and which are read-only, is the vendored
 * {@code aws/ecs-cloudtrail-events.json} ({@link CloudTrailEventCatalog}): the calls Floci serves, and
 * AWS's Service Reference's access level.
 *
 * <p>A call is recorded whether it succeeds, fails, or is refused by IAM enforcement, a trail or not,
 * since event history keeps every management event. The record follows that page's {@code CreateCluster}
 * example: {@code eventSource} {@code ecs.amazonaws.com}, no {@code apiVersion}, and
 * {@code requestParameters} and {@code responseElements} the request's and the result's members as
 * botocore's model names and types them ({@code "clusterName"}, {@code "cluster": {"clusterArn", ...}}).
 * {@code responseElements} is null for a read-only call, as "For readOnly APIs, this field is null"
 * (https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html),
 * for a call that answers nothing and for a failed one. A failed call keeps its members under the
 * error's name ({@code ClusterNotFoundException}), and a refused one is {@code AccessDenied} with
 * {@code "requestParameters": null}, as records of 2024 to 2026 write them.
 */
@ApplicationScoped
public class EcsCloudTrailEvents implements CloudTrailEventSource {

    private static final Logger LOG = Logger.getLogger(EcsCloudTrailEvents.class);
    private static final String SERVICE = "ecs";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    /**
     * How an ECS record writes a call's members: a member botocore's model marks sensitive is written
     * {@code "HIDDEN_DUE_TO_SECURITY_REASONS"}, as RunTask records of 2025 write a container override's
     * {@code "environment"} and ExecuteCommand records of 2026 the session's {@code "tokenValue"}; a timestamp
     * is written in ISO 8601 to the second, as eventVersion 1.11 records of 2026 write a task definition's
     * {@code "registeredAt"} and a task's {@code "createdAt"} ({@code "2026-09-27T04:31:42Z"}).
     */
    private static final CloudTrailShapes.JsonStyle STYLE = new CloudTrailShapes.JsonStyle(false,
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC), CloudTrailShapes.HIDDEN);

    private final CloudTrailService cloudTrail;
    private final AccountResolver accounts;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public EcsCloudTrailEvents(CloudTrailService cloudTrail, AccountResolver accounts,
                               CurrentVertxRequest currentRequest, ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.accounts = accounts;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
    }

    /** Runs {@code call}, the call {@code action} signed with {@code authorization}, and records it. */
    public Response recorded(String action, JsonNode request, String region, String authorization,
                             Supplier<Response> call) {
        Response response;
        try {
            response = call.get();
        } catch (AwsException e) {
            record(action, request, region, accounts.extractAccessKeyId(authorization), null, e);
            throw e;
        }
        record(action, request, region, accounts.extractAccessKeyId(authorization), response, null);
        return response;
    }

    /**
     * Records {@code action}, which a service made in process with {@code request} for the current scope's caller,
     * such as the role session an EventBridge rule or a Step Functions execution runs a task with
     * ({@link RequestScopes#runOnBehalf}), which CloudTrail renders it as: answered with {@code answer}, or failed
     * with {@code error} when it is set. Outside such a scope the call is the service's own and is not recorded.
     */
    public void recordInProcess(String action, JsonNode request, String region, JsonNode answer,
                                AwsException error) {
        if (RequestScopes.invokedBy() == null) {
            return;
        }
        record(action, request, region, null,
                error == null ? Response.ok(answer).build() : null, error);
    }

    /**
     * Runs {@code call}, the call {@code action} a service makes in process with {@code request}, and records it as
     * {@link #recordInProcess} does.
     */
    public Response recordedInProcess(String action, JsonNode request, String region, Supplier<Response> call) {
        if (RequestScopes.invokedBy() == null) {
            return call.get();
        }
        return recorded(action, request, region, null, call);
    }

    private void record(String action, JsonNode request, String region, String accessKeyId, Response response,
                        AwsException error) {
        CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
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
                    accessKeyId, region, currentRequest.getCurrent(), result,
                    errorCode, errorMessage));
        } catch (RuntimeException e) {
            // The call is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail call {0}", action);
        }
    }

    @Override
    public String credentialScope() {
        return SERVICE;
    }

    /**
     * The record of a call IAM enforcement refused with {@code refusal} before ECS ran it, with
     * {@code "requestParameters": null} as AWS records an authorization refusal and the message the
     * refusal answered with; null for a call that is not a management event.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        if (!CloudTrailEventCatalog.of(SERVICE).isManagementEvent(operation)) {
            return null;
        }
        return event(operation, null, accessKeyId, region, routingContext, null, REFUSED, refusalMessage(refusal));
    }

    private static CloudTrailService.ManagementEventInput event(String action, ObjectNode requestParameters,
                                                                String accessKeyId, String region,
                                                                RoutingContext context, ObjectNode result,
                                                                String errorCode, String errorMessage) {
        HttpServerRequest request = context == null ? null : context.request();
        String sourceIp = request == null ? null : RequestSourceAddress.of(request);
        String userAgent = request == null ? null : request.getHeader("User-Agent");
        return new CloudTrailService.ManagementEventInput(EVENT_SOURCE, action, region, accessKeyId,
                requestParameters, result, CloudTrailEventCatalog.of(SERVICE).isReadOnly(action), sourceIp,
                userAgent, null, errorCode, errorMessage, false, null, null, null);
    }
}
