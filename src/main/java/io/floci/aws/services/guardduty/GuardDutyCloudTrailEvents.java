package io.floci.aws.services.guardduty;

import io.floci.aws.services.cloudtrail.CloudTrailEventCatalog;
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
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * Records GuardDuty's calls as CloudTrail management events: "By default, CloudTrail logs all the GuardDuty
 * API operations provided in the Amazon GuardDuty API Reference as events in CloudTrail files"
 * (https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html). Which calls, and which are
 * read-only, is the vendored {@code aws/guardduty-cloudtrail-events.json} ({@link CloudTrailEventCatalog}): the
 * calls Floci serves.
 *
 * <p>GuardDuty's API is REST-JSON, so a call is told by its route. Its record is written as the records of
 * {@code CreateDetector}, {@code DeleteDetector}, {@code GetDetector}, {@code ListDetectors},
 * {@code UpdateDetector}, {@code DeleteMembers} and {@code DeletePublishingDestination} since 2024 write it:
 * <ul>
 *   <li>under the call's own name, from {@code guardduty.amazonaws.com};</li>
 *   <li>{@code requestParameters} are the members the call carries in its path, its query and its body, named
 *   as its JSON names them ({@code "detectorId"}, {@code "findingPublishingFrequency"}, {@code "accountIds"})
 *   and typed as botocore's GuardDuty model types them, without the members the model marks sensitive; null
 *   for a call that carries none ({@code ListDetectors});</li>
 *   <li>{@code responseElements} is the answer in the same form ({@code CreateDetector}'s
 *   {@code "detectorId"}), null for a read-only call and for an answer that carries nothing
 *   ({@code DeleteDetector});</li>
 *   <li>a call IAM enforcement refuses keeps its members and is recorded as {@code AccessDenied} with no
 *   {@code errorMessage}: the refusal's message is written as {@code "responseElements": {"message": ...}}
 *   for a write, and not at all for a read-only call.</li>
 * </ul>
 * A call that fails otherwise is not recorded: no record shows how GuardDuty writes one.
 *
 * <p>The record is written by {@link RestJsonCallRecorder}. The call is read before IAM enforcement runs, so the
 * record of a refusal can carry its members.
 */
@Provider
@Priority(Priorities.USER - 100)
public class GuardDutyCloudTrailEvents implements ContainerRequestFilter, ContainerResponseFilter,
        ManagementEventSource {

    private static final String SERVICE = "guardduty";

    private final RestJsonCallRecorder recorder;
    private final ObjectMapper mapper;

    @Inject
    public GuardDutyCloudTrailEvents(RestJsonCallRecorder recorder, ObjectMapper mapper) {
        this.recorder = recorder;
        this.mapper = mapper;
    }

    /** Notes the management call a request makes, with its members, before IAM enforcement and the controller. */
    @Override
    public void filter(ContainerRequestContext request) {
        recorder.note(SERVICE, request);
    }

    /** Records the call {@link #filter(ContainerRequestContext)} noted, as {@code response} answered it. */
    @Override
    public void filter(ContainerRequestContext request, ContainerResponseContext response) {
        if (response.getStatus() >= 400) {
            // No record shows how GuardDuty writes a call that failed.
            return;
        }
        recorder.record(SERVICE, request, response, CloudTrailShapes.JsonStyle.AS_SENT, draft -> { });
    }

    @Override
    public String credentialScope() {
        return SERVICE;
    }

    /**
     * The record of a call IAM enforcement refused with {@code refusal} before GuardDuty ran it: its members,
     * {@code AccessDenied}, and for a write the refusal's message as its {@code responseElements}, as the 2024
     * records of refused GuardDuty calls show; null for a call that is not a management event.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        RestJsonCallRecorder.Call call = recorder.noted(SERVICE, routingContext);
        ObjectNode parameters = call != null && call.operation().equals(operation) ? call.requestParameters() : null;
        String message = refusalMessage(refusal);
        ObjectNode answer = CloudTrailEventCatalog.of(SERVICE).isReadOnly(operation) || message == null ? null
                : mapper.createObjectNode().put("message", message);
        return recorder.refused(SERVICE, operation, accessKeyId, region, routingContext, parameters, answer, null);
    }
}
