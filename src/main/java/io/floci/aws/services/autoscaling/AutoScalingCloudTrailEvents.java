package io.floci.aws.services.autoscaling;

import io.floci.aws.core.common.AccountResolver;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.RequestSourceAddress;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.core.common.XmlParser;
import io.floci.aws.services.autoscaling.model.AutoScalingGroup;
import io.floci.aws.services.cloudtrail.CloudTrailEventCatalog;
import io.floci.aws.services.cloudtrail.CloudTrailEventSource;
import io.floci.aws.services.cloudtrail.CloudTrailService;
import io.floci.aws.services.cloudtrail.CloudTrailShapes;
import io.quarkus.vertx.http.runtime.CurrentVertxRequest;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Records Amazon EC2 Auto Scaling calls as CloudTrail management events: "Amazon EC2 Auto Scaling logs all
 * Auto Scaling control plane operations as management events"
 * (https://docs.aws.amazon.com/autoscaling/ec2/userguide/logging-using-cloudtrail.html). Which calls are
 * recorded, the ones Floci serves, and which are read-only, the Service Reference's access level, is the
 * vendored {@code aws/autoscaling-cloudtrail-events.json} ({@link CloudTrailEventCatalog}).
 *
 * <p>A call is recorded whether it succeeds, fails, or is refused by IAM enforcement, a trail or not, since
 * event history keeps every management event. The record follows the guide's CreateLaunchConfiguration
 * example and records of 2026: {@code eventSource} {@code autoscaling.amazonaws.com}, no {@code apiVersion},
 * no {@code resources}, {@code requestParameters} the request's members as botocore's model names and types
 * them ({@code "vPCZoneIdentifier"}, {@code "instanceIds": [...]}), and {@code responseElements} the result's,
 * a timestamp in ISO 8601 to the second, null for a read-only call, for a call that answers nothing and for
 * a failed one. A call that creates, updates or deletes a group carries the group's ID, the UUID its ARN
 * holds, as {@code "additionalEventData": {"GroupId": ...}} when it succeeds.
 *
 * <p>A failed call keeps its members under its error's shape name ({@code AlreadyExists} as
 * {@code AlreadyExistsFault}), a {@code ValidationError} as {@code ValidationException}, as records of 2026
 * write them; a request the model's constraints refuse ("1 validation error detected: ...") is recorded
 * with {@code "requestParameters": null}, as those records show it. A refused one is {@code AccessDenied},
 * with {@code "requestParameters": null}.
 *
 * <p>No record shows a launch configuration's {@code userData}, and the model does not mark it sensitive:
 * it is left out rather than guessed.
 */
@ApplicationScoped
public class AutoScalingCloudTrailEvents implements CloudTrailEventSource {

    private static final Logger LOG = Logger.getLogger(AutoScalingCloudTrailEvents.class);
    private static final String SERVICE = "autoscaling";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    /** A timestamp as records of 2026 write one in a result ({@code "startTime": "2026-09-27T10:33:10Z"}). */
    private static final DateTimeFormatter TIMESTAMPS =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC);
    /** The calls whose record carries the group's ID when they succeed, as records of 2026 show. */
    private static final Set<String> GROUP_CALLS = Set.of("CreateAutoScalingGroup", "UpdateAutoScalingGroup",
            "DeleteAutoScalingGroup");
    /** The message of a request the model's constraints refuse, whose record carries no members. */
    private static final Pattern CONSTRAINT_VIOLATION = Pattern.compile("\\d+ validation errors? detected:.*",
            Pattern.DOTALL);

    private final CloudTrailService cloudTrail;
    private final AccountResolver accounts;
    private final CurrentVertxRequest currentRequest;
    private final AutoScalingService autoScaling;
    private final ObjectMapper mapper;

    @Inject
    public AutoScalingCloudTrailEvents(CloudTrailService cloudTrail, AccountResolver accounts,
                                       CurrentVertxRequest currentRequest, AutoScalingService autoScaling,
                                       ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.accounts = accounts;
        this.currentRequest = currentRequest;
        this.autoScaling = autoScaling;
        this.mapper = mapper;
    }

    /** Runs {@code call}, the Auto Scaling call {@code action} signed with {@code authorization}, and records it. */
    public Response recorded(String action, MultivaluedMap<String, String> params, String region,
                             String authorization, Supplier<Response> call) {
        CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
        if (!catalog.isManagementEvent(action)) {
            return call.get();
        }
        // A deleted group's ID is read before the call removes it.
        String groupIdBefore = null;
        try {
            groupIdBefore = "DeleteAutoScalingGroup".equals(action) ? groupId(params, region) : null;
        } catch (RuntimeException e) {
            LOG.warnv(e, "Failed to read the group of CloudTrail call {0}", action);
        }
        Response response = call.get();
        try {
            String xml = response.getEntity() instanceof String text ? text : "";
            CloudTrailShapes shapes = CloudTrailShapes.of(SERVICE);
            String errorCode = null;
            String errorMessage = null;
            ObjectNode requestParameters = shapes.requestParameters(action, params);
            ObjectNode result = null;
            ObjectNode additional = null;
            if (response.getStatus() >= 400) {
                String code = XmlParser.extractFirst(xml, "Code", null);
                errorCode = "ValidationError".equals(code) ? "ValidationException" : shapes.recordedErrorCode(code);
                errorMessage = XmlParser.extractFirst(xml, "Message", null);
                if (errorMessage != null && CONSTRAINT_VIOLATION.matcher(errorMessage).matches()) {
                    requestParameters = null;
                }
            } else {
                if (!catalog.isReadOnly(action)) {
                    result = shapes.result(action, xml, TIMESTAMPS);
                }
                if (GROUP_CALLS.contains(action)) {
                    String groupId = groupIdBefore != null ? groupIdBefore : groupId(params, region);
                    if (groupId != null) {
                        additional = mapper.createObjectNode().put("GroupId", groupId);
                    }
                }
            }
            if (requestParameters != null && "CreateLaunchConfiguration".equals(action)) {
                requestParameters.remove("userData");
            }
            cloudTrail.emitManagementEvent(event(action, requestParameters, accounts.extractAccessKeyId(authorization),
                    region, currentRequest.getCurrent(), result, XmlParser.extractFirst(xml, "RequestId", null),
                    errorCode, errorMessage, additional));
        } catch (RuntimeException e) {
            // The call is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail call {0}", action);
        }
        return response;
    }

    @Override
    public String credentialScope() {
        return SERVICE;
    }

    /**
     * The record of a call IAM enforcement refused with {@code refusal} before Auto Scaling ran it, with
     * {@code "requestParameters": null} and the message the refusal answered with; null for a call that is
     * not a management event.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        if (!CloudTrailEventCatalog.of(SERVICE).isManagementEvent(operation)) {
            return null;
        }
        String xml = refusal != null && refusal.getEntity() instanceof String body ? body : "";
        return event(operation, null, accessKeyId, region, routingContext, null,
                XmlParser.extractFirst(xml, "RequestId", null), REFUSED, refusalMessage(refusal), null);
    }

    /** The ID of the group the request names, the UUID its ARN holds; null when there is none. */
    private String groupId(MultivaluedMap<String, String> params, String region) {
        String name = params.getFirst("AutoScalingGroupName");
        if (name == null) {
            return null;
        }
        List<AutoScalingGroup> groups = autoScaling.describeAutoScalingGroups(region, List.of(name));
        if (groups.isEmpty() || groups.getFirst().getAutoScalingGroupArn() == null) {
            return null;
        }
        // The resource is autoScalingGroup:<uuid>:autoScalingGroupName/<name>.
        String resource = AwsArnUtils.parse(groups.getFirst().getAutoScalingGroupArn()).resource();
        String[] parts = resource.split(":", 3);
        return parts.length == 3 && "autoScalingGroup".equals(parts[0]) ? parts[1] : null;
    }

    private static CloudTrailService.ManagementEventInput event(String action, ObjectNode requestParameters,
                                                                String accessKeyId, String region,
                                                                RoutingContext context, ObjectNode result,
                                                                String requestId, String errorCode,
                                                                String errorMessage, ObjectNode additional) {
        HttpServerRequest request = context == null ? null : context.request();
        String sourceIp = request == null ? null : RequestSourceAddress.of(request);
        String userAgent = request == null ? null : request.getHeader("User-Agent");
        return new CloudTrailService.ManagementEventInput(EVENT_SOURCE, action, region, accessKeyId,
                requestParameters, result, CloudTrailEventCatalog.of(SERVICE).isReadOnly(action), sourceIp,
                userAgent, requestId, errorCode, errorMessage, false, null, additional, null);
    }
}
