package io.floci.aws.services.organizations;

import io.floci.aws.core.common.AwsErrorResponse;
import io.floci.aws.core.common.AwsPartition;
import io.floci.aws.core.common.AwsPartitions;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.common.RequestContext;
import io.floci.aws.core.common.RequestScopes;
import io.floci.aws.core.common.RequestSourceAddress;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.services.cloudtrail.CloudTrailEventCatalog;
import io.floci.aws.services.cloudtrail.CloudTrailEventSource;
import io.floci.aws.services.cloudtrail.CloudTrailService;
import io.floci.aws.services.cloudtrail.CloudTrailShapes;
import io.floci.aws.services.organizations.model.CreateAccountStatus;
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

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.Optional;

/**
 * Records Organizations' calls as CloudTrail management events: "All AWS Organizations actions are logged by
 * CloudTrail" (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_cloudtrail-integration.html).
 * Which calls, and which are read-only, is the vendored {@code aws/organizations-cloudtrail-events.json}
 * ({@link CloudTrailEventCatalog}): the calls Floci serves, read-only as AWS's Service Reference gives their
 * access level, as records of DescribeOrganization, ListAccounts and LeaveOrganization (2024) show them.
 *
 * <p>The record follows that page's examples and those records:
 * <ul>
 *   <li>{@code eventSource} {@code organizations.amazonaws.com}, recorded in the Region Organizations' endpoint
 *   signs for in the caller's partition ({@code us-east-1} in {@code aws}), as a global service's event,
 *   whatever Region the caller named: "You can view all CloudTrail information for AWS Organizations only in
 *   the US East (N. Virginia) Region";</li>
 *   <li>{@code requestParameters} are the request's members with a lower first letter ({@code "accountId"},
 *   {@code "parentId"}, {@code "target": {"type", "id"}}), and {@code responseElements} the answer in the same
 *   form ({@code "organizationalUnit"}, {@code "createAccountStatus"}), null for a read-only call and for a call
 *   that answers nothing ({@code CloseAccount});</li>
 *   <li>a member botocore's model marks sensitive is written {@code "****"}, as the CreateAccount example writes
 *   {@code email} and {@code accountName};</li>
 *   <li>a timestamp in an answer is written in ISO 8601 to the second, as the page's AcceptHandshake example of
 *   eventVersion 1.11 (2026) writes the handshake's {@code "requestedTimestamp": "2026-11-18T21:51:28Z"} and
 *   {@code expirationTimestamp}; its older call examples, and records of eventVersion 1.09 (2025), write
 *   {@code "Jul 23, 2025, 2:57:02 AM"};</li>
 *   <li>a failed call keeps its members and is recorded under its error's type, with its message and
 *   {@code "responseElements": null}, as the AttachPolicy example ({@code PolicyTypeNotEnabledException});</li>
 *   <li>a call IAM enforcement refuses is recorded as {@code AccessDenied} with {@code "requestParameters": null},
 *   as the 2024 records of refused DescribeOrganization, ListAccounts and LeaveOrganization calls show.</li>
 * </ul>
 * Every call is recorded in the account that made it ("CloudTrail will log events in the account that takes a
 * given action"), a trail or not, since event history keeps every management event.
 *
 * <p>The account creations and closures Floci completes within the call also end with the service event the
 * guide shows for the end of AWS's background work, recorded in the Region the calls are recorded in, in the
 * organization's management account, whichever path started the work: an API call, or a CloudFormation stack's
 * {@code AWS::Organizations::Account}, which "uses the {@code CreateAccount} operation to create accounts" and points
 * to the same event ("Check the CloudTrail log for the {@code CreateAccountResult} event", resource reference):
 * <ul>
 *   <li>{@code CreateAccountResult} for {@code CreateAccount} and {@code CreateGovCloudAccount}, whose references
 *   both say "Check the CloudTrail log for the {@code CreateAccountResult} event", succeeded or failed, with the
 *   call's {@code createAccountStatus} in {@code serviceEventDetails} and {@code "invokedBy": "AWS Internal"}, as
 *   the guide's failed CreateAccountResult example writes it (the successful one elides it);</li>
 *   <li>{@code CloseAccountResult} for a {@code CloseAccount} that closed the account ("the
 *   {@code CloseAccountResult} event that gets published after the account closes successfully", CloseAccount
 *   reference), with {@code closeAccountStatus} {@code accountId}, {@code state} {@code SUCCEEDED},
 *   {@code requestedTimestamp} and {@code completedTimestamp}, invoked by {@code organizations.amazonaws.com}, as
 *   the guide's example.</li>
 * </ul>
 * Their timestamps are written {@code "Jun 9, 2026 8:51:38 AM"}, as 2026 records of both write them.
 * {@code EffectivePolicyValidation} is not recorded: Floci does not validate effective policies, so no update makes
 * one invalid, or valid again.
 *
 * <p>An account joining or departing from an organization is recorded as the membership event the references
 * describe, "available only in the management account's event history", whichever account made the call: an
 * {@code AwsServiceEvent} invoked by {@code organizations.amazonaws.com}, in the Region the calls are recorded in,
 * whose {@code serviceEventDetails} are the account's {@code accountId}, how and when, as 2026 records of each show
 * them:
 * <ul>
 *   <li>{@code AccountJoinedOrganization} with {@code joinedMethod} and {@code joinedTime}: {@code CREATED} for
 *   {@code CreateAccount} and {@code CreateGovCloudAccount} (its account in the commercial Region), {@code INVITED}
 *   for an invitation accepted with {@code AcceptHandshake}, and for the management account on
 *   {@code CreateOrganization};</li>
 *   <li>{@code AccountDepartedOrganization} with {@code departureMethod} and {@code departureTime}: {@code REMOVED}
 *   for {@code RemoveAccountFromOrganization}, {@code LEFT} for {@code LeaveOrganization} and for the management
 *   account on {@code DeleteOrganization}.</li>
 * </ul>
 * Their times are written as the service events above are, as those records write them. A closed account departs
 * with {@code CLEANED} only once it is permanently terminated, 90 days after {@code CloseAccount}, which Floci does
 * not reach, so closing an account records no membership event.
 */
@ApplicationScoped
public class OrganizationsCloudTrailEvents implements CloudTrailEventSource, AccountMembershipListener,
        AccountRequestListener {

    private static final Logger LOG = Logger.getLogger(OrganizationsCloudTrailEvents.class);
    private static final String SERVICE = "organizations";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    /** Who invokes a service event AWS raises from its own systems, as the guide's records write it. */
    private static final String AWS_INTERNAL = "AWS Internal";
    private static final CloudTrailShapes.JsonStyle STYLE = new CloudTrailShapes.JsonStyle(false,
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC), "****");
    /**
     * {@link #STYLE} with timestamps written {@code "Jun 9, 2026 8:51:38 AM"}, no comma after the year, as 2026
     * CreateAccountResult and CloseAccountResult records and the guide's examples of both write them.
     */
    private static final CloudTrailShapes.JsonStyle SERVICE_EVENT_STYLE = new CloudTrailShapes.JsonStyle(false,
            DateTimeFormatter.ofPattern("MMM d, yyyy h:mm:ss a", Locale.US).withZone(ZoneOffset.UTC), "****");

    private final CloudTrailService cloudTrail;
    private final RegionResolver regionResolver;
    private final RequestContext requestContext;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public OrganizationsCloudTrailEvents(CloudTrailService cloudTrail, RegionResolver regionResolver,
                                         RequestContext requestContext, CurrentVertxRequest currentRequest,
                                         ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.regionResolver = regionResolver;
        this.requestContext = requestContext;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
    }

    /** Records the call {@code response} answered, a failed one included, as the caller the request was signed by. */
    void record(String action, JsonNode request, String region, Response response) {
        CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
        if (!catalog.isManagementEvent(action) || response == null) {
            return;
        }
        try {
            CloudTrailShapes shapes = CloudTrailShapes.of(SERVICE);
            String errorCode = null;
            String errorMessage = null;
            if (response.getStatus() >= 400) {
                if (!(response.getEntity() instanceof AwsErrorResponse error)) {
                    // A failure that names no error has no errorCode to be recorded under.
                    return;
                }
                errorCode = error.type();
                errorMessage = error.message();
            }
            ObjectNode result = errorCode == null && !catalog.isReadOnly(action) && response.getEntity() != null
                    ? shapes.result(action, mapper.valueToTree(response.getEntity()), STYLE) : null;
            CloudTrailService.ManagementEventInput call = event(action, shapes.requestParameters(action, request,
                    STYLE), requestContext.getAccessKeyId(), region, request(currentRequest.getCurrent()), result,
                    errorCode, errorMessage);
            cloudTrail.emitManagementEvent(call);
        } catch (RuntimeException e) {
            // The call is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail call {0}", action);
        }
    }

    @Override
    public void accountCreationEnded(String managementAccountId, CreateAccountStatus status) {
        ObjectNode answer = mapper.createObjectNode();
        answer.set("CreateAccountStatus", OrganizationsJsonHandler.createAccountStatusNode(mapper, status));
        recordInManagementAccount(managementAccountId, "CreateAccountResult", AWS_INTERNAL,
                CloudTrailShapes.of(SERVICE).result("CreateAccount", answer, SERVICE_EVENT_STYLE));
    }

    @Override
    public void accountClosureEnded(String managementAccountId, String accountId, Instant closedAt) {
        String at = SERVICE_EVENT_STYLE.timestamps().format(closedAt);
        ObjectNode details = mapper.createObjectNode();
        details.putObject("closeAccountStatus")
                .put("accountId", accountId)
                .put("state", "SUCCEEDED")
                .put("requestedTimestamp", at)
                .put("completedTimestamp", at);
        recordInManagementAccount(managementAccountId, "CloseAccountResult", EVENT_SOURCE, details);
    }

    @Override
    public void accountJoined(String managementAccountId, String accountId, String joinedMethod, Instant joinedAt) {
        recordMembership(managementAccountId, "AccountJoinedOrganization", accountId, "joined", joinedMethod,
                joinedAt);
    }

    @Override
    public void accountDeparted(String managementAccountId, String accountId, String departureMethod,
                                Instant departedAt) {
        recordMembership(managementAccountId, "AccountDepartedOrganization", accountId, "departure",
                departureMethod, departedAt);
    }

    private void recordMembership(String managementAccountId, String eventName, String accountId, String field,
                                  String method, Instant at) {
        ObjectNode details = mapper.createObjectNode()
                .put("accountId", accountId)
                .put(field + "Time", SERVICE_EVENT_STYLE.timestamps().format(at))
                .put(field + "Method", method);
        recordInManagementAccount(managementAccountId, eventName, EVENT_SOURCE, details);
    }

    /**
     * Records a service event in {@code managementAccountId}, whichever account the current call or stack is from,
     * in the Region Organizations' calls are recorded in for the current Region's partition.
     */
    private void recordInManagementAccount(String managementAccountId, String eventName, String invokedBy,
                                           ObjectNode details) {
        Optional<AwsPartition.GlobalEndpoint> global = AwsPartitions.forRegionOrCommercial(regionResolver.getRegion())
                .globalEndpoint(SERVICE);
        String region = global.map(AwsPartition.GlobalEndpoint::signingRegion).orElse(regionResolver.getRegion());
        RequestScopes.runAs(managementAccountId, () -> cloudTrail.emitServiceEvent(EVENT_SOURCE, eventName, region,
                global.isPresent(), false, invokedBy, details));
    }

    @Override
    public String credentialScope() {
        return SERVICE;
    }

    /**
     * The record of a call IAM enforcement refused with {@code refusal} before Organizations ran it, with
     * {@code "requestParameters": null} and, as {@link #REFUSED}, the message the refusal answered with; null for
     * a call that is not a management event.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        if (!CloudTrailEventCatalog.of(SERVICE).isManagementEvent(operation)) {
            return null;
        }
        return event(operation, null, accessKeyId, region, request(routingContext), null, REFUSED,
                refusalMessage(refusal));
    }

    private static CloudTrailService.ManagementEventInput event(String action, ObjectNode requestParameters,
                                                                String accessKeyId, String region,
                                                                HttpServerRequest request, ObjectNode result,
                                                                String errorCode, String errorMessage) {
        String sourceIp = request == null ? null : RequestSourceAddress.of(request);
        String userAgent = request == null ? null : request.getHeader("User-Agent");
        // Recorded in the Region Organizations' endpoint signs for in the request's partition, as a global
        // service's event, which only a trail including global service events records.
        Optional<AwsPartition.GlobalEndpoint> global = AwsPartitions.forRegionOrCommercial(region)
                .globalEndpoint(SERVICE);
        CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
        return new CloudTrailService.ManagementEventInput(EVENT_SOURCE, catalog.eventName(action),
                global.map(AwsPartition.GlobalEndpoint::signingRegion).orElse(region), accessKeyId,
                requestParameters, result, catalog.isReadOnly(action), sourceIp, userAgent, null, errorCode,
                errorMessage, global.isPresent(), null, null, null);
    }

    private static HttpServerRequest request(RoutingContext routingContext) {
        return routingContext == null ? null : routingContext.request();
    }
}
