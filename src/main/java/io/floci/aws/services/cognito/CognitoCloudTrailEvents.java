package io.floci.aws.services.cognito;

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
import io.floci.aws.services.cognito.model.CognitoUser;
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
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Records Amazon Cognito user pools calls as CloudTrail management events: "Amazon Cognito supports logging for
 * all of the actions listed on the User pool actions page as events in CloudTrail log files" and "logs user pool
 * events to CloudTrail as management events"
 * (https://docs.aws.amazon.com/cognito/latest/developerguide/logging-using-cloudtrail.html). Which are read-only is
 * the vendored {@code aws/cognito-idp-cloudtrail-events.json} ({@link CloudTrailEventCatalog}).
 *
 * <p>A call is recorded whether it succeeds, fails, or is refused by IAM enforcement. The record follows the
 * records of 2026:
 * <ul>
 *   <li>A call made without AWS credentials, such as InitiateAuth, SignUp or GetUser, is recorded as
 *   {@code "userIdentity": {"type": "Unknown", "principalId": "Anonymous"}}.</li>
 *   <li>{@code requestParameters} and {@code responseElements} are the request's and the result's members as
 *   botocore's model names and types them, each with a lower first letter. "Amazon Cognito obscures some private
 *   fields in your CloudTrail events with the value {@code HIDDEN_DUE_TO_SECURITY_REASONS}": a member the model
 *   marks sensitive ({@code "username"}, {@code "password"}, {@code "authParameters"}, {@code "accessToken"}), a
 *   list or a map holding one ({@code "userAttributes"}), and {@code "challengeParameters"}, as those records
 *   write them; but {@code "clientId"}, which the model marks sensitive and the records write as sent.</li>
 *   <li>A timestamp is written as the records write the structure holding it: with a comma after the year in a
 *   user ({@code "userCreateDate": "Sep 24, 2026, 1:49:57 PM"}) and an app client, in ISO 8601 to the second in a
 *   group and a user pool ({@code "creationDate": "2026-09-24T17:28:26Z"}). No record shows the others, written
 *   with a comma, as most JSON services' records write them.</li>
 *   <li>{@code responseElements} is null for a read-only call, for a call that answers nothing and for a failed
 *   one. A failed call keeps its members under its error's name; a refused one is {@code AccessDenied} with
 *   {@code "requestParameters": null}. No record carries {@code resources}.</li>
 *   <li>"Amazon Cognito records {@code UserSub} but not {@code UserName} in CloudTrail logs for requests that are
 *   specific to a user": {@code "additionalEventData": {"sub": ...}} names the user the request names, by its
 *   username and pool or app client, its access token, or a refresh token issued to its app client (an
 *   InitiateAuth's {@code REFRESH_TOKEN} included), when that user exists, failed calls included, as those records
 *   do; an AdminCreateUser's or a SignUp's is the user it creates. A RevokeToken's names it only when the call
 *   succeeds on a live token, the current token of a session not revoked yet: none for a token that rotation
 *   replaced, for one already revoked, or for a refused call.</li>
 *   <li>On an app client that rotates refresh tokens, a GetTokensFromRefreshToken retried within the grace
 *   period adds {@code "refreshTokenRotationRetry": "true"}, and one refused with
 *   {@code RefreshTokenReuseException} adds {@code "refreshTokenReuseDetected": "true"}.</li>
 * </ul>
 *
 * <p>Not recorded: the requests to the managed login, hosted UI and OAuth endpoints, which Cognito logs as
 * {@code AwsServiceEvent}s.
 */
@ApplicationScoped
public class CognitoCloudTrailEvents implements CloudTrailEventSource {

    private static final Logger LOG = Logger.getLogger(CognitoCloudTrailEvents.class);
    private static final String SERVICE = "cognito-idp";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    private static final String REFRESH_TOKEN_REUSE = "RefreshTokenReuseException";
    private static final String REVOKE_TOKEN = "RevokeToken";
    private static final DateTimeFormatter ISO_SECONDS =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC);
    /** How a Cognito record writes a call's members (the class's description). */
    static final CloudTrailShapes.JsonStyle STYLE = new CloudTrailShapes.JsonStyle(false,
            CloudTrailShapes.RECORD_TIMESTAMP_WITH_COMMA,
            Map.of("UserType", CloudTrailShapes.RECORD_TIMESTAMP_WITH_COMMA,
                    "UserPoolClientType", CloudTrailShapes.RECORD_TIMESTAMP_WITH_COMMA,
                    "GroupType", ISO_SECONDS, "UserPoolType", ISO_SECONDS),
            new CloudTrailShapes.Hiding(Set.of("ChallengeParametersType"), Set.of("ClientIdType")));

    private final CloudTrailService cloudTrail;
    private final CognitoService cognito;
    private final RequestContext requestContext;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public CognitoCloudTrailEvents(CloudTrailService cloudTrail, CognitoService cognito,
                                   RequestContext requestContext, CurrentVertxRequest currentRequest,
                                   ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.cognito = cognito;
        this.requestContext = requestContext;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
    }

    /** Runs {@code call}, the call {@code action}, and records it as the caller who made it. */
    Response recorded(String action, JsonNode request, String region, Supplier<Response> call) {
        if (!CloudTrailEventCatalog.of(SERVICE).isManagementEvent(action)) {
            return call.get();
        }
        // The user is read before the call, which can delete it or end its tokens, and so is whether a refresh
        // is a retry, which the call's rotation ends, and whether a revoked token was still live.
        String sub = !REVOKE_TOKEN.equals(action)
                || cognito.isLiveRefreshToken(text(request, "Token"), text(request, "ClientId")) ? sub(request) : null;
        boolean retry = "GetTokensFromRefreshToken".equals(action)
                && cognito.isRefreshTokenRotationRetry(text(request, "ClientId"), text(request, "RefreshToken"));
        Response response;
        try {
            response = call.get();
        } catch (AwsException e) {
            record(action, request, region, sub, retry, null, e);
            throw e;
        }
        record(action, request, region, sub, retry, response, null);
        return response;
    }

    private void record(String action, JsonNode request, String region, String subBefore, boolean retry,
                        Response response, AwsException error) {
        try {
            CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
            CloudTrailShapes shapes = CloudTrailShapes.of(SERVICE);
            String errorCode = error == null ? null : error.jsonType();
            String errorMessage = error == null ? null : error.getMessage();
            JsonNode answer = null;
            if (error == null && response != null) {
                if (response.getEntity() instanceof AwsErrorResponse failure) {
                    errorCode = failure.type();
                    errorMessage = failure.message();
                } else if (response.getStatus() < 400 && response.getEntity() != null) {
                    answer = mapper.valueToTree(response.getEntity());
                }
            }
            ObjectNode result = answer != null && !catalog.isReadOnly(action)
                    ? shapes.result(action, answer, STYLE) : null;
            // A user the call creates (AdminCreateUser, SignUp) exists only once it ran.
            String sub = REVOKE_TOKEN.equals(action) ? (errorCode == null ? subBefore : null)
                    : subBefore != null ? subBefore
                    : answeredSub(answer) != null ? answeredSub(answer) : sub(request);
            ObjectNode additional = additionalEventData(sub, retry && errorCode == null && answer != null,
                    REFRESH_TOKEN_REUSE.equals(errorCode));
            String accessKeyId = requestContext.getAccessKeyId();
            RoutingContext context = currentRequest.getCurrent();
            cloudTrail.emitManagementEvent(new CloudTrailService.ManagementEventInput(EVENT_SOURCE, action, region,
                    accessKeyId, shapes.requestParameters(action, request, STYLE), result, catalog.isReadOnly(action),
                    sourceIp(context), userAgent(context), null, errorCode, errorMessage, false,
                    accessKeyId == null ? anonymous() : null, additional, null));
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
     * The record of a call IAM enforcement refused with {@code refusal} before Cognito ran it, with
     * {@code "requestParameters": null} and the message the refusal answered with, as 2026 records of refused
     * CreateGroup, DeleteGroup and ListGroups calls show; null for a call that is not a management event.
     */
    @Override
    public CloudTrailService.ManagementEventInput refused(String operation, String accessKeyId, String region,
                                                          RoutingContext routingContext, Response refusal) {
        CloudTrailEventCatalog catalog = CloudTrailEventCatalog.of(SERVICE);
        if (!catalog.isManagementEvent(operation)) {
            return null;
        }
        return new CloudTrailService.ManagementEventInput(EVENT_SOURCE, operation, region, accessKeyId, null, null,
                catalog.isReadOnly(operation), sourceIp(routingContext), userAgent(routingContext), null,
                REFUSED, refusalMessage(refusal));
    }

    /**
     * The sub of the user {@code request} names: by its access token, by a refresh token issued to its app
     * client, by its username in its pool or in its app client's pool (an InitiateAuth's {@code USERNAME}); null
     * when it names none, or none that exists.
     */
    private String sub(JsonNode request) {
        if (request == null || !request.isObject()) {
            return null;
        }
        String clientId = text(request, "ClientId");
        Optional<CognitoUser> user = Optional.empty();
        String accessToken = text(request, "AccessToken");
        String refreshToken = text(request, "RefreshToken") != null ? text(request, "RefreshToken")
                : text(request, "Token") != null ? text(request, "Token")
                : text(request.path("AuthParameters"), "REFRESH_TOKEN");
        String username = text(request, "Username");
        String authUsername = request.path("AuthParameters").isObject()
                ? text(request.path("AuthParameters"), "USERNAME")
                : text(request.path("ChallengeResponses"), "USERNAME");
        if (accessToken != null) {
            user = cognito.accessTokenUser(accessToken);
        } else if (refreshToken != null) {
            user = cognito.refreshTokenUser(refreshToken, clientId);
        } else if (username != null) {
            user = text(request, "UserPoolId") != null ? cognito.poolUser(text(request, "UserPoolId"), username)
                    : cognito.clientUser(clientId, username);
        } else if (authUsername != null) {
            user = text(request, "UserPoolId") != null ? cognito.poolUser(text(request, "UserPoolId"), authUsername)
                    : cognito.clientUser(clientId, authUsername);
        }
        return user.map(found -> found.getAttributes().get("sub")).orElse(null);
    }

    /** The sub a SignUp answers with, the user it created; null for any other answer. */
    private static String answeredSub(JsonNode answer) {
        return answer == null ? null : text(answer, "UserSub");
    }

    /**
     * The user's sub, then, as 2026 records of GetTokensFromRefreshToken write them, {@code
     * "refreshTokenRotationRetry": "true"} for a retry answered within the grace period and {@code
     * "refreshTokenReuseDetected": "true"} for a token refused as reused; null when there is none of them.
     */
    private ObjectNode additionalEventData(String sub, boolean retried, boolean reused) {
        if (sub == null && !retried && !reused) {
            return null;
        }
        ObjectNode additional = mapper.createObjectNode();
        if (sub != null) {
            additional.put("sub", sub);
        }
        if (retried) {
            additional.put("refreshTokenRotationRetry", "true");
        }
        if (reused) {
            additional.put("refreshTokenReuseDetected", "true");
        }
        return additional;
    }

    private ObjectNode anonymous() {
        return mapper.createObjectNode().put("type", "Unknown").put("principalId", "Anonymous");
    }

    private static String text(JsonNode node, String member) {
        if (node == null || !node.isObject()) {
            return null;
        }
        String value = JsonNodes.asText(node.path(member), null);
        return value == null || value.isEmpty() ? null : value;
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
