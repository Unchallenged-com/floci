package io.floci.aws.services.cognitoidentity;

import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsErrorResponse;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.AwsRegions;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.RequestContext;
import io.floci.aws.core.common.RequestSourceAddress;
import io.floci.aws.core.common.ServicePrincipals;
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

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Records Amazon Cognito identity pools' data plane calls as CloudTrail data events: "Amazon Cognito logs the
 * following Amazon Cognito Identity events to CloudTrail as data events", {@code GetCredentialsForIdentity},
 * {@code GetId}, {@code GetOpenIdToken}, {@code GetOpenIdTokenForDeveloperIdentity} and {@code UnlinkIdentity},
 * which a trail logs when it selects the {@code AWS::Cognito::IdentityPool} resource type
 * (https://docs.aws.amazon.com/cognito/latest/developerguide/logging-using-cloudtrail.html). Floci serves
 * {@code GetId} and {@code GetOpenIdTokenForDeveloperIdentity} of them.
 *
 * <p>The record follows the guide's examples of those calls
 * (https://docs.aws.amazon.com/cognito/latest/developerguide/understanding-amazon-cognito-entries.html):
 * <ul>
 *   <li>A call made without AWS credentials, such as {@code GetId}, is recorded as
 *   {@code "userIdentity": {"type": "Unknown"}}.</li>
 *   <li>{@code requestParameters} are the request's members, each with a lower first letter, with the value of
 *   each login {@code HIDDEN_DUE_TO_SECURITY_REASONS}: "Amazon Cognito obscures some private fields in your
 *   CloudTrail events".</li>
 *   <li>{@code responseElements} carry the {@code identityId} the call answered, and not the token
 *   {@code GetOpenIdTokenForDeveloperIdentity} answers; null for a failed call.</li>
 *   <li>{@code resources} names the identity pool, and every record is {@code "readOnly": false}.</li>
 * </ul>
 * The identity pools management calls, which "Amazon Cognito logs ... as management events", are not recorded.
 */
@ApplicationScoped
public class CognitoIdentityCloudTrailEvents {

    private static final Logger LOG = Logger.getLogger(CognitoIdentityCloudTrailEvents.class);
    private static final String SERVICE = "cognito-identity";
    private static final String EVENT_SOURCE = ServicePrincipals.of(SERVICE);
    private static final String IDENTITY_POOL_TYPE = "AWS::Cognito::IdentityPool";
    /** The guide's identity pools data events. */
    static final Set<String> DATA_EVENTS = Set.of("GetCredentialsForIdentity", "GetId", "GetOpenIdToken",
            "GetOpenIdTokenForDeveloperIdentity", "UnlinkIdentity");

    private final CloudTrailService cloudTrail;
    private final RequestContext requestContext;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public CognitoIdentityCloudTrailEvents(CloudTrailService cloudTrail, RequestContext requestContext,
                                           CurrentVertxRequest currentRequest, ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.requestContext = requestContext;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
    }

    /** A call that answers or fails, run and recorded as {@link CognitoIdentityJsonHandler} runs it. */
    @FunctionalInterface
    interface Call {
        Response run() throws Exception;
    }

    /** Runs {@code call}, the call {@code action}, and records it when it is a data event. */
    Response recorded(String action, JsonNode request, String region, Call call) throws Exception {
        if (!DATA_EVENTS.contains(action)) {
            return call.run();
        }
        Response response;
        try {
            response = call.run();
        } catch (AwsException e) {
            record(action, request, region, null, e);
            throw e;
        }
        record(action, request, region, response, null);
        return response;
    }

    private void record(String action, JsonNode request, String region, Response response, AwsException error) {
        try {
            String errorCode = error == null ? null : error.jsonType();
            String errorMessage = error == null ? null : error.getMessage();
            ObjectNode result = null;
            if (response != null && response.getEntity() instanceof AwsErrorResponse failure) {
                errorCode = failure.type();
                errorMessage = failure.message();
            } else if (response != null && response.getStatus() < 400 && response.getEntity() != null) {
                JsonNode answer = mapper.valueToTree(response.getEntity());
                String identityId = JsonNodes.asText(answer.path("IdentityId"), null);
                result = identityId == null ? null : mapper.createObjectNode().put("identityId", identityId);
            }
            String accessKeyId = requestContext.getAccessKeyId();
            RoutingContext context = currentRequest.getCurrent();
            HttpServerRequest current = context == null ? null : context.request();
            cloudTrail.emitDataEvent(new CloudTrailService.DataEventInput(EVENT_SOURCE, action, region, accessKeyId,
                    requestParameters(request), result, false,
                    current == null ? null : RequestSourceAddress.of(current),
                    current == null ? null : current.getHeader("User-Agent"), errorCode, errorMessage,
                    List.of(identityPool(request, region)), null, null,
                    accessKeyId == null ? mapper.createObjectNode().put("type", "Unknown") : null, null, null));
        } catch (RuntimeException e) {
            // The call is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail call {0}", action);
        }
    }

    /** The request's members, each with a lower first letter, with each login's token hidden. */
    private ObjectNode requestParameters(JsonNode request) {
        if (request == null || !request.isObject()) {
            return null;
        }
        ObjectNode parameters = mapper.createObjectNode();
        for (Map.Entry<String, JsonNode> member : request.properties()) {
            String name = member.getKey();
            String lowered = name.isEmpty() ? name : Character.toLowerCase(name.charAt(0)) + name.substring(1);
            JsonNode value = member.getValue();
            if ("Logins".equals(name) && value.isObject()) {
                ObjectNode logins = parameters.putObject(lowered);
                for (Map.Entry<String, JsonNode> login : value.properties()) {
                    logins.put(login.getKey(), CloudTrailShapes.HIDDEN);
                }
            } else {
                parameters.set(lowered, value.deepCopy());
            }
        }
        return parameters;
    }

    /** The identity pool a call names, as the guide's examples name it in {@code resources}. */
    private CloudTrailService.DataEventResource identityPool(JsonNode request, String region) {
        String account = requestContext.getAccountId();
        String pool = JsonNodes.asText(request.path("IdentityPoolId"), "");
        String arn = new AwsArnUtils.Arn(AwsRegions.partitionFor(region), SERVICE, region, account,
                "identitypool/" + pool).toString();
        return new CloudTrailService.DataEventResource(account, IDENTITY_POOL_TYPE, arn);
    }
}
