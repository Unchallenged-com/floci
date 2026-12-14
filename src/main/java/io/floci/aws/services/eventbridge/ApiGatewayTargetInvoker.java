package io.floci.aws.services.eventbridge;

import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.RequestScopes;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.core.common.ServiceRegistry;
import io.floci.aws.core.common.auth.LocalAwsSigningSession;
import io.floci.aws.core.common.auth.SigV4Canonicalization;
import io.floci.aws.services.apigateway.ApiGatewayService;
import io.floci.aws.services.apigateway.model.EndpointType;
import io.floci.aws.services.apigateway.model.RestApi;
import io.floci.aws.services.eventbridge.model.HttpParameters;
import io.floci.aws.services.eventbridge.model.Target;
import io.floci.aws.services.iam.IamService;
import io.floci.aws.services.iam.ServiceRoleAuthorizer;
import io.floci.aws.services.iam.ServiceRoleAuthorizer.Permission;
import io.floci.aws.services.iam.model.IamRole;
import io.quarkus.vertx.http.HttpServer;
import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;

/**
 * Delivers to an API Gateway REST API stage: "each event sent to the target maps to a request sent to the endpoint",
 * with "the EventBridge JSON event information ... sent as the body of the HTTP request", the method and resource
 * path the target ARN names, and the target's {@code HttpParameters} (EventBridge User Guide, "Amazon API Gateway
 * targets for rules in Amazon EventBridge"). The request goes through the stage's own execution, authorizers and
 * integrations included, on Floci's listener.
 */
@ApplicationScoped
public class ApiGatewayTargetInvoker {

    private static final Logger LOG = Logger.getLogger(ApiGatewayTargetInvoker.class);
    private static final String EVENTS = ServicePrincipals.of("events");
    // "EventBridge rule API Gateway requests must have a maximum client execution timeout of 5 seconds."
    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final Set<String> METHODS = Set.of("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS");
    private static final Set<String> ANY_METHOD = Set.of("*", "ANY");
    // "For security considerations, the following HTTP header keys aren't permitted", besides any X-Amz or X-Amzn one.
    private static final Set<String> FORBIDDEN_HEADERS = Set.of("authorization", "connection", "content-encoding",
            "content-length", "host", "max-forwards", "te", "transfer-encoding", "trailer", "upgrade", "via",
            "www-authenticate", "x-forwarded-for");

    private final ApiGatewayService apiGateway;
    private final IamService iam;
    private final ServiceRoleAuthorizer roleAuthorizer;
    private final ServiceRegistry registry;
    private final HttpServer httpServer;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(TIMEOUT)
            .followRedirects(HttpClient.Redirect.NEVER).build();

    @Inject
    public ApiGatewayTargetInvoker(ApiGatewayService apiGateway, IamService iam, ServiceRoleAuthorizer roleAuthorizer,
                                   ServiceRegistry registry, HttpServer httpServer) {
        this.apiGateway = apiGateway;
        this.iam = iam;
        this.roleAuthorizer = roleAuthorizer;
        this.registry = registry;
        this.httpServer = httpServer;
    }

    @PreDestroy
    void close() {
        http.close();
    }

    /**
     * Sends {@code payload} to the stage, method and path of {@code target}'s ARN
     * ({@code arn:aws:execute-api:<region>:<account>:<api-id>/<stage>/<method>/<path>}). A target with a role signs the
     * request as that role, for a method with IAM authorization; one without sends it unsigned, as "the role is
     * optional if you haven't configured authorization" (EventBridge User Guide, "Event bus targets", Permissions).
     * A 429 or 5xx answer is thrown as retryable, any other non-2xx as permanent: "EventBridge retries responses sent
     * with a 5xx or 429 HTTP status code ... EventBridge doesn't retry other 4xx HTTP errors". {@code parameters} are
     * the target's {@code HttpParameters} with their JSON paths already read from the event.
     */
    public void invoke(Target target, HttpParameters parameters, String payload, String ruleArn) {
        if (registry != null && !registry.isServiceEnabled("apigateway")) {
            throw new AwsException("ServiceNotAvailableException", "Service apigateway is not enabled.", 400);
        }
        AwsArnUtils.Arn arn = AwsArnUtils.parse(target.getArn());
        String[] parts = arn.resource().split("/", 4);
        if (parts.length < 3 || parts[0].isEmpty() || parts[1].isEmpty()) {
            throw new AwsException("InvalidParameterException", "The target " + arn
                    + " does not name an API, a stage and a method.", 400);
        }
        String apiId = parts[0];
        String stage = parts[1];
        String arnMethod = parts[2].toUpperCase(Locale.ROOT);
        // EventBridge does not document the method a wildcard ARN is invoked with. POST is inferred from the AWS CDK,
        // whose target defaults to "'*' that treated as ANY" and calls the body "the post request body".
        String method = ANY_METHOD.contains(arnMethod) ? "POST" : arnMethod;
        String resourcePath = parts.length == 4 ? parts[3] : "";
        if (!METHODS.contains(method)) {
            LOG.warnv("EventBridge API Gateway target {0} names no HTTP method; not delivered", arn);
            return;
        }
        boolean owned = apiGateway.findRestApiOwner(apiId, arn.accountId(), arn.region())
                .filter(owner -> owner.accountId().equals(arn.accountId()) && owner.region().equals(arn.region()))
                .isPresent();
        if (!owned) {
            throw new AwsException("ResourceNotFoundException", "The REST API " + apiId + " does not exist in "
                    + arn.accountId() + " " + arn.region() + ".", 404);
        }
        RestApi api = RequestScopes.callAs(arn.accountId(), arn.region(),
                () -> apiGateway.getRestApi(arn.region(), apiId));
        if (api.getEndpointConfiguration() != null && api.getEndpointConfiguration().getTypes() != null
                && api.getEndpointConfiguration().getTypes().contains(EndpointType.PRIVATE)) {
            // "Private endpoints are not currently supported."
            throw new AwsException("InvalidParameterException",
                    "The REST API " + apiId + " has a private endpoint, which EventBridge cannot invoke.", 400);
        }

        URI listener = httpServer.getLocalBaseUri();
        if (listener == null) {
            throw new AwsException("ServiceUnavailableException", "The API Gateway listener is not ready.", 503);
        }
        String path = "/restapis/" + apiId + "/" + stage + "/_user_request_/"
                + substitutePath(resourcePath, parameters != null ? parameters.getPathParameterValues() : null);
        Map<String, String> query = parameters != null && parameters.getQueryStringParameters() != null
                ? parameters.getQueryStringParameters() : Map.of();
        URI uri = listener.resolve(EventBridgeInvoker.appendQueryParameters(path, new LinkedHashMap<>(query)));

        Map<String, List<String>> headers = headers(parameters);
        byte[] body = payload.getBytes(StandardCharsets.UTF_8);
        String roleArn = target.getRoleArn();
        if (roleArn == null || roleArn.isBlank()) {
            send(method, uri, body, headers);
            return;
        }
        String executeArn = new AwsArnUtils.Arn(arn.partition(), "execute-api", arn.region(), arn.accountId(),
                apiId + "/" + stage + "/" + method + "/" + resourcePath).toString();
        roleAuthorizer.refusal(roleArn, arn.accountId(), EVENTS, ruleArn,
                        List.of(new Permission("execute-api:Invoke", executeArn)))
                .ifPresent(reason -> {
                    throw new AwsException("AccessDeniedException", reason, 403);
                });
        RequestScopes.runAs(arn.accountId(), arn.region(), () -> sendAsRole(roleArn, method, uri, body, headers,
                arn.region()));
    }

    private void sendAsRole(String roleArn, String method, URI uri, byte[] body, Map<String, List<String>> headers,
                            String region) {
        AwsArnUtils.Arn role = AwsArnUtils.parse(roleArn);
        String roleName = role.resource().substring(role.resource().lastIndexOf('/') + 1);
        String roleId = iam.findRole(role.accountId(), roleName).map(IamRole::getRoleId).orElse(roleName);
        String sessionName = "EventBridge-" + UUID.randomUUID();
        try (LocalAwsSigningSession session = LocalAwsSigningSession.assumedRole(iam, role.accountId(), roleArn,
                sessionName, roleId + ":" + sessionName)) {
            send(method, uri, body, session.sign(method, uri, body, region, "execute-api", headers));
        } catch (AwsException e) {
            throw e;
        } catch (Exception e) {
            throw new AwsException("ServiceUnavailableException", "Could not sign the request to the REST API: "
                    + e.getClass().getSimpleName(), 503);
        }
    }

    private void send(String method, URI uri, byte[] body, Map<String, List<String>> headers) {
        HttpRequest.Builder request = HttpRequest.newBuilder(uri).timeout(TIMEOUT)
                .method(method, HttpRequest.BodyPublishers.ofByteArray(body));
        headers.forEach((name, values) -> {
            if (!"host".equals(name)) {
                values.forEach(value -> request.header(name, value));
            }
        });
        HttpResponse<Void> response;
        try {
            response = http.send(request.build(), HttpResponse.BodyHandlers.discarding());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AwsException("ServiceUnavailableException", "Interrupted while calling the REST API.", 503);
        } catch (IOException e) {
            throw new AwsException("ServiceUnavailableException", "Could not reach the REST API: "
                    + e.getClass().getSimpleName(), 503);
        }
        EventBridgeInvoker.requireSuccess(response.statusCode(), "API Gateway target", uri);
    }

    /** Each {@code *} segment of the ARN's path, in order, takes the next of {@code values}, URL-encoded. */
    static String substitutePath(String resourcePath, List<String> values) {
        Iterator<String> next = values != null ? values.iterator() : List.<String>of().iterator();
        List<String> segments = new ArrayList<>();
        for (String segment : resourcePath.split("/", -1)) {
            String value = "*".equals(segment) && next.hasNext() ? next.next() : segment;
            segments.add(SigV4Canonicalization.uriEncode(value == null ? "" : value));
        }
        return String.join("/", segments);
    }

    /** The target's headers, less those AWS does not permit; the event is JSON unless they say otherwise. */
    private static Map<String, List<String>> headers(HttpParameters parameters) {
        TreeMap<String, List<String>> headers = new TreeMap<>();
        if (parameters != null && parameters.getHeaderParameters() != null) {
            parameters.getHeaderParameters().forEach((name, value) -> {
                String lower = name.toLowerCase(Locale.ROOT);
                if (FORBIDDEN_HEADERS.contains(lower) || lower.startsWith("x-amz")) {
                    LOG.debugv("EventBridge API Gateway target header {0} is not permitted; skipping", name);
                } else if (value != null) {
                    headers.put(lower, List.of(value));
                }
            });
        }
        headers.putIfAbsent("content-type", List.of("application/json"));
        return headers;
    }
}
