package io.floci.aws.core.common;

import io.floci.aws.services.iam.RequestBodyReader;
import jakarta.annotation.Priority;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.InputStream;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Answers a call naming an operation its service does not have as AWS's front end does: before the credentials are
 * read, so whether the call is signed, and by which key, does not change the answer. Recorded on CloudWatch and
 * CloudWatch Logs, the two services this applies to. CloudWatch answers 404 {@code UnknownOperationException} in the
 * Coral namespace over JSON and Smithy RPC v2 CBOR, and over Query 404 {@code InvalidAction} in the AWSFault
 * namespace, "Could not find operation &lt;action&gt; for version &lt;version&gt;"; CloudWatch Logs answers 400
 * {@code UnknownOperationException} over JSON and the same CBOR 404. None carries a message. An operation is the
 * service's when its botocore model defines it, implemented here or not: an unimplemented one is left to its handler.
 *
 * <p>It runs ahead of {@link AccountContextFilter} and every authentication check, after {@link AwsRouteClaimFilter}
 * has claimed what the pre-matching claim could not.
 */
@Provider
@Priority(Priorities.AUTHENTICATION - 150)
public class UnknownOperationFilter implements ContainerRequestFilter {

    static final String RESOURCE_NAME = "aws/rpc-service-operations.json";

    static final String AWS_FAULT_NAMESPACE = "http://webservices.amazon.com/AWSFault/2005-15-09";

    private static final String CORAL_NAMESPACE = "com.amazon.coral.service#";
    private static final String UNKNOWN_OPERATION = "UnknownOperationException";

    private static final String CLOUDWATCH = "monitoring";
    private static final String LOGS = "logs";

    /** The X-Amz-Target prefixes of the SDKs' APIs; CloudWatch's console API, {@code CloudWatchVersion20130116}, is another. */
    private static final String CLOUDWATCH_TARGET_PREFIX = "GraniteServiceVersion20100801.";
    private static final String LOGS_TARGET_PREFIX = "Logs_20140328.";

    static final String CLOUDWATCH_API_VERSION = "2010-08-01";
    static final String CLOUDWATCH_LEGACY_API_VERSION = "2009-05-15";
    private static final Set<String> CLOUDWATCH_LEGACY_OPERATIONS = Set.of("ListMetrics", "GetMetricStatistics");

    private static final ObjectMapper JSON_MAPPER = JacksonConfig.jsonMapper();
    private static final ObjectMapper CBOR_MAPPER = JacksonConfig.cborMapper();

    private static final Map<String, Set<String>> RPC_OPERATIONS = VendoredResources.read(RESOURCE_NAME,
            "RPC service operations", UnknownOperationFilter::parse);

    private final AwsQueryServiceResolver queryServiceResolver;

    @Inject
    public UnknownOperationFilter(AwsQueryServiceResolver queryServiceResolver) {
        this.queryServiceResolver = queryServiceResolver;
    }

    @Override
    public void filter(ContainerRequestContext ctx) {
        if (!(ctx.getProperty(AwsProtocolClaimFilter.CLAIM_PROPERTY) instanceof ProtocolClaim claim)) {
            return;
        }
        switch (claim.protocol()) {
            case AWS_JSON_1_0, AWS_JSON_1_1 -> refuseJson(ctx, claim);
            case RPCV2_CBOR -> refuseCbor(ctx, claim);
            case AWS_QUERY -> refuseQuery(ctx);
            default -> {
            }
        }
    }

    private static void refuseJson(ContainerRequestContext ctx, ProtocolClaim claim) {
        String service = serviceOf(claim);
        String target = claim.target();
        if (service == null || target == null || claim.operation() == null || has(service, claim.operation())) {
            return;
        }
        if (CLOUDWATCH.equals(service) && target.startsWith(CLOUDWATCH_TARGET_PREFIX)) {
            ctx.abortWith(json(404, CORAL_NAMESPACE + UNKNOWN_OPERATION));
        } else if (LOGS.equals(service) && target.startsWith(LOGS_TARGET_PREFIX)) {
            ctx.abortWith(json(400, UNKNOWN_OPERATION));
        }
    }

    private static void refuseCbor(ContainerRequestContext ctx, ProtocolClaim claim) {
        String service = serviceOf(claim);
        if (service == null || claim.operation() == null || has(service, claim.operation())) {
            return;
        }
        if (CLOUDWATCH.equals(service) || LOGS.equals(service)) {
            ctx.abortWith(cbor(404, CORAL_NAMESPACE + UNKNOWN_OPERATION));
        }
    }

    /**
     * A CloudWatch Query action its API version does not have. The version is the one the request declares: 2010-08-01
     * has the model's operations, 2009-05-15 only {@code ListMetrics} and {@code GetMetricStatistics}, any other none.
     * A GET that declares none is of 2009-05-15; a POST that declares none is left to the handler, which serves the
     * current operations. A request naming no action is the controller's to answer.
     */
    private void refuseQuery(ContainerRequestContext ctx) {
        boolean get = "GET".equalsIgnoreCase(ctx.getMethod());
        MultivaluedMap<String, String> queryParameters = ctx.getUriInfo().getQueryParameters();
        String action = get
                ? AwsQueryServiceResolver.action(queryParameters)
                : AwsQueryServiceResolver.action(RequestBodyReader.formField(ctx, "Action"),
                        RequestBodyReader.formField(ctx, "Operation"));
        if (action == null) {
            return;
        }
        String version = get ? queryParameters.getFirst("Version") : RequestBodyReader.formField(ctx, "Version");
        String authorization = IamEnforcementFilter.requestAuthorization(ctx.getHeaderString("Authorization"),
                queryParameters);
        if (!CLOUDWATCH.equals(queryServiceResolver.resolve(authorization, action, version))) {
            return;
        }
        if (version == null && !get) {
            return;
        }
        String declared = version == null ? CLOUDWATCH_LEGACY_API_VERSION : version;
        if (!cloudWatchQueryOperations(declared).contains(action)) {
            ctx.abortWith(AwsQueryResponse.error("InvalidAction",
                    "Could not find operation " + action + " for version " + declared, AWS_FAULT_NAMESPACE, 404));
        }
    }

    private static Set<String> cloudWatchQueryOperations(String version) {
        return switch (version) {
            case CLOUDWATCH_LEGACY_API_VERSION -> CLOUDWATCH_LEGACY_OPERATIONS;
            case CLOUDWATCH_API_VERSION -> QueryServiceModels.operations(CLOUDWATCH);
            default -> Set.of();
        };
    }

    private static String serviceOf(ProtocolClaim claim) {
        return claim.service() == null ? null : claim.service().externalKey();
    }

    /**
     * Whether the service's model defines the operation; a service outside these two has them all. CloudWatch's JSON
     * and CBOR handler dispatches a name with its first letter upper-cased, so the name is checked as it dispatches it.
     */
    private static boolean has(String service, String operation) {
        if (CLOUDWATCH.equals(service)) {
            String dispatched = operation.isEmpty() ? operation
                    : operation.substring(0, 1).toUpperCase(Locale.ROOT) + operation.substring(1);
            return QueryServiceModels.operations(CLOUDWATCH).contains(dispatched);
        }
        Set<String> operations = RPC_OPERATIONS.get(service);
        return operations == null || operations.contains(operation);
    }

    /** In the media type of Floci's other JSON errors ({@link ProtocolErrorResponses#json}). */
    private static Response json(int status, String type) {
        return Response.status(status).type(MediaType.APPLICATION_JSON)
                .entity(JSON_MAPPER.writeValueAsString(AwsErrorResponse.omittingNullMessage(type, null))).build();
    }

    private static Response cbor(int status, String type) {
        return Response.status(status).type(CborErrorResponses.GENERIC_CBOR_MEDIA_TYPE)
                .header("smithy-protocol", "rpc-v2-cbor")
                .entity(CBOR_MAPPER.writeValueAsBytes(AwsErrorResponse.omittingNullMessage(type, null))).build();
    }

    /** The file's services and the operations of each. */
    static Map<String, Set<String>> parse(InputStream in) throws IOException {
        JsonNode services = JSON_MAPPER.readTree(in).path("services");
        if (!services.isObject() || services.isEmpty()) {
            throw new IllegalStateException(RESOURCE_NAME + " carries no services");
        }
        Map<String, Set<String>> found = new LinkedHashMap<>();
        services.properties().forEach(service -> {
            JsonNode operations = service.getValue().path("operations");
            if (!operations.isArray() || operations.isEmpty()) {
                throw new IllegalStateException(RESOURCE_NAME + " has no operations for " + service.getKey());
            }
            Set<String> names = new LinkedHashSet<>();
            operations.forEach(name -> names.add(JsonNodes.asText(name)));
            found.put(service.getKey(), Set.copyOf(names));
        });
        return Map.copyOf(found);
    }
}
