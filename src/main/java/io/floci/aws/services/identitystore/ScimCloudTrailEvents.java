package io.floci.aws.services.identitystore;

import io.floci.aws.core.common.AwsEndpoints;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.RegionResolver;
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
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Records the IAM Identity Center SCIM calls as CloudTrail management events under
 * {@code identitystore-scim.amazonaws.com}: "SCIM supports logging for the following operations as events in
 * CloudTrail", followed by the 15 operations {@link ScimController} serves
 * (https://docs.aws.amazon.com/singlesignon/latest/userguide/scim-logging-using-cloudtrail.html). The record
 * follows that page's examples:
 *
 * <ul>
 *   <li>The caller is the identity provider holding the bearer token: {@code "type": "WebIdentityUser"} and the
 *   account for a call that succeeds, {@code "type": "Unknown"} for one that fails, as the page's successful
 *   CreateUser and failed PatchGroup, CreateGroup and PatchUser records name it. A call whose bearer token or
 *   tenant is refused reaches no account, so it is not recorded.</li>
 *   <li>{@code requestParameters} carries the {@code tenantId}, the {@code id} of the user or group the path
 *   names, and the request body as {@code httpBody}.</li>
 *   <li>In a user or group, every value is written {@code HIDDEN_DUE_TO_SECURITY_REASONS} except
 *   {@code schemas}, {@code active}, {@code id} and {@code meta}, whose timestamps are written
 *   {@code "Oct 10, 2024, 1:23:45 PM"}, as the CreateUser example writes them.</li>
 *   <li>A patch's {@code Operations} are written {@code operations}, each with its {@code op} in capitals, its
 *   {@code path} as sent and its {@code value} hidden whole; its {@code schemas} are hidden, as the failed
 *   PatchGroup and PatchUser examples write them. These names are read in any case, as the controller reads
 *   them.</li>
 *   <li>{@code responseElements} is the answered user or group in the same form, null for a read-only call, for
 *   a call that answers nothing and for a failed one, which is recorded under its error's type and message.</li>
 *   <li>The calls carry a bearer token rather than a signature, so their Region is the one of the SCIM endpoint
 *   ({@code scim.<region>.amazonaws.com}) the client called, CloudTrail's {@code awsRegion} being "the AWS Region
 *   that the request was made to"
 *   (https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html),
 *   as the page's records of {@code scim.us-east-1.amazonaws.com} carry {@code "awsRegion": "us-east-1"}. A name
 *   that carries no Region, such as Floci's own address, gives the default Region.</li>
 * </ul>
 *
 * The page's examples carry the caller's {@code accessKeyId} redacted, so its value is not documented and the
 * record leaves it out.
 */
@ApplicationScoped
public class ScimCloudTrailEvents {

    private static final Logger LOG = Logger.getLogger(ScimCloudTrailEvents.class);
    private static final String EVENT_SOURCE = ServicePrincipals.of("identitystore-scim");
    private static final String UNAUTHORIZED = "UnauthorizedException";
    private static final Set<String> READ_ONLY = Set.of("GetGroup", "GetSchema", "GetUser", "ListGroups",
            "ListResourceTypes", "ListSchemas", "ListUsers", "ServiceProviderConfig");
    private static final Set<String> PATCHES = Set.of("PatchGroup", "PatchUser");
    private static final Set<String> SHOWN = Set.of("schemas", "active", "id");
    private static final Set<String> TIMESTAMPS = Set.of("created", "lastModified");
    /**
     * A timestamp as the IAM Identity Center SCIM CreateUser example writes one, with a comma after the year
     * ({@code "created" : "Oct 10, 2024, 1:23:45 PM"},
     * https://docs.aws.amazon.com/singlesignon/latest/userguide/scim-logging-using-cloudtrail.html).
     */
    private static final DateTimeFormatter RECORD_TIMESTAMP =
            CloudTrailShapes.RECORD_TIMESTAMP_WITH_COMMA;

    private final CloudTrailService cloudTrail;
    private final RegionResolver regions;
    private final CurrentVertxRequest currentRequest;
    private final ObjectMapper mapper;

    @Inject
    public ScimCloudTrailEvents(CloudTrailService cloudTrail, RegionResolver regions,
                                CurrentVertxRequest currentRequest, ObjectMapper mapper) {
        this.cloudTrail = cloudTrail;
        this.regions = regions;
        this.currentRequest = currentRequest;
        this.mapper = mapper;
    }

    /**
     * Records {@code eventName} on {@code tenantId}'s user or group {@code id} (null when the path names none),
     * sent with {@code body} (null when it carries none), as {@code response} answered it or as it failed with
     * {@code error} when that is set.
     */
    void record(String eventName, String tenantId, String id, String body, Response response, AwsException error) {
        if (error != null && UNAUTHORIZED.equals(error.getErrorCode())) {
            return;
        }
        try {
            boolean readOnly = READ_ONLY.contains(eventName);
            ObjectNode requestParameters = mapper.createObjectNode();
            JsonNode httpBody = body(body);
            if (httpBody != null) {
                requestParameters.set("httpBody", PATCHES.contains(eventName)
                        ? patch(httpBody) : resource(httpBody));
            }
            requestParameters.put("tenantId", tenantId);
            if (id != null) {
                requestParameters.put("id", id);
            }
            ObjectNode responseElements = error == null && !readOnly && response != null
                    && response.getEntity() instanceof JsonNode answer && answer.isObject()
                    ? resource(answer) : null;
            ObjectNode identity = mapper.createObjectNode();
            identity.put("type", error == null ? "WebIdentityUser" : "Unknown");
            identity.put("accountId", regions.getAccountId());
            HttpServerRequest request = request(currentRequest.getCurrent());
            String region = request == null ? null : AwsEndpoints.regionOfHost(request.getHeader("Host"), "scim");
            cloudTrail.emitManagementEvent(new CloudTrailService.ManagementEventInput(EVENT_SOURCE, eventName,
                    region, null, requestParameters, responseElements, readOnly,
                    request == null ? null : RequestSourceAddress.of(request),
                    request == null ? null : request.getHeader("User-Agent"), null,
                    error == null ? null : error.getErrorCode(), error == null ? null : error.getMessage(),
                    false, identity, null, null));
        } catch (RuntimeException e) {
            // The call is answered either way; a record that could not be written is logged, not raised.
            LOG.warnv(e, "Failed to record CloudTrail SCIM call {0}", eventName);
        }
    }

    /** A user or group with every value hidden but the ones the CreateUser example shows. */
    private ObjectNode resource(JsonNode source) {
        ObjectNode out = mapper.createObjectNode();
        for (Map.Entry<String, JsonNode> member : source.properties()) {
            if (SHOWN.contains(member.getKey())) {
                out.set(member.getKey(), member.getValue().deepCopy());
            } else if ("meta".equals(member.getKey()) && member.getValue().isObject()) {
                out.set("meta", meta(member.getValue()));
            } else {
                out.set(member.getKey(), hidden(member.getValue()));
            }
        }
        return out;
    }

    private ObjectNode patch(JsonNode source) {
        ObjectNode out = mapper.createObjectNode();
        for (Map.Entry<String, JsonNode> member : source.properties()) {
            if (!"operations".equals(lowercase(member.getKey())) || !member.getValue().isArray()) {
                out.set(member.getKey(), hidden(member.getValue()));
                continue;
            }
            ArrayNode operations = out.putArray("operations");
            for (JsonNode operation : member.getValue()) {
                if (!operation.isObject()) {
                    operations.add(hidden(operation));
                    continue;
                }
                ObjectNode written = operations.addObject();
                for (Map.Entry<String, JsonNode> field : operation.properties()) {
                    JsonNode value = field.getValue();
                    String name = lowercase(field.getKey());
                    if ("op".equals(name) && value.isString()) {
                        written.put("op", value.stringValue(null).toUpperCase(Locale.ROOT));
                    } else if ("path".equals(name)) {
                        written.set("path", value.deepCopy());
                    } else if ("value".equals(name)) {
                        written.put("value", CloudTrailShapes.HIDDEN);
                    } else {
                        written.set(field.getKey(), hidden(value));
                    }
                }
            }
        }
        return out;
    }

    /** A PatchOp attribute name as sent, lowercased: "Attribute names are case insensitive" (RFC 7643 section 2.1). */
    private static String lowercase(String name) {
        return name.toLowerCase(Locale.ROOT);
    }

    private ObjectNode meta(JsonNode source) {
        ObjectNode out = (ObjectNode) source.deepCopy();
        for (String name : TIMESTAMPS) {
            JsonNode value = source.get(name);
            if (value != null && value.isString()) {
                try {
                    out.put(name, RECORD_TIMESTAMP.format(Instant.parse(value.stringValue(null))));
                } catch (DateTimeParseException e) {
                    // A timestamp Floci did not write as an instant is recorded as answered.
                    out.set(name, value.deepCopy());
                }
            }
        }
        return out;
    }

    /** {@code value} with every text, number and boolean it holds hidden, its objects and arrays kept. */
    private JsonNode hidden(JsonNode value) {
        if (value.isObject()) {
            ObjectNode out = mapper.createObjectNode();
            value.properties().forEach(member -> out.set(member.getKey(), hidden(member.getValue())));
            return out;
        }
        if (value.isArray()) {
            ArrayNode out = mapper.createArrayNode();
            value.forEach(item -> out.add(hidden(item)));
            return out;
        }
        return value.isNull() ? value : mapper.getNodeFactory().textNode(CloudTrailShapes.HIDDEN);
    }

    private JsonNode body(String body) {
        if (body == null || body.isBlank()) {
            return null;
        }
        try {
            JsonNode node = mapper.readTree(body);
            return node != null && node.isObject() ? node : null;
        } catch (JacksonException e) {
            // A body that is not a JSON object carries no member the record reads.
            return null;
        }
    }

    private static HttpServerRequest request(RoutingContext routingContext) {
        return routingContext == null ? null : routingContext.request();
    }
}
