package io.floci.aws.services.route53resolver;

import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.Digests;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.PaginatedResult;
import io.floci.aws.core.common.Pagination;
import io.floci.aws.core.common.S3Uri;
import io.floci.aws.core.common.dns.DnsLookupHelper;
import io.floci.aws.core.storage.AccountAwareStorageBackend;
import io.floci.aws.core.storage.StorageFactory;
import io.floci.aws.services.ec2.Ec2Service;
import io.floci.aws.services.ec2.model.NetworkInterface;
import io.floci.aws.services.ec2.model.Subnet;
import io.floci.aws.services.ec2.model.Vpc;
import io.floci.aws.services.s3.S3Service;
import io.floci.core.storage.InMemoryStorage;
import io.floci.core.storage.StorageBackend;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.BiConsumer;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Route 53 Resolver: DNS Firewall (managed + custom domain lists, rule groups with
 * their rules and VPC associations), resolver endpoints, resolver rules, resolver
 * rule / VPC associations, and query logging configurations with their VPC
 * associations.
 *
 * <p>LZA's {@code Custom::ResolverManagedDomainList} Lambda resolves a managed
 * list's Id by Name via {@code ListFirewallDomainLists}, so the AWS-managed
 * lists must exist without any create call. Their ids are derived
 * deterministically from region+name so they are stable across restarts
 * without needing storage — this predates the rest of this class and is left
 * untouched; only custom (created) resources use the stores below.</p>
 *
 * <p>All create/update operations complete synchronously: real AWS transitions
 * resources through CREATING/UPDATING before a terminal state; this emulator
 * returns the terminal state immediately (same convention as
 * {@code ServiceCatalogService.copyProduct} and others — see CS-021).</p>
 */
@ApplicationScoped
public class Route53ResolverService {

    private static final Logger LOG = Logger.getLogger(Route53ResolverService.class);

    public static final String MANAGED_OWNER_NAME = "Route 53 Resolver DNS Firewall";

    /**
     * Route 53 Resolver models two error vocabularies, and which one applies is per-operation.
     * The resolver endpoint / rule / association operations list the singular
     * {@code InvalidParameterException}; the later DNS Firewall operations list
     * {@code ValidationException} and do not model {@code InvalidParameterException} at all
     * (see {@code CreateFirewallDomainList} and {@code ListFirewallDomainLists} in botocore's
     * route53resolver/2018-04-01 model). The plural {@code InvalidParametersException} this
     * service used to raise belongs to Service Catalog and exists nowhere in this model.
     */
    private static final String INVALID_PARAMETER = "InvalidParameterException";
    /** The DNS Firewall family's parameter-rejection error. See {@link #INVALID_PARAMETER}. */
    private static final String VALIDATION = "ValidationException";

    /** The ListResolverRules filter names, lower-cased without underscores, and the rule field each one reads. */
    private static final Map<String, String> RULE_FILTER_FIELDS = Map.of(
            "creatorrequestid", "CreatorRequestId",
            "domainname", "DomainName",
            "name", "Name",
            "resolverendpointid", "ResolverEndpointId",
            "status", "Status",
            "type", "RuleType");

    /** The config fields the DNSSEC listing filters on, keyed as the normalized filter name. */
    private static final Map<String, String> DNSSEC_FILTER_FIELDS = Map.of(
            "id", "Id",
            "ownerid", "OwnerId",
            "resourceid", "ResourceId",
            "validationstatus", "ValidationStatus");

    /** The endpoint fields the endpoint listing filters on, keyed as the normalized filter name. */
    private static final Map<String, String> ENDPOINT_FILTER_FIELDS = Map.of(
            "creatorrequestid", "CreatorRequestId",
            "direction", "Direction",
            "hostvpcid", "HostVPCId",
            "ipaddresscount", "IpAddressCount",
            "name", "Name",
            "securitygroupids", "SecurityGroupIds",
            "status", "Status");

    /** The association fields the association listing filters on, keyed as the normalized filter name. */
    private static final Map<String, String> ASSOCIATION_FILTER_FIELDS = Map.of(
            "name", "Name",
            "resolverruleid", "ResolverRuleId",
            "status", "Status",
            "vpcid", "VPCId");

    /** The AWS-managed domain lists available in commercial regions. */
    static final List<String> AWS_MANAGED_DOMAIN_LIST_NAMES = List.of(
            "AWSManagedDomainsAggregateThreatList",
            "AWSManagedDomainsAmazonGuardDutyThreatList",
            "AWSManagedDomainsBotnetCommandandControl",
            "AWSManagedDomainsMalwareDomainList");

    /**
     * A domain specification as the DNS Firewall API reference gives it: an optional leading {@code *}, then only
     * letters, digits, hyphens and the periods between labels. Its 1 to 255 characters are checked apart.
     */
    private static final Pattern FIREWALL_DOMAIN = Pattern.compile("\\*?[A-Za-z0-9.-]*");

    /** The {@code UpdateFirewallDomains} operations a custom domain list takes; {@code DENY} is AutoAllowlist's. */
    private static final List<String> FIREWALL_DOMAIN_OPERATIONS = List.of("ADD", "REMOVE", "REPLACE");

    /** botocore {@code RuleTypeOption}. */
    private static final List<String> RULE_TYPES = List.of("FORWARD", "SYSTEM", "RECURSIVE", "DELEGATE");

    /** botocore {@code ResolverEndpointType}. */
    private static final List<String> ENDPOINT_TYPES = List.of("IPV6", "IPV4", "DUALSTACK");

    /**
     * The field a query logging configuration is filtered on as {@code Destination}: "The Amazon Web Services service
     * that you want to forward query logs to. Valid values include the following: S3, CloudWatchLogs,
     * KinesisFirehose" (botocore's {@code Filter.Name}), the service of its {@code DestinationArn}.
     */
    private static final String QUERY_LOG_DESTINATION = "Destination";

    /** The {@code Destination} each destination ARN's service is, by the ARN's service. */
    private static final Map<String, String> QUERY_LOG_DESTINATIONS = Map.of(
            "s3", "S3", "logs", "CloudWatchLogs", "firehose", "KinesisFirehose");

    /**
     * The ListResolverQueryLogConfigs filter names and sort keys, normalized as {@link #filtered} reads them, and the
     * configuration field each one reads. {@code Destination} is the service of the destination's ARN, read through
     * {@link #QUERY_LOG_DESTINATION}, which no stored field holds.
     */
    private static final Map<String, String> QUERY_LOG_CONFIG_FIELDS = Map.ofEntries(
            Map.entry("arn", "Arn"),
            Map.entry("associationcount", "AssociationCount"),
            Map.entry("creationtime", "CreationTime"),
            Map.entry("creatorrequestid", "CreatorRequestId"),
            Map.entry("destination", QUERY_LOG_DESTINATION),
            Map.entry("destinationarn", "DestinationArn"),
            Map.entry("id", "Id"),
            Map.entry("name", "Name"),
            Map.entry("ownerid", "OwnerId"),
            Map.entry("sharestatus", "ShareStatus"),
            Map.entry("status", "Status"));

    /** The ListResolverQueryLogConfigAssociations filter names and sort keys, as {@link #QUERY_LOG_CONFIG_FIELDS}. */
    private static final Map<String, String> QUERY_LOG_ASSOCIATION_FIELDS = Map.of(
            "creationtime", "CreationTime",
            "error", "Error",
            "id", "Id",
            "resolverquerylogconfigid", "ResolverQueryLogConfigId",
            "resourceid", "ResourceId",
            "status", "Status");

    public record FirewallDomainList(String id, String arn, String name, String managedOwnerName) {
    }

    private final StorageBackend<String, ObjectNode> domainListStore;
    /**
     * Each custom domain list's domains, keyed by list id, as {@code Domains}. Kept beside the list for the reason
     * {@link #endpointIpRequestStore} is: the modeled {@code FirewallDomainList} shape carries only their count.
     */
    private final StorageBackend<String, ObjectNode> domainStore;
    private final StorageBackend<String, ObjectNode> endpointStore;
    private final StorageBackend<String, ObjectNode> ruleStore;
    private final StorageBackend<String, ObjectNode> ruleAssociationStore;
    private final StorageBackend<String, ObjectNode> dnssecConfigStore;
    /**
     * The {@code IpAddressRequests} each endpoint was created with, keyed by endpoint id.
     * Kept beside the endpoint rather than on it: the modeled {@code ResolverEndpoint} shape
     * carries {@code IpAddressCount} and no IP list, and the handlers return the stored node
     * verbatim, so holding the addresses on the resource would put an unmodeled member on the
     * wire. Read by the CreatorRequestId conflict check and ListResolverEndpointIpAddresses.
     * Also holds the endpoint's region and, in {@code NetworkInterfaces}, the EC2 interface
     * behind each address (see {@link #createEndpointInterfaces}).
     */
    private final StorageBackend<String, ObjectNode> endpointIpRequestStore;
    /**
     * Tags keyed by resource ARN, each an object of key to value. Kept apart from the resources
     * for the same reason as {@link #endpointIpRequestStore}: none of the modeled resource
     * shapes carries {@code Tags}, and the handlers return stored nodes verbatim.
     */
    private final StorageBackend<String, ObjectNode> tagStore;
    private final StorageBackend<String, ObjectNode> queryLogConfigStore;
    private final StorageBackend<String, ObjectNode> queryLogAssociationStore;
    private final StorageBackend<String, ObjectNode> firewallRuleGroupStore;
    /** A rule group's rules, keyed by the group's id and a key of the rule's own; a rule has no id or ARN of its own. */
    private final StorageBackend<String, ObjectNode> firewallRuleStore;
    private final StorageBackend<String, ObjectNode> firewallRuleGroupAssociationStore;
    private final ObjectMapper objectMapper;
    /** Null only in hermetic tests built without one; subnets are then treated as unknown. */
    private final Ec2Service ec2Service;
    /** Reads the files {@code ImportFirewallDomains} names; null only in hermetic tests built without one. */
    private final S3Service s3Service;

    @Inject
    public Route53ResolverService(StorageFactory storageFactory, ObjectMapper objectMapper, Ec2Service ec2Service,
                                  S3Service s3Service) {
        this.domainListStore = storageFactory.create("route53resolver", "route53resolver-domain-lists.json",
                new TypeReference<Map<String, ObjectNode>>() {});
        this.domainStore = storageFactory.create("route53resolver", "route53resolver-domain-list-domains.json",
                new TypeReference<Map<String, ObjectNode>>() {});
        this.endpointStore = storageFactory.create("route53resolver", "route53resolver-endpoints.json",
                new TypeReference<Map<String, ObjectNode>>() {});
        this.ruleStore = storageFactory.create("route53resolver", "route53resolver-rules.json",
                new TypeReference<Map<String, ObjectNode>>() {});
        this.ruleAssociationStore = storageFactory.create("route53resolver",
                "route53resolver-rule-associations.json", new TypeReference<Map<String, ObjectNode>>() {});
        this.dnssecConfigStore = storageFactory.create("route53resolver",
                "route53resolver-dnssec-configs.json", new TypeReference<Map<String, ObjectNode>>() {});
        this.endpointIpRequestStore = storageFactory.create("route53resolver",
                "route53resolver-endpoint-ip-requests.json",
                new TypeReference<Map<String, ObjectNode>>() {});
        this.tagStore = storageFactory.create("route53resolver", "route53resolver-tags.json",
                new TypeReference<Map<String, ObjectNode>>() {});
        this.queryLogConfigStore = storageFactory.create("route53resolver",
                "route53resolver-query-log-configs.json", new TypeReference<Map<String, ObjectNode>>() {});
        this.queryLogAssociationStore = storageFactory.create("route53resolver",
                "route53resolver-query-log-config-associations.json",
                new TypeReference<Map<String, ObjectNode>>() {});
        this.firewallRuleGroupStore = storageFactory.create("route53resolver",
                "route53resolver-firewall-rule-groups.json", new TypeReference<Map<String, ObjectNode>>() {});
        this.firewallRuleStore = storageFactory.create("route53resolver",
                "route53resolver-firewall-rules.json", new TypeReference<Map<String, ObjectNode>>() {});
        this.firewallRuleGroupAssociationStore = storageFactory.create("route53resolver",
                "route53resolver-firewall-rule-group-associations.json",
                new TypeReference<Map<String, ObjectNode>>() {});
        this.objectMapper = objectMapper;
        this.ec2Service = ec2Service;
        this.s3Service = s3Service;
    }

    // Package-private for hermetic tests: pass in-memory StorageBackends directly, so a test
    // can put a store into a state the public API cannot produce (e.g. an endpoint whose
    // IpAddressRequests record is missing).
    Route53ResolverService(StorageBackend<String, ObjectNode> domainListStore,
                           StorageBackend<String, ObjectNode> endpointStore,
                           StorageBackend<String, ObjectNode> ruleStore,
                           StorageBackend<String, ObjectNode> ruleAssociationStore,
                           StorageBackend<String, ObjectNode> dnssecConfigStore,
                           StorageBackend<String, ObjectNode> endpointIpRequestStore,
                           StorageBackend<String, ObjectNode> tagStore,
                           ObjectMapper objectMapper) {
        this(domainListStore, endpointStore, ruleStore, ruleAssociationStore, dnssecConfigStore,
                endpointIpRequestStore, tagStore,
                objectMapper, null);
    }

    Route53ResolverService(StorageBackend<String, ObjectNode> domainListStore,
                           StorageBackend<String, ObjectNode> endpointStore,
                           StorageBackend<String, ObjectNode> ruleStore,
                           StorageBackend<String, ObjectNode> ruleAssociationStore,
                           StorageBackend<String, ObjectNode> dnssecConfigStore,
                           StorageBackend<String, ObjectNode> endpointIpRequestStore,
                           StorageBackend<String, ObjectNode> tagStore,
                           ObjectMapper objectMapper, Ec2Service ec2Service) {
        this.domainListStore = domainListStore;
        this.domainStore = new InMemoryStorage<>();
        this.endpointStore = endpointStore;
        this.ruleStore = ruleStore;
        this.ruleAssociationStore = ruleAssociationStore;
        this.dnssecConfigStore = dnssecConfigStore;
        this.endpointIpRequestStore = endpointIpRequestStore;
        this.tagStore = tagStore;
        this.queryLogConfigStore = new InMemoryStorage<>();
        this.queryLogAssociationStore = new InMemoryStorage<>();
        this.firewallRuleGroupStore = new InMemoryStorage<>();
        this.firewallRuleStore = new InMemoryStorage<>();
        this.firewallRuleGroupAssociationStore = new InMemoryStorage<>();
        this.objectMapper = objectMapper;
        this.ec2Service = ec2Service;
        this.s3Service = null;
    }

    public List<FirewallDomainList> listFirewallDomainLists(String region) {
        return AWS_MANAGED_DOMAIN_LIST_NAMES.stream()
                .map(name -> managedList(region, name))
                .toList();
    }

    public FirewallDomainList getFirewallDomainList(String region, String id) {
        for (FirewallDomainList list : listFirewallDomainLists(region)) {
            if (list.id().equals(id)) {
                return list;
            }
        }
        throw new AwsException("ResourceNotFoundException", "Firewall domain list not found: " + id, 404);
    }

    // ---------- Custom firewall domain lists ----------

    public synchronized ObjectNode createFirewallDomainList(JsonNode request, String region, String accountId) {
        String name = requireText(request, "Name", VALIDATION);
        JsonNode tags = validatedTags(request.get("Tags"), VALIDATION);
        Optional<ObjectNode> replay = replayOf(domainListStore, request, region);
        if (replay.isPresent()) {
            return replay.get();
        }
        String id = id("rslvr-fdl");
        ObjectNode list = objectMapper.createObjectNode();
        list.put("Id", id);
        list.put("Arn", AwsArnUtils.Arn.of("route53resolver", region, accountId, "firewall-domain-list/" + id).toString());
        list.put("Name", name);
        list.put("DomainCount", 0);
        list.put("Status", "COMPLETE");
        list.put("CreatorRequestId", text(request, "CreatorRequestId"));
        list.put("ManagedOwnerName", (String) null);
        list.put("CreationTime", Instant.now().toString());
        list.put("ModificationTime", Instant.now().toString());
        domainListStore.put(id, list);
        putTags(list, tags);
        return list.deepCopy();
    }

    public ObjectNode deleteFirewallDomainList(String id, String region) {
        ObjectNode list = require(domainListStore, id, "firewall domain list", region);
        domainListStore.delete(id);
        domainStore.delete(id);
        tagStore.delete(text(list, "Arn"));
        ObjectNode result = list.deepCopy();
        result.put("Status", "DELETING");
        return result;
    }

    /**
     * Applies {@code Operation} to a custom domain list's domains: {@code ADD} joins them to the list,
     * {@code REMOVE} takes out those it holds, {@code REPLACE} leaves exactly them. Each is kept with the trailing
     * period AWS lists domains with, and once whatever its case, DNS names being case-insensitive (RFC 4343). The
     * list is updated at once, as the other writes here are, so the request is answered {@code UPDATING}, as AWS
     * answers it, and the list reads {@code COMPLETE} after it. An AWS-managed list is not stored here, so it is not
     * found, as {@code DeleteFirewallDomainList} answers it: AWS lets no one view or edit those lists' domains.
     *
     * @see <a href="https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_UpdateFirewallDomains.html">UpdateFirewallDomains</a>
     */
    public synchronized ObjectNode updateFirewallDomains(JsonNode request, String region) {
        String id = requireText(request, "FirewallDomainListId", VALIDATION);
        String operation = requireText(request, "Operation", VALIDATION);
        if (!FIREWALL_DOMAIN_OPERATIONS.contains(operation)) {
            throw new AwsException(VALIDATION, "Operation must be one of ADD, REMOVE or REPLACE", 400);
        }
        JsonNode requested = request.get("Domains");
        if (requested == null || !requested.isArray()) {
            throw new AwsException(VALIDATION, "Domains is required", 400);
        }
        List<String> domains = new ArrayList<>();
        for (JsonNode domain : requested) {
            domains.add(firewallDomain(domain));
        }
        ObjectNode list = require(domainListStore, id, "firewall domain list", region);

        Map<String, String> held = new TreeMap<>();
        if (!"REPLACE".equals(operation)) {
            for (String domain : domainsOf(id)) {
                held.put(domain.toLowerCase(Locale.ROOT), domain);
            }
        }
        for (String domain : domains) {
            String key = domain.toLowerCase(Locale.ROOT);
            if ("REMOVE".equals(operation)) {
                held.remove(key);
            } else {
                held.putIfAbsent(key, domain);
            }
        }
        storeDomains(id, list, held.values());

        ObjectNode result = objectMapper.createObjectNode();
        result.put("Id", id);
        result.put("Name", text(list, "Name"));
        result.put("Status", "UPDATING");
        result.put("StatusMessage", "Updating the Firewall Domain List");
        return result;
    }

    /**
     * Replaces a custom domain list's domains with those of a text file in S3, one domain per line, each validated as
     * {@code UpdateFirewallDomains} validates its {@code Domains}, kept as {@code REPLACE} keeps them. {@code REPLACE}
     * is the only {@code Operation} the API reference allows. The file must be in a bucket of the list's Region.
     *
     * <p>The reference leaves the following open, and Floci chooses, unconfirmed against AWS: only an
     * {@code s3://bucket/key} URI is taken; a file that cannot be read (no such bucket or key, a bucket of another
     * Region) or that holds an invalid line is {@code ValidationException} and leaves the list unchanged, rather
     * than a list marked {@code COMPLETE_IMPORT_FAILED}; blank lines and the spaces around a domain are ignored; the
     * request is answered {@code IMPORTING} and the list reads {@code COMPLETE} at once, as the other writes here
     * complete synchronously; and the file is read without checking the caller's {@code s3:GetObject}, the Service
     * Authorization Reference naming no dependent action for {@code route53resolver:ImportFirewallDomains}.
     *
     * @see <a href="https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_ImportFirewallDomains.html">ImportFirewallDomains</a>
     */
    public synchronized ObjectNode importFirewallDomains(JsonNode request, String region) {
        String id = requireText(request, "FirewallDomainListId", VALIDATION);
        String operation = requireText(request, "Operation", VALIDATION);
        if (!"REPLACE".equals(operation)) {
            throw new AwsException(VALIDATION, "Operation must be REPLACE", 400);
        }
        String url = requireText(request, "DomainFileUrl", VALIDATION);
        S3Uri file;
        try {
            file = S3Uri.parse(url);
        } catch (IllegalArgumentException e) {
            throw new AwsException(VALIDATION, "DomainFileUrl must be an s3://bucket/key URI: " + url, 400);
        }
        if (file.key().isEmpty() || file.key().endsWith("/")) {
            throw new AwsException(VALIDATION, "DomainFileUrl must name an object: " + url, 400);
        }
        ObjectNode list = require(domainListStore, id, "firewall domain list", region);

        Map<String, String> held = new TreeMap<>();
        for (String domain : readDomainFile(file, url, region)) {
            held.putIfAbsent(domain.toLowerCase(Locale.ROOT), domain);
        }
        storeDomains(id, list, held.values());

        ObjectNode result = objectMapper.createObjectNode();
        result.put("Id", id);
        result.put("Name", text(list, "Name"));
        result.put("Status", "IMPORTING");
        return result;
    }

    /** The domains of the file, each as a domain specification; any line that is not one refuses the whole file. */
    private List<String> readDomainFile(S3Uri file, String url, String region) {
        String bucketRegion = s3Service.findBucketRegion(file.bucket())
                .orElseThrow(() -> unreadableDomainFile(url));
        if (!bucketRegion.equals(region)) {
            throw new AwsException(VALIDATION,
                    "The domain file must be in a bucket in " + region + ", not " + bucketRegion + ": " + url, 400);
        }
        List<String> domains = new ArrayList<>();
        try (InputStream raw = s3Service.openObjectStream(file.bucket(), file.key(), null);
             BufferedReader lines = new BufferedReader(new InputStreamReader(raw, StandardCharsets.UTF_8))) {
            String line;
            while ((line = lines.readLine()) != null) {
                String domain = line.strip();
                if (!domain.isEmpty()) {
                    domains.add(firewallDomain(domain));
                }
            }
        } catch (AwsException e) {
            if (VALIDATION.equals(e.getErrorCode())) {
                throw e;
            }
            throw unreadableDomainFile(url);
        } catch (IOException | UncheckedIOException e) {
            throw unreadableDomainFile(url);
        }
        return domains;
    }

    private static AwsException unreadableDomainFile(String url) {
        return new AwsException(VALIDATION, "Unable to read the domain file: " + url, 400);
    }

    /** Makes {@code domains} the list's domains, with its {@code DomainCount} and {@code ModificationTime}. */
    private void storeDomains(String id, ObjectNode list, Collection<String> domains) {
        ObjectNode stored = objectMapper.createObjectNode();
        ArrayNode storedDomains = stored.putArray("Domains");
        domains.forEach(storedDomains::add);
        domainStore.put(id, stored);
        list.put("DomainCount", domains.size());
        list.put("ModificationTime", Instant.now().toString());
        domainListStore.put(id, list);
    }

    /**
     * A page of a custom domain list's domains, in name order: {@code MaxResults} of them, 100 when absent and at most
     * 5000, and a {@code NextToken} when more remain. ListFirewallDomains models no
     * {@code InvalidNextTokenException}, so a token it did not mint is {@code ValidationException}.
     *
     * @see <a href="https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_ListFirewallDomains.html">ListFirewallDomains</a>
     */
    public ObjectNode listFirewallDomains(String id, JsonNode maxResults, String nextToken, String region) {
        if (id == null || id.isBlank()) {
            throw new AwsException(VALIDATION, "FirewallDomainListId is required", 400);
        }
        int pageSize = 100;
        if (maxResults != null && !maxResults.isNull()) {
            if (!maxResults.isIntegralNumber() || !JsonNodes.canConvertToInt(maxResults)
                    || JsonNodes.intValue(maxResults) < 1 || JsonNodes.intValue(maxResults) > 5000) {
                throw new AwsException(VALIDATION, "MaxResults must be an integer between 1 and 5000", 400);
            }
            pageSize = JsonNodes.intValue(maxResults);
        }
        require(domainListStore, id, "firewall domain list", region);
        PaginatedResult<String> paged = Pagination.paginate(domainsOf(id),
                domain -> domain.toLowerCase(Locale.ROOT), pageSize, nextToken, "firewall-domains:" + id,
                token -> new AwsException(VALIDATION, "Invalid next token: " + token, 400));
        ObjectNode result = objectMapper.createObjectNode();
        ArrayNode page = result.putArray("Domains");
        paged.items().forEach(page::add);
        if (paged.nextToken() != null) {
            result.put("NextToken", paged.nextToken());
        }
        return result;
    }

    private List<String> domainsOf(String listId) {
        List<String> domains = new ArrayList<>();
        domainStore.get(listId).ifPresent(stored -> stored.path("Domains")
                .forEach(domain -> domains.add(JsonNodes.asText(domain))));
        return domains;
    }

    /** {@code domain} as a domain specification, with the trailing period AWS lists it with. */
    private static String firewallDomain(JsonNode domain) {
        if (domain == null || !domain.isString()) {
            throw new AwsException(VALIDATION, "Invalid domain: " + domain, 400);
        }
        return firewallDomain(JsonNodes.asText(domain));
    }

    /** {@code value} as a domain specification, with the trailing period AWS lists it with. */
    private static String firewallDomain(String value) {
        if (value == null || value.isEmpty() || value.length() > 255 || !FIREWALL_DOMAIN.matcher(value).matches()) {
            throw new AwsException(VALIDATION, "Invalid domain: " + value, 400);
        }
        return value.endsWith(".") ? value : value + ".";
    }

    public List<ObjectNode> listCustomFirewallDomainLists(String region) {
        return recordsIn(domainListStore, region);
    }

    public Optional<ObjectNode> getCustomFirewallDomainList(String id, String region) {
        return domainListStore.get(id).filter(list -> inRegion(list, region)).map(ObjectNode::deepCopy);
    }

    // ---------- DNS Firewall configuration ----------

    /**
     * The DNS Firewall configuration of the VPC {@code resourceId}. AWS answers this for any VPC the
     * caller can see whether or not anyone has configured it: the model has no create, and
     * {@code FirewallFailOpen} reads as its documented default, {@code DISABLED}, until
     * {@code UpdateFirewallConfig} changes it. That operation is not modelled here, so nothing can
     * move the value away from the default and the configuration is derived instead of stored. Its
     * id comes from region plus VPC, so repeated reads of an untouched VPC answer with the same one,
     * as the AWS-managed domain lists derive theirs from region plus name.
     *
     * <p>A missing {@code ResourceId} is refused with {@link #VALIDATION}, which is what the DNS
     * Firewall family models. A VPC EC2 does not know is refused as not found rather than with the
     * {@code AccessDeniedException} the DNSSEC configuration reads answer there: AWS records this
     * read naming the VPC it cannot find, so the two families do not share a refusal.</p>
     *
     * @see <a href="https://docs.aws.amazon.com/Route53/latest/APIReference/API_GetFirewallConfig.html">GetFirewallConfig</a>
     */
    public ObjectNode getFirewallConfig(String resourceId, String region, String accountId) {
        if (resourceId == null || resourceId.isBlank()) {
            throw new AwsException(VALIDATION, "ResourceId is required", 400);
        }
        Vpc vpc = requireFirewallVpc(resourceId, region);
        ObjectNode config = objectMapper.createObjectNode();
        config.put("Id", "rslvr-fc-" + deterministicHex(region + "|" + resourceId, 16));
        config.put("ResourceId", resourceId);
        config.put("OwnerId", vpc != null ? vpc.getOwnerId() : accountId);
        config.put("FirewallFailOpen", "DISABLED");
        return config;
    }

    // ---------- Resolver endpoints ----------

    public synchronized ObjectNode createResolverEndpoint(JsonNode request, String region, String accountId) {
        requireText(request, "Name", INVALID_PARAMETER);
        String direction = requireText(request, "Direction", INVALID_PARAMETER);
        String idPrefix = endpointIdPrefix(direction);
        JsonNode ipAddresses = ipAddressesOf(request);
        JsonNode tags = validatedTags(request.get("Tags"), INVALID_PARAMETER);
        if (!ipAddresses.isArray() || ipAddresses.isEmpty()) {
            throw new AwsException(INVALID_PARAMETER, "IpAddresses is required", 400);
        }
        // IpAddresses is modeled list min 2 / max 20: a resolver endpoint needs at
        // least two addresses for redundancy.
        int ipAddressCount = ipAddresses.size();
        if (ipAddressCount < 2) {
            throw new AwsException(INVALID_PARAMETER,
                    "IpAddresses must contain at least two IP addresses.", 400);
        }
        if (ipAddressCount > 20) {
            throw new AwsException(INVALID_PARAMETER,
                    "IpAddresses must contain at most twenty IP addresses.", 400);
        }
        Optional<ObjectNode> replay = replayOf(endpointStore, request, region);
        if (replay.isPresent()) {
            ObjectNode existing = replay.get();
            requireReplayMatches(existing, request, "Name", "Direction", "SecurityGroupIds");
            requireSameIpRequests(existing, request, ipAddresses);
            return existing;
        }
        String id = id(idPrefix);
        ObjectNode endpoint = objectMapper.createObjectNode();
        endpoint.put("Id", id);
        endpoint.put("Arn", AwsArnUtils.Arn.of("route53resolver", region, accountId, "resolver-endpoint/" + id).toString());
        endpoint.put("Name", text(request, "Name"));
        endpoint.put("Direction", direction);
        endpoint.set("SecurityGroupIds", request.path("SecurityGroupIds").deepCopy());
        endpoint.put("IpAddressCount", ipAddresses.size());
        ArrayNode normalized = normalizedIpRequests(ipAddresses);
        Map<String, Subnet> subnets = subnetsOf(normalized, region);
        // AWS: HostVPCId is the VPC of the endpoint's subnets (first subnet in request order).
        // When EC2 knows none of them the invented vpc-<hex> is kept purely for back-compat with
        // Floci's earlier accept-any-subnet behaviour; what AWS does there is unverified.
        String hostVpc = null;
        for (JsonNode r : ipAddresses) {
            Subnet known = subnets.get(text(r, "SubnetId"));
            if (known != null) {
                hostVpc = known.getVpcId();
                break;
            }
        }
        endpoint.put("HostVPCId", hostVpc != null ? hostVpc : "vpc-" + deterministicHex(id, 8));
        endpoint.put("Status", "OPERATIONAL");
        endpoint.put("CreatorRequestId", text(request, "CreatorRequestId"));
        endpoint.put("CreationTime", Instant.now().toString());
        endpoint.put("ModificationTime", Instant.now().toString());
        // Before anything is stored, so an address EC2 refuses leaves no endpoint behind.
        ArrayNode interfaces = createEndpointInterfaces(id, normalized, subnets,
                securityGroupIdsOf(request), region);
        endpointStore.put(id, endpoint);
        ObjectNode record = objectMapper.createObjectNode();
        record.set("IpAddressRequests", normalized);
        record.put("Region", region);
        record.set("NetworkInterfaces", interfaces);
        endpointIpRequestStore.put(id, record);
        putTags(endpoint, tags);
        return endpoint.deepCopy();
    }

    private Map<String, Subnet> subnetsOf(JsonNode requests, String region) {
        List<String> ids = new ArrayList<>();
        requests.forEach(r -> {
            String subnetId = text(r, "SubnetId");
            if (subnetId != null && !ids.contains(subnetId)) {
                ids.add(subnetId);
            }
        });
        Map<String, Subnet> found = new LinkedHashMap<>();
        if (ec2Service != null && !ids.isEmpty()) {
            ec2Service.describeSubnets(region, ids, Map.of()).forEach(sn -> found.put(sn.getSubnetId(), sn));
        }
        return found;
    }

    private List<String> securityGroupIdsOf(JsonNode request) {
        List<String> ids = new ArrayList<>();
        request.path("SecurityGroupIds").forEach(sg -> ids.add(JsonNodes.asText(sg)));
        return ids;
    }

    /**
     * One EC2 network interface per address, which is how AWS backs a resolver endpoint ("Resolver
     * creates a network interface for each subnet and IP address", Route 53 developer guide), made
     * the way ECS makes an awsvpc task's: created in the address's subnet with the request's
     * {@code Ip}, or one EC2 picks, and the endpoint's security groups, then held for the service so
     * the account cannot delete it from under the endpoint. EC2's allocator then keeps instances,
     * other interfaces and other endpoints off the address, and refuses an explicit one in use.
     *
     * <p>Entries line up with {@code requests}: the interface's id and address, or null where none
     * is made, for a subnet EC2 does not know (Floci has always accepted those) or an IPv6-only
     * request. ponytail: Floci's EC2 interfaces are IPv4 only; IPv6 addresses are kept as given.
     * A refusal deletes the interfaces already made and is raised in Route 53 Resolver's codes.
     */
    private ArrayNode createEndpointInterfaces(String endpointId, JsonNode requests, Map<String, Subnet> subnets,
                                               List<String> securityGroupIds, String region) {
        ArrayNode out = objectMapper.createArrayNode();
        requests.forEach(r -> out.addNull());
        List<String> created = new ArrayList<>();
        try {
            // Explicit addresses first, so an address EC2 picks for one entry is never one that a
            // later entry asks for; the stored list keeps the request order.
            for (boolean explicitPass : new boolean[] {true, false}) {
                for (int i = 0; i < requests.size(); i++) {
                    JsonNode r = requests.get(i);
                    String subnetId = text(r, "SubnetId");
                    String ip = text(r, "Ip");
                    if ((ip != null) != explicitPass || !subnets.containsKey(subnetId)
                            || (ip == null && text(r, "Ipv6") != null)) {
                        continue;
                    }
                    NetworkInterface eni = ec2Service.createNetworkInterface(region, subnetId,
                            "Route 53 Resolver: " + endpointId, ip, List.of(), securityGroupIds, List.of());
                    created.add(eni.getNetworkInterfaceId());
                    ec2Service.holdNetworkInterfaceForService(region, eni.getNetworkInterfaceId());
                    out.set(i, objectMapper.createObjectNode()
                            .put("NetworkInterfaceId", eni.getNetworkInterfaceId())
                            .put("Ip", eni.getPrivateIpAddress()));
                }
            }
        } catch (RuntimeException e) {
            // Any failure, not only EC2's refusals, would otherwise leave the interfaces made so far.
            deleteEndpointInterfaces(region, created);
            throw e instanceof AwsException refusal ? asResolverRejection(refusal) : e;
        }
        return out;
    }

    /**
     * EC2's refusal in a code CreateResolverEndpoint models. The model names no error for an
     * address already in use or a subnet with none left, so those take InvalidRequestException
     * ("The request is invalid"); anything else EC2 refuses here (an address outside the subnet, a
     * security group it does not know) is a parameter that is not valid.
     */
    private static AwsException asResolverRejection(AwsException e) {
        String code = switch (e.getErrorCode()) {
            case "InvalidIPAddress.InUse", "InsufficientFreeAddressesInSubnet" -> "InvalidRequestException";
            default -> INVALID_PARAMETER;
        };
        return new AwsException(code, e.getMessage(), 400);
    }

    /**
     * Releases and deletes the interfaces, the way ECS tears down a task's. One that is already gone
     * is skipped silently; any other failure is logged and the rest are still deleted, so one
     * interface EC2 will not delete does not strand the others.
     */
    private void deleteEndpointInterfaces(String region, List<String> interfaceIds) {
        for (String eniId : interfaceIds) {
            try {
                ec2Service.releaseNetworkInterfaceFromService(region, eniId);
                ec2Service.deleteNetworkInterface(region, eniId);
            } catch (AwsException e) {
                if ("InvalidNetworkInterfaceID.NotFound".equals(e.getErrorCode())) {
                    // Expected: the interface is already deleted, so there is nothing left to free.
                    continue;
                }
                LOG.warnv("Could not delete network interface {0} of a Route 53 Resolver endpoint: {1}",
                        eniId, e.getMessage());
            }
        }
    }

    // Synchronized with createResolverEndpoint, which stores the endpoint before its record: a delete
    // between the two would find no interfaces to delete, and the create would then store the record.
    public synchronized ObjectNode deleteResolverEndpoint(String id, String region) {
        ObjectNode endpoint = require(endpointStore, id, "resolver endpoint", region);
        // A record written before endpoints had interfaces has no NetworkInterfaces, so none to delete.
        endpointIpRequestStore.get(id).ifPresent(record -> {
            List<String> interfaceIds = new ArrayList<>();
            record.path("NetworkInterfaces").forEach(eni -> {
                if (text(eni, "NetworkInterfaceId") != null) {
                    interfaceIds.add(text(eni, "NetworkInterfaceId"));
                }
            });
            if (ec2Service != null) {
                deleteEndpointInterfaces(text(record, "Region"), interfaceIds);
            }
        });
        endpointStore.delete(id);
        endpointIpRequestStore.delete(id);
        tagStore.delete(text(endpoint, "Arn"));
        ObjectNode result = endpoint.deepCopy();
        result.put("Status", "DELETING");
        return result;
    }

    public ObjectNode getResolverEndpoint(String id, String region) {
        return require(endpointStore, id, "resolver endpoint", region).deepCopy();
    }

    /**
     * A page of {@code region}'s resolver endpoints matching every filter of {@code filters}, resuming
     * after the endpoint {@code nextToken} names. A filter name may also be given in the legacy
     * upper-case form ({@code HOST_VPC_ID}), and a name the operation does not list filters nothing.
     */
    public ObjectNode listResolverEndpoints(JsonNode filters, JsonNode maxResults, String nextToken,
                                            String region) {
        List<ObjectNode> matching = filtered(recordsIn(endpointStore, region), filters, ENDPOINT_FILTER_FIELDS,
                field -> false);
        return page(matching, endpoint -> text(endpoint, "Id"), pageSize(maxResults), nextToken,
                "resolver-endpoints", "ResolverEndpoints", ArrayNode::add);
    }

    /**
     * The endpoint's addresses as AWS {@code IpAddressResponse} entries, built from the
     * {@code IpAddresses} recorded at create time. {@code IpId} is derived from the endpoint,
     * the entry and its position in the recorded list, so it is stable across calls. {@code Ip}
     * is the address of the EC2 interface behind the entry; an entry with no interface (see
     * {@link #createEndpointInterfaces}) has the request's {@code Ip}, or none.
     */
    public List<ObjectNode> listResolverEndpointIpAddresses(String id, String region) {
        ObjectNode endpoint = require(endpointStore, id, "resolver endpoint", region);
        // Read once, so the requests and their interfaces come from the same record.
        JsonNode record = endpointIpRequestStore.get(id).orElse(null);
        JsonNode recorded = record == null ? null : record.get("IpAddressRequests");
        // A missing record would otherwise read as an empty list beside a nonzero
        // IpAddressCount; fail loudly with the modeled InternalServiceErrorException instead.
        if (recorded == null || !recorded.isArray()) {
            throw new AwsException("InternalServiceErrorException",
                    "No IP addresses recorded for resolver endpoint: " + id, 400);
        }
        JsonNode interfaces = record.path("NetworkInterfaces");
        List<ObjectNode> addresses = new ArrayList<>();
        for (int i = 0; i < recorded.size(); i++) {
            JsonNode request = recorded.get(i);
            ObjectNode address = objectMapper.createObjectNode();
            // The index keeps repeated entries (two addresses in one subnet, both left for AWS
            // to pick) distinct; the stored list is normalised once at create, so it is stable.
            address.put("IpId", "rni-" + deterministicHex(id + "|" + i + "|" + canonicalKey(request), 17));
            String ip = text(interfaces.path(i), "Ip");
            putIfSet(address, "SubnetId", text(request, "SubnetId"));
            putIfSet(address, "Ip", ip != null ? ip : text(request, "Ip"));
            putIfSet(address, "Ipv6", text(request, "Ipv6"));
            address.put("Status", "ATTACHED");
            address.put("StatusMessage", "This IP address is operational.");
            address.set("CreationTime", endpoint.get("CreationTime"));
            address.set("ModificationTime", endpoint.get("CreationTime"));
            addresses.add(address);
        }
        return addresses;
    }

    private static void putIfSet(ObjectNode target, String field, String value) {
        if (value != null) {
            target.put(field, value);
        }
    }

    public ObjectNode updateResolverEndpoint(String id, JsonNode request, String region) {
        ObjectNode endpoint = require(endpointStore, id, "resolver endpoint", region);
        String endpointType = text(request, "ResolverEndpointType");
        if (endpointType != null) {
            requireEnum(endpointType, "ResolverEndpointType", ENDPOINT_TYPES, INVALID_PARAMETER);
        }
        copyIfPresent(request, endpoint, "Name", "ResolverEndpointType");
        endpoint.put("ModificationTime", Instant.now().toString());
        endpointStore.put(id, endpoint);
        return endpoint.deepCopy();
    }

    // ---------- Resolver rules ----------

    public synchronized ObjectNode createResolverRule(JsonNode request, String region, String accountId) {
        requireEnum(requireText(request, "RuleType", INVALID_PARAMETER), "RuleType", RULE_TYPES,
                INVALID_PARAMETER);
        // TargetIps is modeled list min 1: present-but-empty is invalid, absent is
        // allowed (SYSTEM rules carry no targets).
        JsonNode targetIps = request.path("TargetIps");
        if (targetIps.isArray() && targetIps.isEmpty()) {
            throw new AwsException(INVALID_PARAMETER,
                    "TargetIps must contain at least one target address.", 400);
        }
        String domainName = text(request, "DomainName");
        JsonNode tags = validatedTags(request.get("Tags"), INVALID_PARAMETER);
        Optional<ObjectNode> replay = replayOf(ruleStore, request, region);
        if (replay.isPresent()) {
            requireReplayMatches(replay.get(), request,
                    "Name", "RuleType", "DomainName", "TargetIps", "ResolverEndpointId");
            return replay.get();
        }
        String id = id("rslvr-rr");
        ObjectNode rule = objectMapper.createObjectNode();
        rule.put("Id", id);
        rule.put("Arn", AwsArnUtils.Arn.of("route53resolver", region, accountId, "resolver-rule/" + id).toString());
        rule.put("DomainName", domainName);
        rule.put("Status", "COMPLETE");
        rule.put("RuleType", text(request, "RuleType"));
        rule.put("Name", text(request, "Name"));
        rule.set("TargetIps", request.path("TargetIps").deepCopy());
        rule.put("ResolverEndpointId", text(request, "ResolverEndpointId"));
        rule.put("OwnerId", accountId);
        rule.put("ShareStatus", "NOT_SHARED");
        rule.put("CreatorRequestId", text(request, "CreatorRequestId"));
        rule.put("CreationTime", Instant.now().toString());
        rule.put("ModificationTime", Instant.now().toString());
        ruleStore.put(id, rule);
        putTags(rule, tags);
        return rule.deepCopy();
    }

    /**
     * Deletes a rule no VPC is associated with. AWS refuses one that still is, with {@code ResourceInUseException}:
     * a rule is disassociated from every VPC it was associated with before it is deleted. Deleting it would leave
     * associations whose rule, and so whose Region, is gone. {@code synchronized} with
     * {@link #associateResolverRule}, so an association can't be stored between the check and the deletion.
     */
    public synchronized ObjectNode deleteResolverRule(String id, String region) {
        ObjectNode rule = require(ruleStore, id, "resolver rule", region);
        boolean associated = ruleAssociationStore.scan(key -> true).stream()
                .anyMatch(association -> id.equals(text(association, "ResolverRuleId")));
        if (associated) {
            throw new AwsException("ResourceInUseException",
                    "Resolver rule " + id + " is associated with one or more VPCs.", 400);
        }
        ruleStore.delete(id);
        tagStore.delete(text(rule, "Arn"));
        ObjectNode result = rule.deepCopy();
        result.put("Status", "DELETING");
        return result;
    }

    public ObjectNode getResolverRule(String id, String region) {
        return require(ruleStore, id, "resolver rule", region).deepCopy();
    }

    /**
     * A page of {@code region}'s rules matching every filter of {@code filters}, a rule matching a filter when its field
     * equals any of the filter's values, resuming after the rule {@code nextToken} names. A filter name may also be
     * given in the legacy upper-case form ({@code CREATOR_REQUEST_ID}); a name the operation does not list filters
     * nothing.
     */
    public ObjectNode listResolverRules(JsonNode filters, JsonNode maxResults, String nextToken, String region) {
        List<ObjectNode> matching = filtered(recordsIn(ruleStore, region), filters, RULE_FILTER_FIELDS,
                "DomainName"::equals);
        return page(matching, rule -> text(rule, "Id"), pageSize(maxResults), nextToken,
                "resolver-rules", "ResolverRules", ArrayNode::add);
    }

    public ObjectNode updateResolverRule(String id, JsonNode config, String region) {
        ObjectNode rule = require(ruleStore, id, "resolver rule", region);
        copyIfPresent(config, rule, "Name", "TargetIps", "ResolverEndpointId");
        rule.put("ModificationTime", Instant.now().toString());
        ruleStore.put(id, rule);
        return rule.deepCopy();
    }

    // ---------- Resolver rule associations ----------

    public synchronized ObjectNode associateResolverRule(JsonNode request, String region) {
        String ruleId = requireText(request, "ResolverRuleId", INVALID_PARAMETER);
        String vpcId = requireText(request, "VPCId", INVALID_PARAMETER);
        require(ruleStore, ruleId, "resolver rule", region);
        String id = id("rslvr-rrassoc");
        ObjectNode association = objectMapper.createObjectNode();
        association.put("Id", id);
        association.put("ResolverRuleId", ruleId);
        association.put("Name", text(request, "Name"));
        association.put("VPCId", vpcId);
        association.put("Status", "COMPLETE");
        ruleAssociationStore.put(id, association);
        return association.deepCopy();
    }

    public ObjectNode disassociateResolverRule(JsonNode request, String region) {
        String ruleId = requireText(request, "ResolverRuleId", INVALID_PARAMETER);
        String vpcId = requireText(request, "VPCId", INVALID_PARAMETER);
        ObjectNode association = ruleAssociationStore.scan(key -> true).stream()
                .filter(a -> ruleId.equals(text(a, "ResolverRuleId")) && vpcId.equals(text(a, "VPCId")))
                .filter(a -> inRegion(a, region))
                .findFirst()
                .orElseThrow(() -> new AwsException("ResourceNotFoundException",
                        "No association between resolver rule " + ruleId + " and VPC " + vpcId, 400));
        ruleAssociationStore.delete(text(association, "Id"));
        ObjectNode result = association.deepCopy();
        result.put("Status", "DELETING");
        return result;
    }

    public ObjectNode getResolverRuleAssociation(String id, String region) {
        return require(ruleAssociationStore, id, "resolver rule association", region).deepCopy();
    }

    /**
     * A page of {@code region}'s rule associations matching every filter of {@code filters}, resuming
     * after the association {@code nextToken} names. As in {@link #listResolverEndpoints}, a filter
     * name may be given in the legacy upper-case form ({@code VPC_ID}) and a name the operation does
     * not list filters nothing.
     */
    public ObjectNode listResolverRuleAssociations(JsonNode filters, JsonNode maxResults, String nextToken,
                                                   String region) {
        List<ObjectNode> matching = filtered(recordsIn(ruleAssociationStore, region), filters,
                ASSOCIATION_FILTER_FIELDS, field -> false);
        return page(matching, association -> text(association, "Id"), pageSize(maxResults), nextToken,
                "resolver-rule-associations", "ResolverRuleAssociations", ArrayNode::add);
    }

    // ---------- VPC DNSSEC validation ----------

    public synchronized ObjectNode updateResolverDnssecConfig(JsonNode request, String region, String accountId) {
        String resourceId = requireText(request, "ResourceId", INVALID_PARAMETER);
        String validation = requireText(request, "Validation", INVALID_PARAMETER);
        requireEnum(validation, "Validation", List.of("ENABLE", "DISABLE", "USE_LOCAL_RESOURCE_SETTING"),
                INVALID_PARAMETER);
        requireDnssecVpc(resourceId, region);
        String key = region + "::" + resourceId;
        ObjectNode config = dnssecConfigStore.get(key).map(ObjectNode::deepCopy)
                .orElseGet(() -> newDnssecConfig(resourceId, accountId));
        String validationStatus = switch (validation) {
            case "ENABLE" -> "ENABLED";
            case "DISABLE" -> "DISABLED";
            case "USE_LOCAL_RESOURCE_SETTING" -> "USE_LOCAL_RESOURCE_SETTING";
            default -> throw new IllegalStateException("Unexpected DNSSEC validation: " + validation);
        };
        config.put("ValidationStatus", validationStatus);
        dnssecConfigStore.put(key, config);
        return config.deepCopy();
    }

    public synchronized ObjectNode getResolverDnssecConfig(String resourceId, String region) {
        if (resourceId == null || resourceId.isBlank()) {
            throw new AwsException(INVALID_PARAMETER, "ResourceId is required", 400);
        }
        Vpc vpc = requireDnssecVpc(resourceId, region);
        return dnssecConfigStore.get(region + "::" + resourceId)
                .orElseGet(() -> {
                    if (vpc == null) {
                        throw new AwsException("ResourceNotFoundException",
                                "DNSSEC configuration not found for VPC: " + resourceId, 400);
                    }
                    ObjectNode config = newDnssecConfig(resourceId, vpc.getOwnerId());
                    config.put("ValidationStatus", "DISABLED");
                    dnssecConfigStore.put(region + "::" + resourceId, config);
                    return config;
                }).deepCopy();
    }

    /**
     * One page of the region's DNSSEC validation configurations, filtered as {@link #listResolverRules}
     * filters rules. A disabled configuration is left out, as the model says the response "doesn't contain
     * disabled DNSSEC configurations": that covers a VPC only ever read through
     * {@link #getResolverDnssecConfig} and one updated to {@code DISABLE}. The page cursor is the config id.
     */
    public synchronized ObjectNode listResolverDnssecConfigs(JsonNode filters, JsonNode maxResults,
                                                             String nextToken, String region) {
        List<ObjectNode> configs = dnssecConfigStore.scan(key -> key.startsWith(region + "::")).stream()
                .filter(config -> !"DISABLED".equals(text(config, "ValidationStatus")))
                .map(ObjectNode::deepCopy).toList();
        List<ObjectNode> matching = filtered(configs, filters, DNSSEC_FILTER_FIELDS, field -> false);
        return page(matching, config -> text(config, "Id"), pageSize(maxResults), nextToken, "dnssec-configs",
                "ResolverDnssecConfigs", ArrayNode::add);
    }

    private Vpc requireDnssecVpc(String resourceId, String region) {
        return findVisibleVpc(resourceId, region, () -> new AwsException("AccessDeniedException",
                "Unable to access VPC: " + resourceId, 400));
    }

    private Vpc requireFirewallVpc(String resourceId, String region) {
        return findVisibleVpc(resourceId, region, () -> new AwsException("ResourceNotFoundException",
                "Firewall configuration not found for VPC: " + resourceId, 400));
    }

    /**
     * The VPC {@code resourceId}, as the caller's region can see it; a VPC EC2 does not know is
     * refused with {@code notVisible}, which each family names with the error AWS answers there.
     * The {@code null} this returns when no EC2 service is wired is the fallback the VPC-scoped
     * reads use for the owner id, not a missing VPC.
     */
    private Vpc findVisibleVpc(String resourceId, String region, Supplier<AwsException> notVisible) {
        if (ec2Service == null) {
            return null;
        }
        return ec2Service.describeVpcs(region, List.of(resourceId), Map.of()).stream()
                .findFirst().orElseThrow(notVisible);
    }

    private ObjectNode newDnssecConfig(String resourceId, String accountId) {
        ObjectNode config = objectMapper.createObjectNode();
        config.put("Id", "rdsc-" + UUID.randomUUID().toString().replace("-", "").substring(0, 16));
        config.put("OwnerId", accountId);
        config.put("ResourceId", resourceId);
        return config;
    }

    // ---------- DNS Firewall rule groups ----------

    /** botocore {@code Action}. */
    private static final List<String> FIREWALL_ACTIONS = List.of("ALLOW", "BLOCK", "ALERT");

    /** botocore {@code BlockResponse}. */
    private static final List<String> BLOCK_RESPONSES = List.of("NODATA", "NXDOMAIN", "OVERRIDE");

    /** botocore {@code FirewallDomainRedirectionAction}; the first is the default, "(Default) inspects all domains". */
    private static final List<String> REDIRECTION_ACTIONS = List.of(
            "INSPECT_REDIRECTION_DOMAIN", "TRUST_REDIRECTION_DOMAIN");

    /** botocore {@code MutationProtectionStatus}; "When you create the association, the default setting is DISABLED". */
    private static final List<String> MUTATION_PROTECTION = List.of("ENABLED", "DISABLED");

    /** The query types the {@code Qtype} documentation lists by name; any other is {@code TYPE<1-65534>}. */
    private static final List<String> QUERY_TYPES = List.of(
            "A", "AAAA", "CAA", "CNAME", "DS", "MX", "NAPTR", "NS", "PTR", "SOA", "SPF", "SRV", "TXT");

    /** The match sources a rule may name besides a domain list, which Floci does not serve. */
    private static final List<String> UNSERVED_MATCH_SOURCES = List.of("DnsThreatProtection", "FirewallRuleType");

    /**
     * Creates an empty rule group, "COMPLETE" at once as the other creates reach their terminal status, idempotent on
     * {@code CreatorRequestId} ("This allows you to retry failed requests without the risk of running the operation
     * twice"). The operation models no conflict error, so a replay with another {@code Name} returns the group it
     * created, as {@link #createFirewallDomainList} does.
     */
    public synchronized ObjectNode createFirewallRuleGroup(JsonNode request, String region, String accountId) {
        requireText(request, "CreatorRequestId", VALIDATION);
        String name = requireName(request, true);
        JsonNode tags = validatedTags(request.get("Tags"), VALIDATION);
        Optional<ObjectNode> replay = replayOf(firewallRuleGroupStore, request, region);
        if (replay.isPresent()) {
            return replay.get();
        }
        String id = "rslvr-frg-" + hex(16);
        String now = Instant.now().toString();
        ObjectNode group = objectMapper.createObjectNode();
        group.put("Id", id);
        group.put("Arn", AwsArnUtils.Arn.of("route53resolver", region, accountId,
                "firewall-rule-group/" + id).toString());
        group.put("Name", name);
        group.put("RuleCount", 0);
        group.put("Status", "COMPLETE");
        group.put("OwnerId", accountId);
        group.put("CreatorRequestId", text(request, "CreatorRequestId"));
        group.put("ShareStatus", "NOT_SHARED");
        group.put("CreationTime", now);
        group.put("ModificationTime", now);
        firewallRuleGroupStore.put(id, group);
        putTags(group, tags);
        return group.deepCopy();
    }

    public ObjectNode getFirewallRuleGroup(String id, String region) {
        return require(firewallRuleGroupStore, id, "firewall rule group", region).deepCopy();
    }

    /**
     * One page of the region's rule groups as {@code FirewallRuleGroupMetadata}, the members that shape lists, in the
     * order they were created. The operation models no {@code InvalidNextTokenException}, so a token it did not give
     * is its {@code ValidationException}.
     */
    public ObjectNode listFirewallRuleGroups(JsonNode request, String region) {
        List<ObjectNode> groups = recordsIn(firewallRuleGroupStore, region).stream()
                .sorted(Comparator.comparing((ObjectNode g) -> text(g, "CreationTime")).thenComparing(g -> text(g, "Id")))
                .map(g -> {
                    ObjectNode metadata = objectMapper.createObjectNode();
                    copyIfPresent(g, metadata, "Id", "Arn", "Name", "OwnerId", "CreatorRequestId", "ShareStatus");
                    return metadata;
                })
                .toList();
        return page(positioned(groups), Map.Entry::getKey, pageSize(request.get("MaxResults"), VALIDATION),
                text(request, "NextToken"), "firewall-rule-groups", "FirewallRuleGroups",
                (page, entry) -> page.add(entry.getValue()), VALIDATION);
    }

    /**
     * Deletes a rule group with its rules, returned {@code DELETING}. "If you delete a rule group that's associated
     * with a VPC, DNS Firewall removes the association" (DNS Firewall developer guide), so its associations go with
     * it, unless one has mutation protection, which "disallows modification or removal of the association": the
     * group is then not deleted, with the {@code ConflictException} the operation models for "The requested state
     * transition isn't valid".
     */
    public synchronized ObjectNode deleteFirewallRuleGroup(String id, String region) {
        ObjectNode group = require(firewallRuleGroupStore, id, "firewall rule group", region);
        List<ObjectNode> associations = associationsOfRuleGroup(id);
        for (ObjectNode association : associations) {
            if ("ENABLED".equals(text(association, "MutationProtection"))) {
                throw new AwsException("ConflictException", "Firewall rule group " + id + " is associated with VPC "
                        + text(association, "VpcId") + " by " + text(association, "Id")
                        + ", which has mutation protection enabled.", 400);
            }
        }
        for (ObjectNode association : associations) {
            firewallRuleGroupAssociationStore.delete(text(association, "Id"));
            tagStore.delete(text(association, "Arn"));
        }
        rulesOf(id).forEach(rule -> firewallRuleStore.delete(text(rule, "RuleKey")));
        firewallRuleGroupStore.delete(id);
        tagStore.delete(text(group, "Arn"));
        ObjectNode result = group.deepCopy();
        result.put("Status", "DELETING");
        return result;
    }

    /**
     * Adds a rule matching a domain list, the caller's or an AWS-managed one, to a rule group. What the reference
     * requires is refused with {@code ValidationException}: the match source ("the chosen source must be supplied"),
     * a {@code BlockResponse} for {@code BLOCK} ("This setting is required if the rule action setting is BLOCK"), the
     * three {@code BlockOverride*} settings for {@code OVERRIDE}, and a priority no other rule of the group has ("You
     * must specify a unique priority for each rule in a rule group"). A rule is named by its group, its domain list
     * and its {@code Qtype} in {@code UpdateFirewallRule} and {@code DeleteFirewallRule}, so a second rule with the
     * same three is refused too. The DNS Firewall Advanced sources ({@code DnsThreatProtection},
     * {@code FirewallRuleType}) are not served. Idempotent on {@code CreatorRequestId} within the group.
     */
    public synchronized ObjectNode createFirewallRule(JsonNode request, String region) {
        String creatorRequestId = requireText(request, "CreatorRequestId", VALIDATION);
        String groupId = requireText(request, "FirewallRuleGroupId", VALIDATION);
        String name = requireName(request, true);
        int priority = requirePriority(request, true);
        String action = requireText(request, "Action", VALIDATION);
        requireEnum(action, "Action", FIREWALL_ACTIONS, VALIDATION);
        for (String source : UNSERVED_MATCH_SOURCES) {
            if (request.hasNonNull(source)) {
                throw new AwsException(VALIDATION, source + " rules (DNS Firewall Advanced) are not supported by"
                        + " Floci; a rule matches a FirewallDomainListId.", 400);
            }
        }
        String listId = text(request, "FirewallDomainListId");
        if (listId == null || listId.isBlank()) {
            throw new AwsException(VALIDATION, "A rule needs a match source: FirewallDomainListId is required.", 400);
        }
        ObjectNode group = require(firewallRuleGroupStore, groupId, "firewall rule group", region);
        requireDomainList(listId, region);
        ObjectNode rule = objectMapper.createObjectNode();
        rule.put("FirewallRuleGroupId", groupId);
        rule.put("FirewallDomainListId", listId);
        rule.put("Name", name);
        rule.put("Priority", priority);
        rule.put("Action", action);
        copyIfPresent(request, rule, "BlockResponse", "BlockOverrideDomain", "BlockOverrideDnsType",
                "BlockOverrideTtl", "Qtype");
        rule.put("CreatorRequestId", creatorRequestId);
        rule.put("FirewallDomainRedirectionAction", text(request, "FirewallDomainRedirectionAction") == null
                ? REDIRECTION_ACTIONS.getFirst() : text(request, "FirewallDomainRedirectionAction"));
        validateRule(rule);
        Optional<ObjectNode> replay = rulesOf(groupId).stream()
                .filter(existing -> creatorRequestId.equals(text(existing, "CreatorRequestId"))).findFirst();
        if (replay.isPresent()) {
            return wireRule(replay.get());
        }
        requireUniqueRule(rule, null);
        String now = Instant.now().toString();
        rule.put("CreationTime", now);
        rule.put("ModificationTime", now);
        String key = groupId + "/" + hex(16);
        rule.put("RuleKey", key);
        firewallRuleStore.put(key, rule);
        touchRuleCount(group);
        return wireRule(rule);
    }

    /**
     * Changes the rule of the group that uses the domain list, the one with the request's {@code Qtype} where several
     * do; its match source "cannot be changed after creation". The changed rule is checked as a created one is.
     */
    public synchronized ObjectNode updateFirewallRule(JsonNode request, String region) {
        String groupId = requireText(request, "FirewallRuleGroupId", VALIDATION);
        require(firewallRuleGroupStore, groupId, "firewall rule group", region);
        for (String source : UNSERVED_MATCH_SOURCES) {
            if (request.hasNonNull(source)) {
                throw new AwsException(VALIDATION, "A rule's match source cannot be changed: " + source, 400);
            }
        }
        ObjectNode stored = requireRule(groupId, text(request, "FirewallDomainListId"), text(request, "Qtype"),
                false);
        ObjectNode rule = stored.deepCopy();
        if (request.hasNonNull("Name")) {
            rule.put("Name", requireName(request, false));
        }
        if (request.hasNonNull("Priority")) {
            rule.put("Priority", requirePriority(request, false));
        }
        if (request.hasNonNull("Action")) {
            requireEnum(text(request, "Action"), "Action", FIREWALL_ACTIONS, VALIDATION);
            rule.put("Action", text(request, "Action"));
        }
        copyIfPresent(request, rule, "BlockResponse", "BlockOverrideDomain", "BlockOverrideDnsType",
                "BlockOverrideTtl", "Qtype", "FirewallDomainRedirectionAction");
        validateRule(rule);
        requireUniqueRule(rule, text(stored, "RuleKey"));
        rule.put("ModificationTime", Instant.now().toString());
        firewallRuleStore.put(text(rule, "RuleKey"), rule);
        return wireRule(rule);
    }

    /** Removes the rule of the group that uses the domain list, with the request's {@code Qtype} where several do. */
    public synchronized ObjectNode deleteFirewallRule(JsonNode request, String region) {
        String groupId = requireText(request, "FirewallRuleGroupId", VALIDATION);
        ObjectNode group = require(firewallRuleGroupStore, groupId, "firewall rule group", region);
        if (request.hasNonNull("FirewallThreatProtectionId")) {
            throw new AwsException("ResourceNotFoundException", "Unknown firewall rule: "
                    + text(request, "FirewallThreatProtectionId"), 400);
        }
        ObjectNode rule = requireRule(groupId, text(request, "FirewallDomainListId"), text(request, "Qtype"),
                true);
        firewallRuleStore.delete(text(rule, "RuleKey"));
        touchRuleCount(group);
        return wireRule(rule);
    }

    /**
     * One page of a group's rules in the order DNS Firewall processes them, "by order of priority, starting from the
     * lowest setting", with only those of the request's {@code Priority} and {@code Action}, the "Optional additional
     * filter[s]". A token it did not give is {@code ValidationException}, as for {@link #listFirewallRuleGroups}.
     */
    public ObjectNode listFirewallRules(JsonNode request, String region) {
        String groupId = requireText(request, "FirewallRuleGroupId", VALIDATION);
        require(firewallRuleGroupStore, groupId, "firewall rule group", region);
        Integer priority = request.hasNonNull("Priority") ? requirePriority(request, false) : null;
        String action = text(request, "Action");
        if (action != null) {
            requireEnum(action, "Action", FIREWALL_ACTIONS, VALIDATION);
        }
        List<ObjectNode> rules = rulesOf(groupId).stream()
                .filter(rule -> priority == null || rule.path("Priority").asInt() == priority)
                .filter(rule -> action == null || action.equals(text(rule, "Action")))
                .sorted(Comparator.comparingInt(rule -> rule.path("Priority").asInt()))
                .map(this::wireRule)
                .toList();
        return page(positioned(rules), Map.Entry::getKey, pageSize(request.get("MaxResults"), VALIDATION),
                text(request, "NextToken"), "firewall-rules", "FirewallRules",
                (page, entry) -> page.add(entry.getValue()), VALIDATION);
    }

    /**
     * Associates a rule group with a VPC, {@code COMPLETE} at once, the status the console reports "When the
     * association is complete". {@code Priority} is "between 100 and 9900" and unique among the VPC's rule groups
     * ("You must specify a unique priority for each rule group that you associate with a single VPC"), else
     * {@code ValidationException}; {@code MutationProtection} defaults to {@code DISABLED}. Idempotent on
     * {@code CreatorRequestId}. The VPC id is not checked against EC2, as {@link #associateResolverRule} does not
     * check it.
     */
    public synchronized ObjectNode associateFirewallRuleGroup(JsonNode request, String region, String accountId) {
        requireText(request, "CreatorRequestId", VALIDATION);
        String groupId = requireText(request, "FirewallRuleGroupId", VALIDATION);
        String vpcId = requireText(request, "VpcId", VALIDATION);
        int priority = requireAssociationPriority(request, true);
        String name = requireName(request, true);
        String protection = text(request, "MutationProtection") == null ? "DISABLED"
                : text(request, "MutationProtection");
        requireEnum(protection, "MutationProtection", MUTATION_PROTECTION, VALIDATION);
        JsonNode tags = validatedTags(request.get("Tags"), VALIDATION);
        require(firewallRuleGroupStore, groupId, "firewall rule group", region);
        Optional<ObjectNode> replay = replayOf(firewallRuleGroupAssociationStore, request, region);
        if (replay.isPresent()) {
            return replay.get();
        }
        requireUniqueAssociationPriority(vpcId, priority, null, region);
        String id = "rslvr-frgassoc-" + hex(16);
        String now = Instant.now().toString();
        ObjectNode association = objectMapper.createObjectNode();
        association.put("Id", id);
        association.put("Arn", AwsArnUtils.Arn.of("route53resolver", region, accountId,
                "firewall-rule-group-association/" + id).toString());
        association.put("FirewallRuleGroupId", groupId);
        association.put("VpcId", vpcId);
        association.put("Name", name);
        association.put("Priority", priority);
        association.put("MutationProtection", protection);
        association.put("Status", "COMPLETE");
        association.put("CreatorRequestId", text(request, "CreatorRequestId"));
        association.put("CreationTime", now);
        association.put("ModificationTime", now);
        firewallRuleGroupAssociationStore.put(id, association);
        putTags(association, tags);
        return association.deepCopy();
    }

    /**
     * Changes an association's {@code Priority}, {@code Name} or {@code MutationProtection}. Mutation protection
     * "disallows modification or removal of the association", so while it is enabled only the setting itself may be
     * changed, a request changing anything else being the modeled {@code ConflictException}.
     */
    public synchronized ObjectNode updateFirewallRuleGroupAssociation(JsonNode request, String region) {
        String id = requireText(request, "FirewallRuleGroupAssociationId", VALIDATION);
        ObjectNode association = require(firewallRuleGroupAssociationStore, id, "firewall rule group association",
                region).deepCopy();
        boolean renamed = request.hasNonNull("Name") && !requireName(request, false).equals(text(association, "Name"));
        boolean moved = request.hasNonNull("Priority")
                && requireAssociationPriority(request, false) != association.path("Priority").asInt();
        String protection = text(request, "MutationProtection");
        if (protection != null) {
            requireEnum(protection, "MutationProtection", MUTATION_PROTECTION, VALIDATION);
        }
        if ((renamed || moved) && "ENABLED".equals(text(association, "MutationProtection"))) {
            throw new AwsException("ConflictException", "Firewall rule group association " + id
                    + " has mutation protection enabled; disable it before changing the association.", 400);
        }
        if (moved) {
            int priority = requireAssociationPriority(request, false);
            requireUniqueAssociationPriority(text(association, "VpcId"), priority, id, region);
            association.put("Priority", priority);
        }
        if (renamed) {
            association.put("Name", text(request, "Name"));
        }
        if (protection != null) {
            association.put("MutationProtection", protection);
        }
        association.put("ModificationTime", Instant.now().toString());
        firewallRuleGroupAssociationStore.put(id, association);
        return association.deepCopy();
    }

    /**
     * Removes an association, returned {@code DELETING}, the console's "Disassociating"; one with mutation protection
     * enabled is the modeled {@code ConflictException}, as protection "disallows ... removal of the association".
     */
    public synchronized ObjectNode disassociateFirewallRuleGroup(String id, String region) {
        ObjectNode association = require(firewallRuleGroupAssociationStore, id, "firewall rule group association",
                region);
        if ("ENABLED".equals(text(association, "MutationProtection"))) {
            throw new AwsException("ConflictException", "Firewall rule group association " + id
                    + " has mutation protection enabled; disable it before disassociating the rule group.", 400);
        }
        firewallRuleGroupAssociationStore.delete(id);
        tagStore.delete(text(association, "Arn"));
        ObjectNode result = association.deepCopy();
        result.put("Status", "DELETING");
        return result;
    }

    public ObjectNode getFirewallRuleGroupAssociation(String id, String region) {
        return require(firewallRuleGroupAssociationStore, id, "firewall rule group association", region).deepCopy();
    }

    /**
     * One page of the region's associations, only those of the request's {@code FirewallRuleGroupId}, {@code VpcId},
     * {@code Priority} and {@code Status} ("Leave this blank to retrieve associations for any rule group"), in the
     * order they were made.
     */
    public ObjectNode listFirewallRuleGroupAssociations(JsonNode request, String region) {
        String groupId = text(request, "FirewallRuleGroupId");
        String vpcId = text(request, "VpcId");
        Integer priority = request.hasNonNull("Priority") ? requirePriority(request, false) : null;
        String status = text(request, "Status");
        if (status != null) {
            requireEnum(status, "Status", List.of("COMPLETE", "DELETING", "UPDATING"), VALIDATION);
        }
        List<ObjectNode> associations = recordsIn(firewallRuleGroupAssociationStore, region).stream()
                .filter(a -> groupId == null || groupId.equals(text(a, "FirewallRuleGroupId")))
                .filter(a -> vpcId == null || vpcId.equals(text(a, "VpcId")))
                .filter(a -> priority == null || a.path("Priority").asInt() == priority)
                .filter(a -> status == null || status.equals(text(a, "Status")))
                .sorted(Comparator.comparing((ObjectNode a) -> text(a, "CreationTime")).thenComparing(a -> text(a, "Id")))
                .toList();
        return page(positioned(associations), Map.Entry::getKey, pageSize(request.get("MaxResults"), VALIDATION),
                text(request, "NextToken"), "firewall-rule-group-associations", "FirewallRuleGroupAssociations",
                (page, entry) -> page.add(entry.getValue()), VALIDATION);
    }

    private List<ObjectNode> rulesOf(String groupId) {
        return firewallRuleStore.scan(key -> true).stream()
                .filter(rule -> groupId.equals(text(rule, "FirewallRuleGroupId")))
                .toList();
    }

    private List<ObjectNode> associationsOfRuleGroup(String groupId) {
        return firewallRuleGroupAssociationStore.scan(key -> true).stream()
                .filter(association -> groupId.equals(text(association, "FirewallRuleGroupId")))
                .toList();
    }

    /**
     * The group's rule using the domain list: the only one, or, where several do, the one with {@code qtype}.
     * {@code DeleteFirewallRule}'s {@code Qtype} is "The DNS query type that the rule you are deleting evaluates", so
     * it also names a lone rule, which one of another query type is not; {@code UpdateFirewallRule}'s is the value
     * the rule is to take ({@code qtypeNames} false), which names a rule only among several.
     */
    private ObjectNode requireRule(String groupId, String listId, String qtype, boolean qtypeNames) {
        if (listId == null || listId.isBlank()) {
            throw new AwsException(VALIDATION, "FirewallDomainListId is required to name the rule.", 400);
        }
        List<ObjectNode> using = rulesOf(groupId).stream()
                .filter(rule -> listId.equals(text(rule, "FirewallDomainListId"))).toList();
        List<ObjectNode> matching = using.size() == 1 && (!qtypeNames || qtype == null) ? using
                : using.stream().filter(rule -> Objects.equals(qtype, text(rule, "Qtype"))).toList();
        if (matching.size() != 1) {
            throw new AwsException("ResourceNotFoundException", "Unknown firewall rule: " + groupId + " / " + listId
                    + (qtype == null ? "" : " / " + qtype), 400);
        }
        return matching.getFirst();
    }

    /** The custom list of the region or the AWS-managed list the id names, else {@code ResourceNotFoundException}. */
    private void requireDomainList(String listId, String region) {
        if (getCustomFirewallDomainList(listId, region).isEmpty()) {
            getFirewallDomainList(region, listId);
        }
    }

    /** What the reference requires of a rule's settings, created or changed. */
    private void validateRule(ObjectNode rule) {
        String blockResponse = text(rule, "BlockResponse");
        if (blockResponse != null) {
            requireEnum(blockResponse, "BlockResponse", BLOCK_RESPONSES, VALIDATION);
        }
        if ("BLOCK".equals(text(rule, "Action")) && blockResponse == null) {
            throw new AwsException(VALIDATION, "BlockResponse is required when Action is BLOCK.", 400);
        }
        if ("OVERRIDE".equals(blockResponse)) {
            for (String setting : List.of("BlockOverrideDomain", "BlockOverrideDnsType", "BlockOverrideTtl")) {
                if (!rule.hasNonNull(setting)) {
                    throw new AwsException(VALIDATION, setting + " is required when BlockResponse is OVERRIDE.", 400);
                }
            }
        }
        String domain = text(rule, "BlockOverrideDomain");
        if (domain != null && (domain.isEmpty() || domain.length() > 255)) {
            throw new AwsException(VALIDATION, "BlockOverrideDomain must be 1 to 255 characters long.", 400);
        }
        String dnsType = text(rule, "BlockOverrideDnsType");
        if (dnsType != null) {
            requireEnum(dnsType, "BlockOverrideDnsType", List.of("CNAME"), VALIDATION);
        }
        JsonNode ttl = rule.get("BlockOverrideTtl");
        if (ttl != null && !ttl.isNull() && (!ttl.isIntegralNumber() || ttl.asLong() < 0 || ttl.asLong() > 604800)) {
            throw new AwsException(VALIDATION, "BlockOverrideTtl must be an integer from 0 to 604800.", 400);
        }
        requireEnum(text(rule, "FirewallDomainRedirectionAction"), "FirewallDomainRedirectionAction",
                REDIRECTION_ACTIONS, VALIDATION);
        String qtype = text(rule, "Qtype");
        if (qtype != null && !QUERY_TYPES.contains(qtype) && !isNumberedQueryType(qtype)) {
            throw new AwsException(VALIDATION, "Qtype must be one of " + String.join(", ", QUERY_TYPES)
                    + " or TYPE<NUMBER> with NUMBER from 1 to 65534: " + qtype, 400);
        }
    }

    /** "The values must be defined as TYPENUMBER, where the NUMBER can be 1-65534, for example, TYPE28". */
    private static boolean isNumberedQueryType(String qtype) {
        if (!qtype.matches("TYPE[0-9]{1,5}")) {
            return false;
        }
        int number = Integer.parseInt(qtype.substring(4));
        return number >= 1 && number <= 65534;
    }

    /** Refuses a rule whose priority, or whose domain list and query type, another rule of its group has. */
    private void requireUniqueRule(ObjectNode rule, String ownKey) {
        for (ObjectNode other : rulesOf(text(rule, "FirewallRuleGroupId"))) {
            if (text(other, "RuleKey").equals(ownKey)) {
                continue;
            }
            if (other.path("Priority").asInt() == rule.path("Priority").asInt()) {
                throw new AwsException(VALIDATION, "Another rule of the rule group has priority "
                        + rule.path("Priority").asInt() + "; each rule needs a unique priority.", 400);
            }
            if (text(other, "FirewallDomainListId").equals(text(rule, "FirewallDomainListId"))
                    && Objects.equals(text(other, "Qtype"), text(rule, "Qtype"))) {
                throw new AwsException(VALIDATION, "The rule group already has a rule for domain list "
                        + text(rule, "FirewallDomainListId") + (text(rule, "Qtype") == null ? ""
                        : " and query type " + text(rule, "Qtype")) + ".", 400);
            }
        }
    }

    /** Refuses a priority another association of the VPC has in the region. */
    private void requireUniqueAssociationPriority(String vpcId, int priority, String ownId, String region) {
        boolean taken = recordsIn(firewallRuleGroupAssociationStore, region).stream()
                .filter(a -> !text(a, "Id").equals(ownId))
                .anyMatch(a -> vpcId.equals(text(a, "VpcId")) && a.path("Priority").asInt() == priority);
        if (taken) {
            throw new AwsException(VALIDATION, "Another rule group associated with VPC " + vpcId + " has priority "
                    + priority + "; each rule group associated with a VPC needs a unique priority.", 400);
        }
    }

    /** The rule as {@code FirewallRule} has it, without the key it is stored under. */
    private ObjectNode wireRule(ObjectNode rule) {
        ObjectNode wire = rule.deepCopy();
        wire.remove("RuleKey");
        return wire;
    }

    private void touchRuleCount(ObjectNode group) {
        group.put("RuleCount", rulesOf(text(group, "Id")).size());
        group.put("ModificationTime", Instant.now().toString());
        firewallRuleGroupStore.put(text(group, "Id"), group);
    }

    /**
     * The request's {@code Name}: at most 64 characters, matching {@code (?!^[0-9]+$)([a-zA-Z0-9\-_' ']+)}, else
     * {@code ValidationException}.
     */
    private String requireName(JsonNode request, boolean required) {
        String name = required ? requireText(request, "Name", VALIDATION) : text(request, "Name");
        if (name.length() > 64 || !name.matches("[a-zA-Z0-9\\-_' ]+") || name.matches("[0-9]+")) {
            throw new AwsException(VALIDATION, "Name must be at most 64 letters, digits, hyphens, underscores,"
                    + " apostrophes or spaces, and not only digits: " + name, 400);
        }
        return name;
    }

    private int requirePriority(JsonNode request, boolean required) {
        JsonNode priority = request.get("Priority");
        if (priority == null || priority.isNull()) {
            if (required) {
                throw new AwsException(VALIDATION, "Priority is required", 400);
            }
            return 0;
        }
        if (!priority.isIntegralNumber() || !JsonNodes.canConvertToInt(priority)) {
            throw new AwsException(VALIDATION, "Priority must be an integer", 400);
        }
        return JsonNodes.intValue(priority);
    }

    /** "The allowed values for Priority are between 100 and 9900." */
    private int requireAssociationPriority(JsonNode request, boolean required) {
        int priority = requirePriority(request, required);
        if (priority < 100 || priority > 9900) {
            throw new AwsException(VALIDATION, "Priority must be between 100 and 9900: " + priority, 400);
        }
        return priority;
    }

    // ---------- Query logging ----------

    /**
     * Creates a query logging configuration for {@code DestinationArn}, idempotent on {@code CreatorRequestId} as the
     * other creates are: the request's {@code CreatorRequestId} "allows failed requests to be retried without the risk
     * of running the operation twice" (API reference), so a replay returns the configuration it created, and one with
     * another {@code Name} or {@code DestinationArn} is the modeled {@code ResourceExistsException}. Returned
     * {@code CREATED} at once, the terminal status {@code CREATING} leads to. Nothing is written to the destination.
     */
    public synchronized ObjectNode createResolverQueryLogConfig(JsonNode request, String region, String accountId) {
        String name = requireText(request, "Name", INVALID_PARAMETER);
        // ResolverQueryLogConfigName: 1-64 characters, (?!^[0-9]+$)([a-zA-Z0-9\-_' ']+).
        if (name.length() > 64 || !name.matches("[a-zA-Z0-9\\-_' ]+") || name.matches("[0-9]+")) {
            throw new AwsException(INVALID_PARAMETER, "Name must be 1 to 64 letters, digits, hyphens, underscores,"
                    + " apostrophes or spaces, and not only digits: " + name, 400);
        }
        String destinationArn = requireText(request, "DestinationArn", INVALID_PARAMETER);
        if (destinationArn.length() > 600) {
            throw new AwsException(INVALID_PARAMETER, "DestinationArn must be at most 600 characters.", 400);
        }
        requireText(request, "CreatorRequestId", INVALID_PARAMETER);
        JsonNode tags = validatedTags(request.get("Tags"), INVALID_PARAMETER);
        Optional<ObjectNode> replay = replayOf(queryLogConfigStore, request, region);
        if (replay.isPresent()) {
            requireReplayMatches(replay.get(), request, "Name", "DestinationArn");
            return replay.get();
        }
        String id = "rqlc-" + hex(16);
        ObjectNode config = objectMapper.createObjectNode();
        config.put("Id", id);
        config.put("OwnerId", accountId);
        config.put("Status", "CREATED");
        config.put("ShareStatus", "NOT_SHARED");
        config.put("AssociationCount", 0);
        config.put("Arn", AwsArnUtils.Arn.of("route53resolver", region, accountId,
                "resolver-query-log-config/" + id).toString());
        config.put("Name", name);
        config.put("DestinationArn", destinationArn);
        config.put("CreatorRequestId", text(request, "CreatorRequestId"));
        config.put("CreationTime", Instant.now().toString());
        queryLogConfigStore.put(id, config);
        putTags(config, tags);
        return config.deepCopy();
    }

    public ObjectNode getResolverQueryLogConfig(String id, String region) {
        return require(queryLogConfigStore, id, "query logging configuration", region).deepCopy();
    }

    /**
     * Deletes a configuration no VPC is associated with: "Before you can delete a query logging configuration, you
     * must first disassociate all VPCs from the configuration" (API reference). One that still has VPCs is refused
     * with {@code InvalidRequestException}, the error the operation models for a request it cannot run, as it models
     * no {@code ResourceInUseException}. Returned {@code DELETING}, as the API reference's example and the 2024 records
     * show it, and gone at once. {@code synchronized} with {@link #associateResolverQueryLogConfig}.
     */
    public synchronized ObjectNode deleteResolverQueryLogConfig(String id, String region) {
        ObjectNode config = require(queryLogConfigStore, id, "query logging configuration", region);
        if (!associationsOfQueryLogConfig(id).isEmpty()) {
            throw new AwsException("InvalidRequestException", "Query logging configuration " + id
                    + " is associated with one or more VPCs. Disassociate them before deleting it.", 400);
        }
        queryLogConfigStore.delete(id);
        tagStore.delete(text(config, "Arn"));
        ObjectNode result = config.deepCopy();
        result.put("Status", "DELETING");
        return result;
    }

    /**
     * One page of the region's configurations matching {@code Filters}, sorted by {@code SortBy} and
     * {@code SortOrder}, with {@code TotalCount} (the region's configurations) and {@code TotalFilteredCount} (those
     * matching), as the operation's response members say.
     */
    public synchronized ObjectNode listResolverQueryLogConfigs(JsonNode request, String region) {
        List<ObjectNode> all = recordsIn(queryLogConfigStore, region).stream().map(config -> {
            String destination = text(config, "DestinationArn");
            String service = AwsArnUtils.isArn(destination) ? AwsArnUtils.parse(destination).service() : "";
            return config.put(QUERY_LOG_DESTINATION, QUERY_LOG_DESTINATIONS.get(service));
        }).toList();
        List<ObjectNode> matching = sorted(filtered(all, request.get("Filters"), QUERY_LOG_CONFIG_FIELDS,
                field -> false), request, QUERY_LOG_CONFIG_FIELDS);
        matching.forEach(config -> config.remove(QUERY_LOG_DESTINATION));
        ObjectNode result = page(positioned(matching), Map.Entry::getKey, pageSize(request.get("MaxResults")),
                text(request, "NextToken"), "query-log-configs", "ResolverQueryLogConfigs",
                (page, entry) -> page.add(entry.getValue()), "InvalidNextTokenException");
        result.put("TotalCount", all.size());
        result.put("TotalFilteredCount", matching.size());
        return result;
    }

    /**
     * Associates a VPC with a configuration of the region, which counts it in its {@code AssociationCount}. The
     * association is returned {@code ACTIVE}, the status the model gives an association "successfully created", with
     * no {@code Error}, which "If the value of Status is a value other than FAILED ... is null". A VPC already
     * associated with the configuration is the modeled {@code ResourceExistsException}, "The resource that you tried
     * to create already exists". The VPC id is not checked against EC2, as {@link #associateResolverRule} does not
     * check it.
     */
    public synchronized ObjectNode associateResolverQueryLogConfig(JsonNode request, String region) {
        String configId = requireText(request, "ResolverQueryLogConfigId", INVALID_PARAMETER);
        String vpcId = requireText(request, "ResourceId", INVALID_PARAMETER);
        ObjectNode config = require(queryLogConfigStore, configId, "query logging configuration", region);
        if (associationsOfQueryLogConfig(configId).stream().anyMatch(a -> vpcId.equals(text(a, "ResourceId")))) {
            throw new AwsException("ResourceExistsException", "VPC " + vpcId
                    + " is already associated with query logging configuration " + configId + ".", 400);
        }
        String id = "rqlca-" + hex(16);
        ObjectNode association = objectMapper.createObjectNode();
        association.put("Id", id);
        association.put("ResolverQueryLogConfigId", configId);
        association.put("ResourceId", vpcId);
        association.put("Status", "ACTIVE");
        association.put("CreationTime", Instant.now().toString());
        queryLogAssociationStore.put(id, association);
        config.put("AssociationCount", associationsOfQueryLogConfig(configId).size());
        queryLogConfigStore.put(configId, config);
        return association.deepCopy();
    }

    /** Removes a VPC's association with a configuration, returned {@code DELETING} as the API reference's example. */
    public synchronized ObjectNode disassociateResolverQueryLogConfig(JsonNode request, String region) {
        String configId = requireText(request, "ResolverQueryLogConfigId", INVALID_PARAMETER);
        String vpcId = requireText(request, "ResourceId", INVALID_PARAMETER);
        ObjectNode config = require(queryLogConfigStore, configId, "query logging configuration", region);
        ObjectNode association = associationsOfQueryLogConfig(configId).stream()
                .filter(a -> vpcId.equals(text(a, "ResourceId")))
                .findFirst()
                .orElseThrow(() -> new AwsException("ResourceNotFoundException", "VPC " + vpcId
                        + " is not associated with query logging configuration " + configId + ".", 400));
        queryLogAssociationStore.delete(text(association, "Id"));
        config.put("AssociationCount", associationsOfQueryLogConfig(configId).size());
        queryLogConfigStore.put(configId, config);
        ObjectNode result = association.deepCopy();
        result.put("Status", "DELETING");
        return result;
    }

    public ObjectNode getResolverQueryLogConfigAssociation(String id, String region) {
        return require(queryLogAssociationStore, id, "query logging configuration association", region).deepCopy();
    }

    /**
     * One page of the region's associations, as {@link #listResolverQueryLogConfigs} lists configurations. The
     * operation models no {@code InvalidNextTokenException}, so a token it did not give is its
     * {@code InvalidParameterException}.
     */
    public synchronized ObjectNode listResolverQueryLogConfigAssociations(JsonNode request, String region) {
        List<ObjectNode> all = recordsIn(queryLogAssociationStore, region);
        List<ObjectNode> matching = sorted(filtered(all, request.get("Filters"), QUERY_LOG_ASSOCIATION_FIELDS,
                field -> false), request, QUERY_LOG_ASSOCIATION_FIELDS);
        ObjectNode result = page(positioned(matching), Map.Entry::getKey, pageSize(request.get("MaxResults")),
                text(request, "NextToken"), "query-log-config-associations", "ResolverQueryLogConfigAssociations",
                (page, entry) -> page.add(entry.getValue()), INVALID_PARAMETER);
        result.put("TotalCount", all.size());
        result.put("TotalFilteredCount", matching.size());
        return result;
    }

    /**
     * {@code records} keyed by their position, as {@link #page} cursors them, so a page keeps the order
     * {@link #sorted} gave: "you must use the same value for SortBy, if any, as in the previous request".
     */
    private static List<Map.Entry<String, ObjectNode>> positioned(List<ObjectNode> records) {
        List<Map.Entry<String, ObjectNode>> entries = new ArrayList<>();
        for (int i = 0; i < records.size(); i++) {
            entries.add(Map.entry(String.format(Locale.ROOT, "%010d", i), records.get(i)));
        }
        return entries;
    }

    private List<ObjectNode> associationsOfQueryLogConfig(String configId) {
        return queryLogAssociationStore.scan(key -> true).stream()
                .filter(association -> configId.equals(text(association, "ResolverQueryLogConfigId")))
                .toList();
    }

    /**
     * {@code records} ordered by the field {@code SortBy} names, read as {@link #filtered} reads a filter's name,
     * {@code DESCENDING} when {@code SortOrder} says so; a count compares as a number. A name the operation does not
     * list leaves the order as it is, as a filter it does not list filters nothing.
     */
    private List<ObjectNode> sorted(List<ObjectNode> records, JsonNode request, Map<String, String> fields) {
        String sortBy = text(request, "SortBy");
        String field = sortBy == null ? null : fields.get(sortBy.replace("_", "").toLowerCase(Locale.ROOT));
        if (field == null || QUERY_LOG_DESTINATION.equals(field)) {
            return records;
        }
        String order = text(request, "SortOrder");
        if (order != null) {
            requireEnum(order, "SortOrder", List.of("ASCENDING", "DESCENDING"), INVALID_PARAMETER);
        }
        Comparator<ObjectNode> comparator = Comparator.comparing(
                (ObjectNode record) -> record.path(field).isNumber()
                        ? String.format(Locale.ROOT, "%020d", record.path(field).asLong())
                        : record.path(field).asText(""));
        List<ObjectNode> ordered = new ArrayList<>(records);
        ordered.sort("DESCENDING".equals(order) ? comparator.reversed() : comparator);
        return ordered;
    }

    /**
     * The ids of the rules {@code accountId} has associated with {@code vpcId}. The DNS server reads
     * these off the packet path, where there is no caller, so the account comes from the resource the
     * query originated on rather than from a request context.
     *
     * <p>Scoped to that one account deliberately. A {@code VPCId} is not proof of ownership:
     * {@code AssociateResolverRule} stores whatever VPC id the caller names, so an association made
     * by another account naming this account's VPC must not steer its queries. Restricting the
     * lookup to the querying account's partition is the boundary, and it costs nothing because
     * {@code AssociateResolverRule} can only reference a rule that exists in the caller's own
     * partition, so an association and its rule always share an account.
     *
     * <p>Returns ids rather than the association nodes so the DNS path does not copy a record per
     * association on every query when all it needs is which rules to look at.
     */
    public List<String> resolverRuleIdsAssociatedWith(String accountId, String vpcId) {
        if (accountId == null || accountId.isBlank() || vpcId == null || vpcId.isBlank()) {
            return List.of();
        }
        List<String> ruleIds = new ArrayList<>();
        for (ObjectNode association : associationsForAccount(accountId)) {
            String ruleId = text(association, "ResolverRuleId");
            if (ruleId != null && !ruleIds.contains(ruleId) && vpcId.equals(text(association, "VPCId"))) {
                ruleIds.add(ruleId);
            }
        }
        return List.copyOf(ruleIds);
    }

    /**
     * The DNS Firewall rules {@code accountId} has associated with {@code vpcId} in {@code region}, in the order DNS
     * Firewall evaluates them ("DNS Firewall evaluates the rule groups in order of the priority that you set in the
     * association, starting with the lowest numeric setting", then "the rules in order of priority, starting with the
     * lowest numeric setting"), each with its domain list's domains as {@code Domains}. Read off the packet path as
     * {@link #resolverRuleIdsAssociatedWith} is, and scoped to the querying account for the same reason: an
     * association names whatever VPC id its caller gives.
     */
    public List<ObjectNode> firewallRulesAssociatedWith(String accountId, String region, String vpcId) {
        if (accountId == null || accountId.isBlank() || region == null || region.isBlank()
                || vpcId == null || vpcId.isBlank()) {
            return List.of();
        }
        Comparator<ObjectNode> byPriority = Comparator.comparingInt(node -> JsonNodes.asInt(node.path("Priority"), 0));
        List<ObjectNode> associations = AccountAwareStorageBackend
                .scanInAccount(firewallRuleGroupAssociationStore, accountId, key -> true).stream()
                .filter(association -> vpcId.equals(text(association, "VpcId")) && arnNamesRegion(association, region))
                .sorted(byPriority)
                .toList();
        if (associations.isEmpty()) {
            return List.of();
        }
        List<ObjectNode> rules = AccountAwareStorageBackend.scanInAccount(firewallRuleStore, accountId, key -> true);
        List<ObjectNode> ordered = new ArrayList<>();
        for (ObjectNode association : associations) {
            String groupId = text(association, "FirewallRuleGroupId");
            rules.stream().filter(rule -> Objects.equals(groupId, text(rule, "FirewallRuleGroupId")))
                    .sorted(byPriority)
                    .forEach(rule -> {
                        ObjectNode withDomains = rule.deepCopy();
                        ArrayNode domains = withDomains.putArray("Domains");
                        AccountAwareStorageBackend.getInAccount(domainStore, accountId,
                                        text(rule, "FirewallDomainListId"))
                                .ifPresent(stored -> stored.path("Domains").forEach(domains::add));
                        ordered.add(withDomains);
                    });
        }
        return ordered;
    }

    private List<ObjectNode> associationsForAccount(String accountId) {
        if (ruleAssociationStore instanceof AccountAwareStorageBackend<?> rawAccountAware) {
            @SuppressWarnings("unchecked")
            AccountAwareStorageBackend<ObjectNode> accountAware =
                    (AccountAwareStorageBackend<ObjectNode>) rawAccountAware;
            return accountAware.scanForAccount(accountId, key -> true);
        }
        return ruleAssociationStore.scan(key -> true);
    }

    /**
     * One of an account's resolver rules by id, but only if it belongs to {@code region}. Fetched
     * rather than scanned for, so the DNS path reads only the rules an association actually named.
     *
     * <p>Route 53 Resolver is regional: a rule created in one region governs nothing in another. The
     * stores carry no region in their keys, so the rule's own region comes from the ARN this service
     * minted for it, the same place {@link #replayOf} reads it from. A stored rule with no parseable
     * ARN, which no create path can produce, has no region to claim and belongs to none, rather than
     * to every region that asks.
     */
    public Optional<ObjectNode> resolverRuleIn(String accountId, String region, String ruleId) {
        if (accountId == null || accountId.isBlank() || region == null || region.isBlank()
                || ruleId == null || ruleId.isBlank()) {
            return Optional.empty();
        }
        return storedRule(accountId, ruleId)
                .filter(rule -> arnNamesRegion(rule, region))
                .map(ObjectNode::deepCopy);
    }

    private Optional<ObjectNode> storedRule(String accountId, String ruleId) {
        if (ruleStore instanceof AccountAwareStorageBackend<?> rawAccountAware) {
            @SuppressWarnings("unchecked")
            AccountAwareStorageBackend<ObjectNode> accountAware =
                    (AccountAwareStorageBackend<ObjectNode>) rawAccountAware;
            return accountAware.getForAccount(accountId, ruleId);
        }
        return ruleStore.get(ruleId);
    }

    // ---------- Tagging ----------

    public synchronized void tagResource(String arn, JsonNode tags, String region, String accountId) {
        if (tags == null || tags.isNull()) {
            throw new AwsException(INVALID_PARAMETER, "Tags is required", 400);
        }
        requireAtMostPerRequest(tags, "Tags", INVALID_PARAMETER);
        JsonNode validated = validatedTags(tags, "InvalidTagException");
        putTags(requireTaggable(arn, region, accountId), validated);
    }

    public synchronized void untagResource(String arn, JsonNode tagKeys, String region, String accountId) {
        if (tagKeys == null || !tagKeys.isArray()) {
            throw new AwsException(INVALID_PARAMETER, "TagKeys is required", 400);
        }
        requireAtMostPerRequest(tagKeys, "TagKeys", INVALID_PARAMETER);
        for (JsonNode key : tagKeys) {
            if (!key.isString()) {
                throw new AwsException(INVALID_PARAMETER, "TagKeys must be a list of strings", 400);
            }
        }
        requireTaggable(arn, region, accountId);
        ObjectNode stored = tagStore.get(arn).orElse(null);
        if (stored == null) {
            return;
        }
        tagKeys.forEach(key -> stored.remove(JsonNodes.asText(key)));
        tagStore.put(arn, stored);
    }

    /**
     * One page of a resource's tags as modeled {@code Tag} entries, paged on the tag key, with
     * {@code MaxResults} read by {@link #pageSize}.
     *
     * <p>The stored tag node is copied under the monitor {@link #tagResource} and
     * {@link #untagResource} mutate it under, so a concurrent tag change can neither break the
     * iteration nor show a half-applied page.</p>
     */
    public ObjectNode listTagsForResource(String arn, JsonNode maxResults, String nextToken,
                                          String region, String accountId) {
        int pageSize = pageSize(maxResults);
        ObjectNode snapshot;
        synchronized (this) {
            requireTaggable(arn, region, accountId);
            snapshot = tagStore.get(arn).map(ObjectNode::deepCopy).orElse(null);
        }
        List<Map.Entry<String, JsonNode>> all = new ArrayList<>();
        if (snapshot != null) {
            snapshot.properties().iterator().forEachRemaining(all::add);
        }
        return page(all, Map.Entry::getKey, pageSize, nextToken, "tags", "Tags",
                (tags, tag) -> tags.addObject().put("Key", tag.getKey()).set("Value", tag.getValue()));
    }

    /**
     * The stored resource an ARN names. The ARN must name the caller's own partition, region and
     * account before anything is read, the id is looked up in the caller's account partition,
     * and the stored resource's ARN must match the request exactly; anything else is not found
     * rather than resolved to a resource that happens to share its id. A pre-multi-account
     * (unprefixed) entry is migrated into the caller's partition only once its own ARN proves
     * the caller owns it, so another account cannot claim it by naming its ARN. AWS-managed
     * firewall domain lists are not stored and so are not taggable here.
     */
    /**
     * The tags of the caller's endpoint, rule, firewall domain list, query logging configuration, firewall rule group or
     * firewall rule group association the ARN names, by
     * key, as {@link #tagResource} set them; empty for a resource of another account, Region or ARN, or one this
     * service holds none of. Read under the monitor tag changes hold, so the set read is one whole set.
     */
    public synchronized Map<String, String> storedTags(String arn, String accountId) {
        if (!AwsArnUtils.isArnFor(arn, "route53resolver")) {
            return Map.of();
        }
        String region = AwsArnUtils.parse(arn).region();
        try {
            requireTaggable(arn, region, accountId);
        } catch (AwsException expected) {
            // A resource the service does not hold has no stored tags for IAM to read.
            return Map.of();
        }
        ObjectNode stored = tagStore.get(arn).orElse(null);
        if (stored == null) {
            return Map.of();
        }
        Map<String, String> tags = new LinkedHashMap<>();
        stored.properties().iterator().forEachRemaining(tag -> tags.put(tag.getKey(), JsonNodes.asText(tag.getValue(), "")));
        return tags;
    }

    private ObjectNode requireTaggable(String arn, String region, String accountId) {
        if (arn == null || arn.isBlank()) {
            throw new AwsException(INVALID_PARAMETER, "ResourceArn is required", 400);
        }
        String resource = AwsArnUtils.parseIfArnIn(arn, "route53resolver", region)
                .filter(parsed -> parsed.accountId().equals(accountId))
                .map(AwsArnUtils.Arn::resource)
                .orElse("");
        int slash = resource.indexOf('/');
        StorageBackend<String, ObjectNode> store = slash < 0 ? null : switch (resource.substring(0, slash)) {
            case "resolver-endpoint" -> endpointStore;
            case "resolver-rule" -> ruleStore;
            case "firewall-domain-list" -> domainListStore;
            case "resolver-query-log-config" -> queryLogConfigStore;
            case "firewall-rule-group" -> firewallRuleGroupStore;
            case "firewall-rule-group-association" -> firewallRuleGroupAssociationStore;
            default -> null;
        };
        return Optional.ofNullable(store)
                .flatMap(s -> ownedBy(s, accountId, resource.substring(slash + 1),
                        stored -> arn.equals(text(stored, "Arn"))))
                .orElseThrow(() -> new AwsException("ResourceNotFoundException",
                        "Resource not found: " + arn, 400));
    }

    /**
     * The caller's resource by id. Unlike {@link StorageBackend#get}, which migrates an unprefixed
     * legacy entry into whichever account reads it first, a legacy entry moves only when
     * {@code owner} accepts it.
     */
    private static Optional<ObjectNode> ownedBy(StorageBackend<String, ObjectNode> store, String accountId,
                                                String id, Predicate<ObjectNode> owner) {
        if (store instanceof AccountAwareStorageBackend<?> rawAccountAware) {
            @SuppressWarnings("unchecked")
            AccountAwareStorageBackend<ObjectNode> accountAware =
                    (AccountAwareStorageBackend<ObjectNode>) rawAccountAware;
            return accountAware.getForAccountMigratingLegacy(accountId, id, owner);
        }
        return store.get(id).filter(owner);
    }

    /**
     * Checks a modeled {@code TagList}: each {@code Tag} requires {@code Key} (1-128 chars) and
     * {@code Value} (0-256 chars). Returns {@code null} for an absent list. Called before a
     * create allocates anything, so an invalid tag never leaves a resource behind.
     *
     * <p>{@code InvalidTagException} is modeled only on {@code TagResource}; the create
     * operations reject with their own parameter error (see {@link #INVALID_PARAMETER}).</p>
     */
    private JsonNode validatedTags(JsonNode tags, String errorCode) {
        if (tags == null || tags.isNull()) {
            return null;
        }
        if (!tags.isArray()) {
            throw new AwsException(errorCode, "Tags must be a list", 400);
        }
        requireAtMostPerRequest(tags, "Tags", errorCode);
        for (JsonNode tag : tags) {
            if (!tag.path("Key").isString() || !tag.path("Value").isString()) {
                throw new AwsException(errorCode, "Each tag needs a string Key and a string Value.", 400);
            }
            String key = text(tag, "Key");
            String value = text(tag, "Value");
            if (key == null || key.isEmpty() || key.length() > 128 || value == null || value.length() > 256) {
                throw new AwsException(errorCode,
                        "Each tag needs a Key of 1-128 characters and a Value of at most 256 characters.", 400);
            }
        }
        return tags;
    }

    /**
     * The model caps {@code TagList} and {@code TagKeyList} at 200 entries per request. That is
     * the only tag-count limit the model states; a per-resource total is not modeled, so none
     * is enforced.
     */
    private static void requireAtMostPerRequest(JsonNode list, String name, String errorCode) {
        if (list.isArray() && list.size() > 200) {
            throw new AwsException(errorCode, name + " must contain at most 200 entries", 400);
        }
    }

    private void putTags(ObjectNode resource, JsonNode tags) {
        if (tags == null || tags.isEmpty()) {
            return;
        }
        String arn = text(resource, "Arn");
        ObjectNode stored = tagStore.get(arn).orElseGet(objectMapper::createObjectNode);
        tags.forEach(tag -> stored.put(text(tag, "Key"), text(tag, "Value")));
        tagStore.put(arn, stored);
    }

    /**
     * AWS gives a resolver endpoint a direction-specific id prefix: {@code rslvr-in-} for
     * inbound endpoints, {@code rslvr-out-} for outbound. {@code INBOUND_DELEGATION} is an
     * inbound variant and shares the inbound prefix. Anything outside
     * {@code ResolverEndpointDirection} is rejected rather than defaulted.
     */
    private static String endpointIdPrefix(String direction) {
        return switch (direction) {
            case "INBOUND", "INBOUND_DELEGATION" -> "rslvr-in";
            case "OUTBOUND" -> "rslvr-out";
            default -> throw new AwsException(INVALID_PARAMETER,
                    "Direction must be one of INBOUND, OUTBOUND, INBOUND_DELEGATION: " + direction, 400);
        };
    }

    // ---------- Shared helpers ----------

    /**
     * Route 53 Resolver creates are idempotent on {@code CreatorRequestId}: replaying a
     * token returns the resource it originally created rather than allocating a second
     * one. Called after the request's own validation so a replayed token never excuses a
     * malformed body. A blank/absent token opts out — those creates always allocate.
     *
     * <p>The scan-then-put pair is only atomic because every create method is
     * {@code synchronized} — two overlapping retries with the same token would otherwise
     * both miss the scan and persist twice.</p>
     *
     * <p>Idempotency is scoped to one region, as in AWS: Route 53 Resolver is regional, so
     * the same token in {@code us-east-1} and {@code us-west-2} identifies two independent
     * resources. The stores are account-partitioned by {@code AccountAwareStorageBackend}
     * but carry no region in their keys, so the candidate's region comes from the ARN this
     * service built for it — keeping the region off the wire response, which the modeled
     * shapes have no field for. Same intent as {@code FisService.idempotencyKey} and
     * {@code BedrockAgentCoreControlService.tokenKey}, which fold the region into the key.</p>
     */
    private Optional<ObjectNode> replayOf(StorageBackend<String, ObjectNode> store, JsonNode request,
                                                    String region) {
        String creatorRequestId = text(request, "CreatorRequestId");
        if (creatorRequestId == null || creatorRequestId.isBlank()) {
            return Optional.empty();
        }
        return store.scan(key -> true).stream()
                .filter(existing -> creatorRequestId.equals(text(existing, "CreatorRequestId")))
                .filter(existing -> AwsArnUtils.parseIfArnIn(text(existing, "Arn"), "route53resolver", region)
                        .isPresent())
                .findFirst()
                .map(ObjectNode::deepCopy);
    }

    /**
     * A retried create must describe the same resource it originally created. AWS models
     * {@code ResourceExistsException} on {@code CreateResolverEndpoint} and
     * {@code CreateResolverRule} for a {@code CreatorRequestId} replayed with different
     * parameters, rather than returning the original and leaving the caller holding a
     * success response whose attributes are not the ones it asked for.
     *
     * <p>Only members the retry actually supplies are compared, so omitting an optional
     * one is not read as a disagreement.</p>
     *
     * <p>{@code CreateFirewallDomainList} deliberately does not call this: its modeled error
     * list carries no conflict error at all, so there is nothing faithful to raise and the
     * lenient replay stands. Tracked in
     * {@code issues/route53resolver-firewall-domain-list-retry-conflict.md} and pinned by a
     * test so it cannot drift silently.</p>
     */
    private void requireReplayMatches(ObjectNode existing, JsonNode request, String... fields) {
        for (String field : fields) {
            JsonNode requested = request.get(field);
            if (requested == null || requested.isNull()) {
                continue;
            }
            JsonNode stored = existing.get(field);
            if (stored == null || !stored.equals(requested)) {
                throw replayConflict(request, existing, field);
            }
        }
    }

    /**
     * A retry that keeps the IP-request count but changes a subnet or address describes a
     * different endpoint, so it is a conflict rather than a replay. Compared against the
     * addresses recorded at create time, since the stored resource keeps only
     * {@code IpAddressCount}.
     *
     * <p>Order is not significant — the request list is a set of addresses, and a retry that
     * merely reorders it is the same request — so both sides are normalised before comparing.</p>
     *
     * <p>A stored endpoint with no recorded addresses is reported as a conflict rather than
     * waved through. Falling back to comparing {@code IpAddressCount} would accept a retry
     * that kept the count but changed a subnet or address — the precise case this check
     * exists to catch — so the weaker comparison is not a lenient version of this check, it
     * is a silently wrong one. With nothing to compare against, the honest answer is that
     * sameness cannot be established: a spurious {@code ResourceExistsException} is loud and
     * recoverable, a wrong success is neither. No released build can reach this state — the
     * endpoint store itself is new in the same change as this record — so the only ways in
     * are a write interrupted between the two stores, or state left by an intermediate build
     * of this branch.</p>
     */
    private void requireSameIpRequests(ObjectNode existing, JsonNode request, JsonNode ipAddresses) {
        // The store's member name is deliberately left as IpAddressRequests: it is internal
        // state, and renaming it would make every record written by an earlier build read as
        // absent, which this method reports as a replay conflict.
        JsonNode recorded = endpointIpRequestStore.get(text(existing, "Id"))
                .map(node -> node.get("IpAddressRequests"))
                .orElse(null);
        // Both sides are re-normalised here rather than trusting the stored order, so a record
        // written before the ordering was corrected still compares as equal.
        if (recorded == null
                || !normalizedIpRequests(recorded).equals(normalizedIpRequests(ipAddresses))) {
            throw replayConflict(request, existing, "IpAddresses");
        }
    }

    /**
     * The IP addresses a {@code CreateResolverEndpoint} request carries.
     *
     * <p>AWS names this member {@code IpAddresses}; its list shape is
     * {@code IpAddressesRequest} and each element is an {@code IpAddressRequest}, which
     * is the name the wrong wire spelling came from. {@code IpAddressRequests} is still
     * accepted so anything written against the emulator's earlier behaviour keeps
     * working, but it is undocumented and the error message names only the AWS member.</p>
     */
    private static JsonNode ipAddressesOf(JsonNode request) {
        JsonNode aws = request.path("IpAddresses");
        return aws.isMissingNode() || aws.isNull() ? request.path("IpAddressRequests") : aws;
    }

    /**
     * The IP requests in a stable order, so a reordered retry is not read as a change.
     *
     * <p>Ordered by {@link #canonicalKey}, not by {@code toString}: a node serialises its
     * members in insertion order, so two requests carrying the same addresses written with
     * their members in a different order sort differently and compare unequal — an
     * equivalent retry rejected as a conflict. JSON member order is not significant, so the
     * key must not depend on it.</p>
     */
    private ArrayNode normalizedIpRequests(JsonNode ipAddresses) {
        List<JsonNode> entries = new ArrayList<>();
        ipAddresses.forEach(entries::add);
        entries.sort(Comparator.comparing(Route53ResolverService::canonicalKey));
        ArrayNode normalized = objectMapper.createArrayNode();
        entries.forEach(normalized::add);
        return normalized;
    }

    /** A node's contents as a string that does not depend on the order its members were written in. */
    private static String canonicalKey(JsonNode node) {
        if (node.isObject()) {
            List<String> names = new ArrayList<>();
            node.propertyNames().iterator().forEachRemaining(names::add);
            Collections.sort(names);
            StringBuilder key = new StringBuilder("{");
            for (String name : names) {
                key.append(name).append('=').append(canonicalKey(node.get(name))).append(';');
            }
            return key.append('}').toString();
        }
        if (node.isArray()) {
            StringBuilder key = new StringBuilder("[");
            node.forEach(element -> key.append(canonicalKey(element)).append(';'));
            return key.append(']').toString();
        }
        return JsonNodes.asText(node);
    }

    private AwsException replayConflict(JsonNode request, ObjectNode existing, String field) {
        return new AwsException("ResourceExistsException",
                "CreatorRequestId " + text(request, "CreatorRequestId") + " was already used to create "
                        + text(existing, "Id") + " with a different " + field + ".", 400);
    }

    /** The record {@code id} names in {@code region}; one of another Region is not found, as Resolver is Regional. */
    private ObjectNode require(StorageBackend<String, ObjectNode> store, String id, String type, String region) {
        return store.get(id).filter(record -> inRegion(record, region))
                .orElseThrow(() -> new AwsException("ResourceNotFoundException", "Unknown " + type + ": " + id, 400));
    }

    /** {@code store}'s records of {@code region}, copied. */
    private List<ObjectNode> recordsIn(StorageBackend<String, ObjectNode> store, String region) {
        return store.scan(key -> true).stream().filter(record -> inRegion(record, region))
                .map(ObjectNode::deepCopy).toList();
    }

    /**
     * The records matching every filter of {@code filters}, a record matching a filter when its field equals any of
     * the filter's values, or, for a field holding a list, when one of its members does. A filter name is read
     * case-insensitively and without underscores, so the legacy upper-case form ({@code CREATOR_REQUEST_ID}) works
     * too, and a name {@code fields} does not list filters nothing. A field {@code domainField} accepts compares as a
     * domain name.
     */
    private List<ObjectNode> filtered(List<ObjectNode> records, JsonNode filters, Map<String, String> fields,
                                      Predicate<String> domainField) {
        if (filters == null || filters.isNull()) {
            return records;
        }
        if (!filters.isArray()) {
            throw new AwsException(INVALID_PARAMETER, "Filters must be a list of filters.", 400);
        }
        List<ObjectNode> matching = records;
        for (JsonNode filter : filters) {
            if (!filter.isObject()) {
                throw new AwsException(INVALID_PARAMETER, "Filters must be a list of filters.", 400);
            }
            String name = JsonNodes.asText(filter.path("Name"), "");
            if (name.isEmpty() || name.length() > 64) {
                throw new AwsException(INVALID_PARAMETER, "Filter Name must be 1 to 64 characters long.", 400);
            }
            JsonNode filterValues = filter.path("Values");
            if (!filterValues.isMissingNode() && !filterValues.isNull() && !filterValues.isArray()) {
                throw new AwsException(INVALID_PARAMETER, "Filter Values must be a list of strings.", 400);
            }
            List<String> values = new ArrayList<>();
            for (JsonNode value : filterValues) {
                if (!value.isString()) {
                    throw new AwsException(INVALID_PARAMETER, "Filter Values must be a list of strings.", 400);
                }
                if (JsonNodes.asText(value).isEmpty() || JsonNodes.asText(value).length() > 600) {
                    throw new AwsException(INVALID_PARAMETER, "Filter Values must be 1 to 600 characters long.", 400);
                }
                values.add(JsonNodes.asText(value));
            }
            String field = fields.get(name.replace("_", "").toLowerCase(Locale.ROOT));
            if (field == null) {
                continue;
            }
            boolean domain = domainField.test(field);
            matching = matching.stream().filter(record -> matches(record, field, values, domain)).toList();
        }
        return matching;
    }

    /**
     * Whether {@code record}'s {@code field} answers {@code values}. A list field, such as an endpoint's
     * {@code SecurityGroupIds}, answers when one of its members equals a value, which is how AWS reads that filter:
     * the value names an endpoint having the group. Any other field answers when its text equals a value, and a
     * domain field is compared after both sides are normalized.
     */
    private boolean matches(ObjectNode record, String field, List<String> values, boolean domain) {
        JsonNode stored = record.path(field);
        if (stored.isArray()) {
            List<String> members = new ArrayList<>();
            stored.forEach(member -> members.add(JsonNodes.asText(member)));
            return values.stream().anyMatch(members::contains);
        }
        String held = text(record, field);
        return values.stream().anyMatch(value -> domain
                ? DnsLookupHelper.normalizeTarget(value).equalsIgnoreCase(DnsLookupHelper.normalizeTarget(held))
                : value.equals(held));
    }

    /**
     * {@code MaxResults} as a page size: the modeled 100 when absent. It arrives as a JSON value, so it is
     * type-checked rather than parsed from a string: {@code 1.5}, {@code true} and {@code "1"} are not the modeled
     * integer.
     */
    private static int pageSize(JsonNode maxResults) {
        return pageSize(maxResults, INVALID_PARAMETER);
    }

    /** As above, an invalid {@code MaxResults} being {@code errorCode}, for the DNS Firewall family's operations. */
    private static int pageSize(JsonNode maxResults, String errorCode) {
        if (maxResults == null || maxResults.isNull()) {
            return 100;
        }
        if (!maxResults.isIntegralNumber() || !JsonNodes.canConvertToInt(maxResults)
                || JsonNodes.intValue(maxResults) < 1 || JsonNodes.intValue(maxResults) > 100) {
            throw new AwsException(errorCode, "MaxResults must be an integer between 1 and 100", 400);
        }
        return JsonNodes.intValue(maxResults);
    }

    /**
     * One page of {@code items} under {@code member}, cursored by {@code cursor} through {@link Pagination#paginate},
     * with a {@code NextToken} only when another page remains. A token the listing did not mint is the modeled
     * {@code InvalidNextTokenException}, and AWS says which token it could not read and why: an invalid version.
     */
    private <T> ObjectNode page(List<T> items, Function<T, String> cursor, int pageSize, String nextToken,
                                String namespace, String member, BiConsumer<ArrayNode, T> write) {
        return page(items, cursor, pageSize, nextToken, namespace, member, write, "InvalidNextTokenException");
    }

    /** As above, an invalid token being {@code invalidTokenCode}, for an operation that models no other. */
    private <T> ObjectNode page(List<T> items, Function<T, String> cursor, int pageSize, String nextToken,
                                String namespace, String member, BiConsumer<ArrayNode, T> write,
                                String invalidTokenCode) {
        PaginatedResult<T> paged = Pagination.paginate(items, cursor, pageSize, nextToken, namespace,
                token -> new AwsException(invalidTokenCode, "[RSLVR-00302] Invalid next token: \""
                        + token + "\", invalid version.", 400));
        ObjectNode result = objectMapper.createObjectNode();
        ArrayNode page = result.putArray(member);
        for (T item : paged.items()) {
            write.accept(page, item);
        }
        if (paged.nextToken() != null) {
            result.put("NextToken", paged.nextToken());
        }
        return result;
    }

    /**
     * Whether a stored record belongs to {@code region}. The stores carry no Region in their keys, so it comes from the
     * ARN this service minted for the record, read as {@link #resolverRuleIn} reads a rule's on the DNS path, and for a
     * rule association, which has no ARN, from its rule. An association whose rule is gone, which only a rule deleted
     * before such deletes were refused leaves, has no Region to claim and belongs to none, rather than to every Region.
     * So does a record whose ARN is missing or does not parse, which no create path can produce.
     */
    private boolean inRegion(ObjectNode record, String region) {
        String ruleId = text(record, "ResolverRuleId");
        if (!record.has("Arn") && ruleId != null) {
            return ruleStore.get(ruleId).map(rule -> inRegion(rule, region)).orElse(false);
        }
        String queryLogConfigId = text(record, "ResolverQueryLogConfigId");
        if (!record.has("Arn") && queryLogConfigId != null) {
            return queryLogConfigStore.get(queryLogConfigId).map(config -> inRegion(config, region)).orElse(false);
        }
        String ruleGroupId = text(record, "FirewallRuleGroupId");
        if (!record.has("Arn") && ruleGroupId != null) {
            return firewallRuleGroupStore.get(ruleGroupId).map(group -> inRegion(group, region)).orElse(false);
        }
        return arnNamesRegion(record, region);
    }

    private boolean arnNamesRegion(ObjectNode record, String region) {
        return AwsArnUtils.regionIfArn(text(record, "Arn")).filter(region::equals).isPresent();
    }

    /**
     * Rejects a value the botocore model does not list in the member's enum. Accepting one
     * stores a resource AWS would never have created — a rule whose {@code RuleType} is not
     * a {@code RuleTypeOption} is then handed back by Get/List as though it were real.
     *
     * <p>The caller passes the error code its own operation models, because the two families
     * in this service do not share one — see {@link #INVALID_PARAMETER} and
     * {@link #VALIDATION}.</p>
     */
    private static void requireEnum(String value, String field, List<String> allowed, String errorCode) {
        if (!allowed.contains(value)) {
            throw new AwsException(errorCode,
                    field + " must be one of " + String.join(", ", allowed) + ": " + value, 400);
        }
    }

    private String requireText(JsonNode node, String field, String errorCode) {
        String value = text(node, field);
        if (value == null || value.isBlank()) {
            throw new AwsException(errorCode, field + " is required", 400);
        }
        return value;
    }

    private String text(JsonNode node, String field) {
        JsonNode value = node == null ? null : node.get(field);
        return value == null || value.isNull() ? null : JsonNodes.asText(value);
    }

    private void copyIfPresent(JsonNode source, ObjectNode target, String... fields) {
        for (String field : fields) {
            if (source.has(field)) {
                target.set(field, source.get(field).deepCopy());
            }
        }
    }

    /** {@code length} random lower-case hex digits, as the ids of query logging resources carry after their prefix. */
    private static String hex(int length) {
        return UUID.randomUUID().toString().replace("-", "").substring(0, length);
    }

    private String id(String prefix) {
        return prefix + "-" + UUID.randomUUID().toString().replace("-", "").substring(0, 13);
    }

    private static FirewallDomainList managedList(String region, String name) {
        String id = "rslvr-fdl-" + deterministicHex(region + "|" + name, 17);
        // Managed lists are AWS-owned: their ARNs carry no account id.
        String arn = AwsArnUtils.Arn.of("route53resolver", region, "", "firewall-domain-list/" + id).toString();
        return new FirewallDomainList(id, arn, name, MANAGED_OWNER_NAME);
    }

    private static String deterministicHex(String seed, int length) {
        return Digests.sha256Hex(seed).substring(0, length);
    }
}
