package io.floci.aws.services.cloudformation.provisioners;

import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.services.cloudformation.model.StackResource;
import io.floci.aws.services.organizations.OrganizationsJsonHandler;
import io.floci.aws.services.organizations.OrganizationsService;
import io.floci.aws.services.organizations.model.Organization;
import io.floci.aws.services.organizations.model.OrganizationAccount;
import io.floci.aws.services.organizations.model.OrganizationPolicy;
import io.floci.aws.services.organizations.model.OrganizationalUnit;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * CloudFormation provisioning for AWS Organizations: {@code AWS::Organizations::Organization},
 * {@code OrganizationalUnit}, {@code Account}, {@code Policy} and {@code ResourcePolicy}.
 *
 * <p>Attribute names come from the registry schemas in
 * {@code aws-cloudformation-resource-providers-organizations} ({@code readOnlyProperties}), so
 * {@code Fn::GetAtt} resolves the same keys AWS publishes.
 *
 * <p>Each write is the Organizations API call AWS's resource handlers make for the type
 * ({@code aws-cloudformation-resource-providers-organizations}: {@code CreateOrganization},
 * {@code CreateOrganizationalUnit}, {@code CreateAccount}, {@code MoveAccount}, {@code CreatePolicy},
 * {@code AttachPolicy}, {@code PutResourcePolicy}, their updates, tags and deletes), made through
 * Organizations' own handler ({@link OrganizationsJsonHandler#call}), so it is validated, answered and recorded
 * in CloudTrail as that call, by the stack operation's caller through CloudFormation. Reads go to the service
 * directly and are not recorded.
 */
@ApplicationScoped
public class OrganizationsCfnProvisioner implements CfnResourceProvisioner {

    private static final Logger LOG = Logger.getLogger(OrganizationsCfnProvisioner.class);

    private static final String ORGANIZATION = "AWS::Organizations::Organization";
    private static final String ORGANIZATIONAL_UNIT = "AWS::Organizations::OrganizationalUnit";
    private static final String ACCOUNT = "AWS::Organizations::Account";
    private static final String POLICY = "AWS::Organizations::Policy";
    private static final String RESOURCE_POLICY = "AWS::Organizations::ResourcePolicy";

    private final OrganizationsService organizationsService;
    private final OrganizationsJsonHandler organizations;

    @Inject
    public OrganizationsCfnProvisioner(OrganizationsService organizationsService,
                                       OrganizationsJsonHandler organizations) {
        this.organizationsService = organizationsService;
        this.organizations = organizations;
    }

    @Override
    public Set<String> resourceTypes() {
        return Set.of(ORGANIZATION, ORGANIZATIONAL_UNIT, ACCOUNT, POLICY, RESOURCE_POLICY);
    }

    /** "The default DeletionPolicy for resource AWS::Organizations::Account is Retain" (resource reference). */
    @Override
    public String defaultDeletionPolicy(String resourceType) {
        return ACCOUNT.equals(resourceType) ? "Retain" : "Delete";
    }

    @Override
    public void provision(StackResource r, JsonNode props, ProvisionContext ctx) {
        switch (r.getResourceType()) {
            case ORGANIZATION -> provisionOrganization(r, props, ctx);
            case ORGANIZATIONAL_UNIT -> provisionOrganizationalUnit(r, props, ctx);
            case ACCOUNT -> provisionAccount(r, props, ctx);
            case POLICY -> provisionPolicy(r, props, ctx);
            case RESOURCE_POLICY -> provisionResourcePolicy(r, props, ctx);
            default -> throw new IllegalStateException(
                    "OrganizationsCfnProvisioner cannot handle " + r.getResourceType());
        }
    }

    @Override
    public void delete(String resourceType, String physicalId, String region) {
        // The delete path carries no caller identity, so recover the owning management account
        // from the resource id. Nothing matching means the resource is already gone.
        String caller = organizationsService.findManagementAccountForResource(physicalId).orElse(null);
        if (caller == null) {
            LOG.debugv("No organization owns {0}; treating {1} as already deleted",
                    physicalId, resourceType);
            return;
        }
        Calls calls = new Calls(caller, region);
        try {
            switch (resourceType) {
                case ORGANIZATION -> calls.make("DeleteOrganization", request());
                case ORGANIZATIONAL_UNIT -> calls.make("DeleteOrganizationalUnit",
                        request().put("OrganizationalUnitId", physicalId));
                // The resource handler's delete calls CloseAccount (DeleteHandler), and only does so under
                // DeletionPolicy Delete: the type's default is Retain (defaultDeletionPolicy).
                case ACCOUNT -> calls.make("CloseAccount", request().put("AccountId", physicalId));
                case POLICY -> deletePolicy(calls, physicalId);
                case RESOURCE_POLICY -> calls.make("DeleteResourcePolicy", request());
                default -> LOG.debugv("No Organizations delete for {0}", resourceType);
            }
        } catch (AwsException e) {
            // Deleting something already gone is tolerated; anything else is a real failure.
            if (!isNotFound(e)) {
                throw e;
            }
            LOG.debugv(e, "{0} {1} was already deleted", resourceType, physicalId);
        }
    }

    // ──────────────────────────── Organization ────────────────────────────

    private void provisionOrganization(StackResource r, JsonNode props, ProvisionContext ctx) {
        String featureSet = ctx.resolveOptional(props, "FeatureSet");
        Calls calls = new Calls(ctx);
        Organization organization;
        if (r.getPhysicalId() != null) {
            // UpdateStack re-invokes provision with the previous physical id. FeatureSet is the
            // only settable property, and the only legal transition is the one-way upgrade to ALL.
            organization = organizationsService.describeOrganization(ctx.accountId());
            if ("ALL".equals(featureSet) && !"ALL".equals(organization.getFeatureSet())) {
                calls.make("EnableAllFeatures", request());
                organization = organizationsService.describeOrganization(ctx.accountId());
            }
        } else {
            calls.make("CreateOrganization", putIfSet(request(), "FeatureSet", featureSet));
            organization = organizationsService.describeOrganization(ctx.accountId());
        }

        // AWS documents Organization as a special case: Ref returns the management account id,
        // not the organization id. Fn::GetAtt Org.Id below still returns the organization id.
        r.setPhysicalId(organization.getMasterAccountId());
        r.getAttributes().put("Id", organization.getId());
        r.getAttributes().put("Arn", organization.getArn());
        r.getAttributes().put("ManagementAccountArn", organization.getMasterAccountArn());
        r.getAttributes().put("ManagementAccountId", organization.getMasterAccountId());
        r.getAttributes().put("ManagementAccountEmail", organization.getMasterAccountEmail());
        r.getAttributes().put("RootId", organization.getRoot().getId());
    }

    // ──────────────────────────── Organizational unit ────────────────────────────

    private void provisionOrganizationalUnit(StackResource r, JsonNode props, ProvisionContext ctx) {
        String name = ctx.resolveOptional(props, "Name");
        String parentId = ctx.resolveOptional(props, "ParentId");
        Map<String, String> tags = resolveTags(props, ctx);

        Calls calls = new Calls(ctx);
        String unitId;
        if (r.getPhysicalId() != null) {
            // ParentId is createOnly in the registry schema, so an update only renames.
            unitId = calls.make("UpdateOrganizationalUnit", putIfSet(request()
                    .put("OrganizationalUnitId", r.getPhysicalId()), "Name", name))
                    .path("OrganizationalUnit").path("Id").asString();
            replaceTags(calls, unitId, tags);
        } else {
            unitId = calls.make("CreateOrganizationalUnit", putTags(putIfSet(putIfSet(request(),
                    "ParentId", parentId), "Name", name), tags))
                    .path("OrganizationalUnit").path("Id").asString();
            // The OU is real once createOrganizationalUnit returns, so mark it stack-owned before
            // the Path lookup below gets a chance to throw. CloudFormationService only deletes a
            // CREATE_FAILED resource that is both marked owned and carries a physical id.
            r.getAttributes().put(CfnRollback.ROLLBACK_OWNED_ATTR, "true");
        }
        r.setPhysicalId(unitId);
        OrganizationalUnit unit = organizationsService.describeOrganizationalUnit(ctx.accountId(), unitId);

        r.getAttributes().put("Id", unit.getId());
        r.getAttributes().put("Arn", unit.getArn());
        r.getAttributes().put("Path", organizationsService.organizationPath(ctx.accountId(), unit.getId()));
    }

    // ──────────────────────────── Account ────────────────────────────

    private void provisionAccount(StackResource r, JsonNode props, ProvisionContext ctx) {
        String accountName = ctx.resolveOptional(props, "AccountName");
        String email = ctx.resolveOptional(props, "Email");
        Map<String, String> tags = resolveTags(props, ctx);
        // ParentIds is a list in the schema but AWS accepts at most one entry.
        List<String> parentIds = ctx.resolveStringList(props, "ParentIds");
        String desiredParent = parentIds.isEmpty() ? null : parentIds.get(0);

        Calls calls = new Calls(ctx);
        OrganizationAccount account;
        if (r.getPhysicalId() != null) {
            account = organizationsService.describeAccount(ctx.accountId(), r.getPhysicalId());
            replaceTags(calls, account.getId(), tags);
        } else {
            // The resource handler looks for the email among the organization's accounts first, and fails
            // without calling CreateAccount when one has it (aws-cloudformation-resource-providers-organizations,
            // CreateHandler.checkIfAccountExists), so no creation starts and no CreateAccountResult is recorded.
            boolean emailTaken = organizationsService.listAccounts(ctx.accountId()).stream()
                    .anyMatch(existing -> existing.getEmail() != null && existing.getEmail().equals(email));
            if (emailTaken) {
                throw new AwsException("AlreadyExists",
                        "Account with email [" + email + "] already exists.", 400);
            }
            JsonNode status = calls.make("CreateAccount", putTags(putIfSet(putIfSet(request(),
                    "Email", email), "AccountName", accountName), tags)).path("CreateAccountStatus");
            String accountId = JsonNodes.asText(status.path("AccountId"), null);
            if (!"SUCCEEDED".equals(JsonNodes.asText(status.path("State"), null))) {
                throw new AwsException("ConstraintViolationException", "CreateAccount for " + accountName
                        + " failed: " + JsonNodes.asText(status.path("FailureReason"), null), 400);
            }
            // CreateAccount has already made this a real member of the organization, so claim it
            // for the stack before anything else can throw. CloudFormationService only deletes a
            // CREATE_FAILED resource that is both marked owned and carries a physical id, and the
            // move below raises DestinationParentNotFoundException whenever ParentIds names an OU
            // that isn't there — a broken Ref or a stale literal. Recording either marker later
            // would leave the account behind, unmanaged, after the stack reported its rollback.
            r.getAttributes().put(CfnRollback.ROLLBACK_OWNED_ATTR, "true");
            r.setPhysicalId(accountId);
            account = organizationsService.describeAccount(ctx.accountId(), accountId);
        }

        if (desiredParent != null && !desiredParent.equals(account.getParentId())) {
            calls.make("MoveAccount", request().put("AccountId", account.getId())
                    .put("SourceParentId", account.getParentId()).put("DestinationParentId", desiredParent));
            account = organizationsService.describeAccount(ctx.accountId(), account.getId());
        }

        r.getAttributes().put("AccountId", account.getId());
        r.getAttributes().put("Arn", account.getArn());
        r.getAttributes().put("Status", account.getStatus());
        r.getAttributes().put("State", OrganizationsService.accountState(account));
        r.getAttributes().put("JoinedMethod", account.getJoinedMethod());
        if (account.getJoinedTimestamp() != null) {
            r.getAttributes().put("JoinedTimestamp", account.getJoinedTimestamp().toString());
        }
        // Paths is a list in the schema, but an account has exactly one parent and so exactly one
        // path. Attributes are string-valued, and the engine's Fn::Select splits a comma-delimited
        // scalar back into a list, so a one-element list round-trips as itself. Read this after the
        // move above: the path has to name the parent the account actually ended up in.
        r.getAttributes().put("Paths",
                organizationsService.organizationPath(ctx.accountId(), account.getId()));
    }

    // ──────────────────────────── Policy ────────────────────────────

    private void provisionPolicy(StackResource r, JsonNode props, ProvisionContext ctx) {
        String name = ctx.resolveOptional(props, "Name");
        String type = ctx.resolveOptional(props, "Type");
        String description = ctx.resolveOptional(props, "Description");
        String content = resolveContent(props, ctx);
        Map<String, String> tags = resolveTags(props, ctx);
        Set<String> desiredTargets = new LinkedHashSet<>(ctx.resolveStringList(props, "TargetIds"));

        Calls calls = new Calls(ctx);
        String policyId;
        if (r.getPhysicalId() != null) {
            policyId = calls.make("UpdatePolicy", putIfSet(putIfSet(putIfSet(request()
                    .put("PolicyId", r.getPhysicalId()), "Name", name), "Description", description),
                    "Content", content)).path("Policy").path("PolicySummary").path("Id").asString();
            replaceTags(calls, policyId, tags);
        } else {
            policyId = calls.make("CreatePolicy", putTags(putIfSet(putIfSet(putIfSet(putIfSet(request(),
                    "Content", content), "Description", description), "Name", name), "Type", type), tags))
                    .path("Policy").path("PolicySummary").path("Id").asString();
            // As above: the policy is real once createPolicy returns, so mark it stack-owned before
            // reconcileTargets gets a chance to throw.
            r.getAttributes().put(CfnRollback.ROLLBACK_OWNED_ATTR, "true");
        }
        // Same ordering as provisionAccount: the policy already exists once createPolicy returns,
        // so claim the id before reconcileTargets, whose attach/detach calls can throw.
        r.setPhysicalId(policyId);
        OrganizationPolicy policy = organizationsService.describePolicy(ctx.accountId(), policyId);

        reconcileTargets(calls, policy, desiredTargets);

        r.getAttributes().put("Id", policy.getId());
        r.getAttributes().put("Arn", policy.getArn());
        r.getAttributes().put("AwsManaged", String.valueOf(policy.isAwsManaged()));
    }

    /** Attaches targets the template added and detaches the ones it dropped. */
    private static void reconcileTargets(Calls calls, OrganizationPolicy policy, Set<String> desired) {
        Set<String> current = new LinkedHashSet<>(policy.getTargets());
        for (String target : desired) {
            if (!current.contains(target)) {
                calls.make("AttachPolicy", request().put("PolicyId", policy.getId()).put("TargetId", target));
            }
        }
        for (String target : current) {
            if (!desired.contains(target)) {
                calls.make("DetachPolicy", request().put("PolicyId", policy.getId()).put("TargetId", target));
            }
        }
    }

    private void deletePolicy(Calls calls, String policyId) {
        // DeletePolicy refuses while the policy is still attached, so drop the attachments first.
        organizationsService.listTargetsForPolicy(calls.caller(), policyId).forEach(target -> calls.make(
                "DetachPolicy", request().put("PolicyId", policyId).put("TargetId", target.targetId())));
        calls.make("DeletePolicy", request().put("PolicyId", policyId));
    }

    // ──────────────────────────── Resource policy ────────────────────────────

    private void provisionResourcePolicy(StackResource r, JsonNode props, ProvisionContext ctx) {
        String content = resolveContent(props, ctx);
        Map<String, String> tags = resolveTags(props, ctx);

        Calls calls = new Calls(ctx);
        if (ctx.isUpdate()) {
            // PutResourcePolicy applies Tags only when it creates the policy.
            calls.make("PutResourcePolicy", putIfSet(request(), "Content", content));
            replaceTags(calls, organizationsService.describeResourcePolicy(ctx.accountId()).id(), tags);
        } else {
            calls.make("PutResourcePolicy", putTags(putIfSet(request(), "Content", content), tags));
        }
        OrganizationsService.ResourcePolicyView policy = organizationsService.describeResourcePolicy(ctx.accountId());

        r.setPhysicalId(policy.id());
        r.getAttributes().put("Id", policy.id());
        r.getAttributes().put("Arn", policy.arn());
    }

    // ──────────────────────────── Helpers ────────────────────────────

    /**
     * {@code Content} is a policy document that templates write either as an inline JSON object or
     * as a string built with {@code Fn::Sub}/{@code Fn::Join}. Both have to reach the service as
     * the serialized string it stores.
     */
    private String resolveContent(JsonNode props, ProvisionContext ctx) {
        if (props == null || !props.has("Content") || props.get("Content").isNull()) {
            return null;
        }
        return ctx.engine().resolveJsonAttribute(props.get("Content"));
    }

    /** CloudFormation tags are a list of {@code {Key, Value}} objects. */
    private Map<String, String> resolveTags(JsonNode props, ProvisionContext ctx) {
        JsonNode tagsNode = props != null ? ctx.engine().resolveNode(props.get("Tags")) : null;
        if (tagsNode == null || !tagsNode.isArray()) {
            return null;
        }
        Map<String, String> tags = new LinkedHashMap<>();
        for (JsonNode tag : tagsNode) {
            String key = JsonNodes.asText(tag.path("Key"), null);
            if (key != null && !key.isBlank()) {
                tags.put(key, JsonNodes.asText(tag.path("Value"), ""));
            }
        }
        return tags;
    }

    /**
     * Makes the stored tags match the template on update: tag keys the template dropped are
     * removed rather than left behind from the previous revision.
     */
    private void replaceTags(Calls calls, String resourceId, Map<String, String> tags) {
        if (tags == null) {
            return;
        }
        List<String> stale = organizationsService.listTagsForResource(calls.caller(), resourceId).keySet().stream()
                .filter(key -> !tags.containsKey(key))
                .toList();
        if (!stale.isEmpty()) {
            ObjectNode untag = request().put("ResourceId", resourceId);
            ArrayNode keys = untag.putArray("TagKeys");
            stale.forEach(keys::add);
            calls.make("UntagResource", untag);
        }
        if (!tags.isEmpty()) {
            calls.make("TagResource", putTags(request().put("ResourceId", resourceId), tags));
        }
    }

    /** The Organizations calls of one resource operation, made as {@code caller}, signed for {@code region}. */
    private final class Calls {

        private final String caller;
        private final String region;

        Calls(String caller, String region) {
            this.caller = caller;
            this.region = region;
        }

        Calls(ProvisionContext ctx) {
            this(ctx.accountId(), ctx.region());
        }

        String caller() {
            return caller;
        }

        JsonNode make(String action, ObjectNode request) {
            return organizations.call(action, request, region, caller);
        }
    }

    private static ObjectNode request() {
        return JsonNodeFactory.instance.objectNode();
    }

    private static ObjectNode putIfSet(ObjectNode request, String member, String value) {
        return value == null ? request : request.put(member, value);
    }

    /** {@code Tags} as the API takes them, a list of {@code {Key, Value}}, left out when there are none. */
    private static ObjectNode putTags(ObjectNode request, Map<String, String> tags) {
        if (tags != null && !tags.isEmpty()) {
            ArrayNode list = request.putArray("Tags");
            tags.forEach((key, value) -> list.addObject().put("Key", key).put("Value", value));
        }
        return request;
    }

    private static boolean isNotFound(AwsException e) {
        return switch (e.getErrorCode()) {
            case "AWSOrganizationsNotInUseException", "AccountNotFoundException",
                 "OrganizationalUnitNotFoundException", "PolicyNotFoundException",
                 "ResourcePolicyNotFoundException" -> true;
            default -> false;
        };
    }
}
