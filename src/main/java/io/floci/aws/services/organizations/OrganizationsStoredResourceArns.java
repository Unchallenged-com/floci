package io.floci.aws.services.organizations;

import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.common.StoredResourceArns;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * What IAM asks Organizations of the resources a request names: the account, OU, root, policy or handshake a request
 * names by its id alone, the one variable of its ARN the request-resources table fills, whose ARN also carries the id
 * of its organization ({@code account/o-<organization>/<account>}), found as the caller's handler finds it, in the
 * caller's organization or, for a handshake, where the caller sent or receives it; and the tags it keeps on an
 * account, root, OU, policy or resource policy, which the table's resource-tag keys for the type take as their values
 * ({@code aws:ResourceTag/<key>}); the account, root, OU, policy or resource policy an id of several kinds names (a
 * target, a parent, a child or a tagged resource), the kind its prefix gives; and the type of a policy, which
 * {@code organizations:PolicyType} holds on an operation taking it as its argument. Organizations' ARNs carry no
 * Region, so the Region a request gives finds nothing else.
 */
@ApplicationScoped
public class OrganizationsStoredResourceArns implements StoredResourceArns {

    private static final String POLICY_TYPE_MEMBER = "PolicySummary.Type";

    private final OrganizationsService organizations;
    private final RegionResolver regionResolver;

    @Inject
    public OrganizationsStoredResourceArns(OrganizationsService organizations, RegionResolver regionResolver) {
        this.organizations = organizations;
        this.regionResolver = regionResolver;
    }

    @Override
    public String namespace() {
        return "organizations";
    }

    @Override
    public Optional<String> find(String type, List<String> names, String region) {
        if (names.size() != 1) {
            return Optional.empty();
        }
        String caller = regionResolver.getAccountId();
        String id = names.getFirst();
        return switch (type) {
            case "account" -> organizations.findAccountArn(caller, id);
            case "organizationalunit" -> organizations.findOrganizationalUnitArn(caller, id);
            case "root" -> organizations.findRootArn(caller, id);
            case "policy" -> organizations.findPolicyArn(caller, id);
            case "handshake" -> organizations.findHandshakeArn(caller, id);
            default -> Optional.empty();
        };
    }

    /**
     * The type of the policy stored under {@code arn}, in the member of botocore's {@code Policy} holding it
     * ({@code PolicySummary.Type}); empty for any other member, or an ARN no policy of the organization has.
     */
    @Override
    public Optional<String> recorded(String arn, String member) {
        return POLICY_TYPE_MEMBER.equals(member) ? organizations.storedPolicyType(arn) : Optional.empty();
    }

    /**
     * The resource an id of several kinds names, in the caller's organization: an {@code AttachPolicy} or
     * {@code ListPoliciesForTarget}'s {@code TargetId}, a {@code ListChildren}' {@code ParentId}, a
     * {@code ListParents}' {@code ChildId}, a {@code TagResource}'s {@code ResourceId}; none for an id naming nothing
     * there, which the handler refuses.
     */
    @Override
    public List<String> through(String member, String value, String region) {
        return organizations.findResourceArn(regionResolver.getAccountId(), value).stream().toList();
    }

    @Override
    public Map<String, String> storedTags(String arn) {
        return StoredResourceArns.withEmptyValues(organizations.storedTags(arn));
    }

    /**
     * A handshake the caller receives, which its organization's management account holds: the recipient acts on it in
     * that account. Any other resource of the organization a member names is one Organizations acts on as the
     * organization's.
     */
    @Override
    public boolean reachedInItsAccount(String arn, String accountId) {
        return organizations.handshakeSentTo(arn, accountId);
    }
}
