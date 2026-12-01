package io.floci.aws.services.route53resolver;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.route53resolver.Route53ResolverClient;
import software.amazon.awssdk.services.route53resolver.model.AccessDeniedException;
import software.amazon.awssdk.services.route53resolver.model.Filter;
import software.amazon.awssdk.services.route53resolver.model.InvalidRequestException;
import software.amazon.awssdk.services.route53resolver.model.ListResolverQueryLogConfigAssociationsResponse;
import software.amazon.awssdk.services.route53resolver.model.ListResolverQueryLogConfigsResponse;
import software.amazon.awssdk.services.route53resolver.model.ResolverQueryLogConfig;
import software.amazon.awssdk.services.route53resolver.model.ResolverQueryLogConfigAssociation;
import software.amazon.awssdk.services.route53resolver.model.ResolverQueryLogConfigAssociationStatus;
import software.amazon.awssdk.services.route53resolver.model.ResolverQueryLogConfigStatus;
import software.amazon.awssdk.services.route53resolver.model.ResourceExistsException;
import software.amazon.awssdk.services.route53resolver.model.ResourceNotFoundException;
import software.amazon.awssdk.services.route53resolver.model.ShareStatus;
import software.amazon.awssdk.services.route53resolver.model.SortOrder;
import software.amazon.awssdk.services.route53resolver.model.Tag;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Route 53 Resolver query logging configurations and their VPC associations, from the AWS SDK's side, with IAM
 * enforcement on.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class Route53ResolverQueryLogConfigIntegrationTest {

    private static final String REGION = "eu-west-1";
    private static final String DESTINATION = "arn:aws:s3:::query-logs-bucket/development/";

    @TestHTTPResource("/")
    static URI baseUri;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    private final String account = "6636" + String.format("%08d", (int) (Math.random() * 100_000_000));
    private final String suffix = UUID.randomUUID().toString().substring(0, 8);
    private final List<String> configs = new ArrayList<>();
    private Route53ResolverClient resolver;

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @BeforeEach
    void openClient() {
        resolver = AwsTestClients.create(Route53ResolverClient.builder(), account, Region.of(REGION), baseUri);
    }

    @AfterEach
    void cleanUp() {
        try {
            for (String id : configs) {
                resolver.listResolverQueryLogConfigAssociations(r -> r.filters(filter("ResolverQueryLogConfigId", id)))
                        .resolverQueryLogConfigAssociations()
                        .forEach(a -> resolver.disassociateResolverQueryLogConfig(
                                r -> r.resolverQueryLogConfigId(id).resourceId(a.resourceId())));
                try {
                    resolver.deleteResolverQueryLogConfig(r -> r.resolverQueryLogConfigId(id));
                } catch (ResourceNotFoundException alreadyGone) {
                    // A test that deleted its configuration has nothing left to remove.
                }
            }
        } finally {
            resolver.close();
        }
    }

    @Test
    void aConfigurationIsCreatedReadListedAndDeletedOnceItsVpcsAreDisassociated() {
        ResolverQueryLogConfig created = create("ql-" + suffix, "req-" + suffix, DESTINATION);
        assertThat(created.id(), matchesPattern("rqlc-[0-9a-f]{16}"));
        assertThat(created.arn(), equalTo("arn:aws:route53resolver:" + REGION + ":" + account
                + ":resolver-query-log-config/" + created.id()));
        assertThat(created.name(), equalTo("ql-" + suffix));
        assertThat(created.destinationArn(), equalTo(DESTINATION));
        assertThat(created.creatorRequestId(), equalTo("req-" + suffix));
        assertThat(created.ownerId(), equalTo(account));
        assertThat(created.status(), equalTo(ResolverQueryLogConfigStatus.CREATED));
        assertThat(created.shareStatus(), equalTo(ShareStatus.NOT_SHARED));
        assertThat(created.associationCount(), equalTo(0));
        assertThat(created.creationTime(), matchesPattern("\\d{4}-\\d{2}-\\d{2}T.*Z"));

        assertThat(resolver.getResolverQueryLogConfig(r -> r.resolverQueryLogConfigId(created.id()))
                .resolverQueryLogConfig(), equalTo(created));

        ResolverQueryLogConfigAssociation association = resolver.associateResolverQueryLogConfig(
                r -> r.resolverQueryLogConfigId(created.id()).resourceId("vpc-0a1b2c3d4e5f60001"))
                .resolverQueryLogConfigAssociation();
        assertThat(association.id(), matchesPattern("rqlca-[0-9a-f]{16}"));
        assertThat(association.resolverQueryLogConfigId(), equalTo(created.id()));
        assertThat(association.resourceId(), equalTo("vpc-0a1b2c3d4e5f60001"));
        assertThat(association.status(), equalTo(ResolverQueryLogConfigAssociationStatus.ACTIVE));
        assertThat(association.error(), nullValue());
        assertThat(resolver.getResolverQueryLogConfigAssociation(
                r -> r.resolverQueryLogConfigAssociationId(association.id())).resolverQueryLogConfigAssociation(),
                equalTo(association));
        assertThat(resolver.getResolverQueryLogConfig(r -> r.resolverQueryLogConfigId(created.id()))
                .resolverQueryLogConfig().associationCount(), equalTo(1));

        assertThrows(ResourceExistsException.class, () -> resolver.associateResolverQueryLogConfig(
                r -> r.resolverQueryLogConfigId(created.id()).resourceId("vpc-0a1b2c3d4e5f60001")));
        assertThrows(InvalidRequestException.class,
                () -> resolver.deleteResolverQueryLogConfig(r -> r.resolverQueryLogConfigId(created.id())));

        ResolverQueryLogConfigAssociation removed = resolver.disassociateResolverQueryLogConfig(
                r -> r.resolverQueryLogConfigId(created.id()).resourceId("vpc-0a1b2c3d4e5f60001"))
                .resolverQueryLogConfigAssociation();
        assertThat(removed.id(), equalTo(association.id()));
        assertThat(removed.status(), equalTo(ResolverQueryLogConfigAssociationStatus.DELETING));
        assertThrows(ResourceNotFoundException.class, () -> resolver.getResolverQueryLogConfigAssociation(
                r -> r.resolverQueryLogConfigAssociationId(association.id())));
        assertThrows(ResourceNotFoundException.class, () -> resolver.disassociateResolverQueryLogConfig(
                r -> r.resolverQueryLogConfigId(created.id()).resourceId("vpc-0a1b2c3d4e5f60001")));

        ResolverQueryLogConfig deleted = resolver.deleteResolverQueryLogConfig(
                r -> r.resolverQueryLogConfigId(created.id())).resolverQueryLogConfig();
        assertThat(deleted.id(), equalTo(created.id()));
        assertThat(deleted.status(), equalTo(ResolverQueryLogConfigStatus.DELETING));
        assertThat(deleted.associationCount(), equalTo(0));
        assertThrows(ResourceNotFoundException.class,
                () -> resolver.getResolverQueryLogConfig(r -> r.resolverQueryLogConfigId(created.id())));
        assertThrows(ResourceNotFoundException.class,
                () -> resolver.associateResolverQueryLogConfig(
                        r -> r.resolverQueryLogConfigId(created.id()).resourceId("vpc-0a1b2c3d4e5f60001")));
    }

    @Test
    void aCreatorRequestIdReplaysItsConfigurationAndRefusesOtherParameters() {
        ResolverQueryLogConfig first = create("ql-" + suffix, "req-" + suffix, DESTINATION);
        assertThat(create("ql-" + suffix, "req-" + suffix, DESTINATION).id(), equalTo(first.id()));
        assertThrows(ResourceExistsException.class,
                () -> create("ql-" + suffix, "req-" + suffix, "arn:aws:s3:::another-bucket"));
        assertThat(resolver.listResolverQueryLogConfigs(r -> { }).resolverQueryLogConfigs(), contains(first));
    }

    @Test
    void listsFilterSortAndCountConfigurationsAndAssociations() {
        ResolverQueryLogConfig s3 = create("b-" + suffix, "s3-" + suffix, DESTINATION);
        ResolverQueryLogConfig logs = create("a-" + suffix, "logs-" + suffix,
                "arn:aws:logs:" + REGION + ":" + account + ":log-group:/resolver/queries:*");
        resolver.associateResolverQueryLogConfig(r -> r.resolverQueryLogConfigId(s3.id()).resourceId("vpc-1"));
        resolver.associateResolverQueryLogConfig(r -> r.resolverQueryLogConfigId(s3.id()).resourceId("vpc-2"));
        resolver.associateResolverQueryLogConfig(r -> r.resolverQueryLogConfigId(logs.id()).resourceId("vpc-1"));

        ListResolverQueryLogConfigsResponse byName = resolver.listResolverQueryLogConfigs(
                r -> r.sortBy("Name").sortOrder(SortOrder.ASCENDING));
        assertThat(byName.resolverQueryLogConfigs().stream().map(ResolverQueryLogConfig::id).toList(),
                contains(logs.id(), s3.id()));
        assertThat(byName.totalCount(), equalTo(2));
        assertThat(byName.totalFilteredCount(), equalTo(2));

        ListResolverQueryLogConfigsResponse cloudWatch = resolver.listResolverQueryLogConfigs(
                r -> r.filters(filter("Destination", "CloudWatchLogs")));
        assertThat(cloudWatch.resolverQueryLogConfigs().stream().map(ResolverQueryLogConfig::id).toList(),
                contains(logs.id()));
        assertThat(cloudWatch.totalCount(), equalTo(2));
        assertThat(cloudWatch.totalFilteredCount(), equalTo(1));
        assertThat(resolver.listResolverQueryLogConfigs(r -> r.filters(filter("ASSOCIATION_COUNT", "2")))
                .resolverQueryLogConfigs().stream().map(ResolverQueryLogConfig::id).toList(), contains(s3.id()));

        ListResolverQueryLogConfigsResponse firstPage = resolver.listResolverQueryLogConfigs(
                r -> r.sortBy("Name").sortOrder(SortOrder.DESCENDING).maxResults(1));
        assertThat(firstPage.resolverQueryLogConfigs().getFirst().id(), equalTo(s3.id()));
        ListResolverQueryLogConfigsResponse secondPage = resolver.listResolverQueryLogConfigs(
                r -> r.sortBy("Name").sortOrder(SortOrder.DESCENDING).maxResults(1).nextToken(firstPage.nextToken()));
        assertThat(secondPage.resolverQueryLogConfigs().getFirst().id(), equalTo(logs.id()));
        assertThat(secondPage.nextToken(), nullValue());

        ListResolverQueryLogConfigAssociationsResponse vpc1 = resolver.listResolverQueryLogConfigAssociations(
                r -> r.filters(filter("ResourceId", "vpc-1")));
        assertThat(vpc1.resolverQueryLogConfigAssociations().stream()
                .map(ResolverQueryLogConfigAssociation::resolverQueryLogConfigId).sorted().toList(),
                equalTo(List.of(s3.id(), logs.id()).stream().sorted().toList()));
        assertThat(vpc1.totalCount(), equalTo(3));
        assertThat(vpc1.totalFilteredCount(), equalTo(2));
    }

    @Test
    void aConfigurationKeepsItsTagsUntilItIsDeleted() {
        ResolverQueryLogConfig created = resolver.createResolverQueryLogConfig(r -> r.name("ql-" + suffix)
                .creatorRequestId("req-" + suffix).destinationArn(DESTINATION)
                .tags(Tag.builder().key("team").value("dns").build())).resolverQueryLogConfig();
        configs.add(created.id());
        assertThat(resolver.listTagsForResource(r -> r.resourceArn(created.arn())).tags(),
                contains(Tag.builder().key("team").value("dns").build()));
        resolver.untagResource(r -> r.resourceArn(created.arn()).tagKeys("team"));
        assertThat(resolver.listTagsForResource(r -> r.resourceArn(created.arn())).tags(), empty());
        resolver.deleteResolverQueryLogConfig(r -> r.resolverQueryLogConfigId(created.id()));
        assertThrows(ResourceNotFoundException.class,
                () -> resolver.listTagsForResource(r -> r.resourceArn(created.arn())));
    }

    @Test
    void iamChecksEachCallOnTheConfigurationItNames() {
        ResolverQueryLogConfig allowed = create("allowed-" + suffix, "allowed-" + suffix, DESTINATION);
        ResolverQueryLogConfig other = create("other-" + suffix, "other-" + suffix, DESTINATION);
        String user = "ql-user-" + suffix;
        EnforcementFixtures.UserCredentials key = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);
        EnforcementFixtures.putUserPolicy(baseUri.getPort(), auth(account, "iam"), user, "query-logs",
                "{\"Version\":\"2012-10-17\",\"Statement\":[" + EnforcementFixtures.statement("Allow",
                        "route53resolver:GetResolverQueryLogConfig", allowed.arn()) + "]}");

        try (Route53ResolverClient asUser = AwsTestClients.create(Route53ResolverClient.builder(),
                key.accessKeyId(), key.secretAccessKey(), Region.of(REGION), baseUri)) {
            assertThat(asUser.getResolverQueryLogConfig(r -> r.resolverQueryLogConfigId(allowed.id()))
                    .resolverQueryLogConfig().id(), equalTo(allowed.id()));
            AccessDeniedException denied = assertThrows(AccessDeniedException.class,
                    () -> asUser.getResolverQueryLogConfig(r -> r.resolverQueryLogConfigId(other.id())));
            assertThat(denied.getMessage(), containsString("route53resolver:GetResolverQueryLogConfig"));
            assertThrows(AccessDeniedException.class,
                    () -> asUser.deleteResolverQueryLogConfig(r -> r.resolverQueryLogConfigId(allowed.id())));
        }
    }

    private ResolverQueryLogConfig create(String name, String creatorRequestId, String destination) {
        ResolverQueryLogConfig config = resolver.createResolverQueryLogConfig(r -> r.name(name)
                .creatorRequestId(creatorRequestId).destinationArn(destination)).resolverQueryLogConfig();
        if (!configs.contains(config.id())) {
            configs.add(config.id());
        }
        return config;
    }

    private static Filter filter(String name, String value) {
        return Filter.builder().name(name).values(value).build();
    }
}
