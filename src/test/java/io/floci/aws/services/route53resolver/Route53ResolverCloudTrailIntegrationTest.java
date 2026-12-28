package io.floci.aws.services.route53resolver;

import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.floci.aws.testing.Route53ResolverRequests;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.path.json.JsonPath;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;

/**
 * Route 53 Resolver calls reach a trail's log files as management events of the Region they were made in, a
 * trail that leaves global service events out included, with their members, their answers, their errors and
 * their refusals.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class Route53ResolverCloudTrailIntegrationTest {

    private static final String REGION = "eu-west-1";

    @TestHTTPResource("/")
    static URI baseUri;

    @Inject
    CloudTrailLogWriter writer;

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void callsAreRecordedInTheirRegionWithTheirMembersAndAnswers() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-r53r-logs-" + suffix;
        startTrail(account, "ct-r53r-" + suffix, logs);

        String name = "ct-blocklist-" + suffix;
        JsonPath created = call(account, "CreateFirewallDomainList", "{\"CreatorRequestId\":\"" + suffix
                + "\",\"Name\":\"" + name + "\",\"Tags\":[{\"Key\":\"team\",\"Value\":\"dns\"}]}", 200);
        String list = created.getString("FirewallDomainList.Id");
        String arn = created.getString("FirewallDomainList.Arn");
        cleanup.register(() -> Route53ResolverRequests.call("DeleteFirewallDomainList",
                "{\"FirewallDomainListId\":\"" + list + "\"}", auth(account, REGION, "route53resolver")));
        call(account, "GetFirewallDomainList", "{\"FirewallDomainListId\":\"" + list + "\"}", 200);
        call(account, "UntagResource", "{\"ResourceArn\":\"" + arn + "\",\"TagKeys\":[\"team\"]}", 200);
        JsonPath missing = call(account, "GetFirewallDomainList",
                "{\"FirewallDomainListId\":\"rslvr-fdl-0000000000000000\"}", 404);
        call(account, "DeleteFirewallDomainList", "{\"FirewallDomainListId\":\"" + list + "\"}", 200);

        List<JsonNode> records = resolverRecords(account, logs);
        for (JsonNode record : records) {
            assertThat(record.toString(), record.path("awsRegion").asString(), equalTo(REGION));
            assertThat(record.toString(), record.has("apiVersion"), equalTo(false));
            assertThat(record.path("recipientAccountId").asString(), equalTo(account));
        }

        JsonNode create = only(records, "CreateFirewallDomainList");
        assertThat(create.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(create.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(create.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(create.path("requestParameters").path("creatorRequestId").asString(), equalTo(suffix));
        assertThat(create.path("requestParameters").path("name").asString(), equalTo(name));
        assertThat(create.path("requestParameters").path("tags").path(0).path("key").asString(), equalTo("team"));
        assertThat(create.path("responseElements").path("firewallDomainList").path("id").asString(), equalTo(list));
        assertThat(create.path("responseElements").path("firewallDomainList").path("arn").asString(), equalTo(arn));

        List<JsonNode> gets = named(records, "GetFirewallDomainList");
        assertThat(gets, hasSize(2));
        JsonNode read = gets.stream().filter(record -> !record.has("errorCode")).findFirst().orElseThrow();
        assertThat(read.path("readOnly").asBoolean(), equalTo(true));
        assertThat(read.path("requestParameters").path("firewallDomainListId").asString(), equalTo(list));
        assertThat(read.path("responseElements").isNull(), equalTo(true));
        JsonNode failed = gets.stream().filter(record -> record.has("errorCode")).findFirst().orElseThrow();
        assertThat(failed.path("errorCode").asString(), equalTo(missing.getString("__type")));
        assertThat(failed.path("errorMessage").asString(), equalTo(missing.getString("message")));
        assertThat(failed.path("requestParameters").path("firewallDomainListId").asString(),
                equalTo("rslvr-fdl-0000000000000000"));
        assertThat(failed.path("responseElements").isNull(), equalTo(true));

        JsonNode untag = only(records, "UntagResource");
        assertThat(untag.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(untag.path("requestParameters").path("tagKeys").path(0).asString(), equalTo("team"));

        JsonNode delete = only(records, "DeleteFirewallDomainList");
        assertThat(delete.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(delete.path("responseElements").path("firewallDomainList").path("id").asString(), equalTo(list));
    }

    @Test
    void queryLoggingCallsAreRecordedAsResolverRecordsShowThem() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-r53r-qlog-" + suffix;
        startTrail(account, "ct-r53r-qlog-" + suffix, logs);

        String destination = "arn:aws:s3:::" + logs + "/queries";
        JsonPath created = call(account, "CreateResolverQueryLogConfig", "{\"CreatorRequestId\":\"" + suffix
                + "\",\"Name\":\"ql-" + suffix + "\",\"DestinationArn\":\"" + destination + "\"}", 200);
        String config = created.getString("ResolverQueryLogConfig.Id");
        cleanup.register(() -> Route53ResolverRequests.call("DeleteResolverQueryLogConfig",
                "{\"ResolverQueryLogConfigId\":\"" + config + "\"}", auth(account, REGION, "route53resolver")));
        String association = call(account, "AssociateResolverQueryLogConfig", "{\"ResolverQueryLogConfigId\":\""
                + config + "\",\"ResourceId\":\"vpc-0a1b2c3d4e5f60001\"}", 200)
                .getString("ResolverQueryLogConfigAssociation.Id");
        call(account, "ListResolverQueryLogConfigs", "{}", 200);
        call(account, "DisassociateResolverQueryLogConfig", "{\"ResolverQueryLogConfigId\":\"" + config
                + "\",\"ResourceId\":\"vpc-0a1b2c3d4e5f60001\"}", 200);
        call(account, "DeleteResolverQueryLogConfig", "{\"ResolverQueryLogConfigId\":\"" + config + "\"}", 200);

        List<JsonNode> records = resolverRecords(account, logs);
        JsonNode create = only(records, "CreateResolverQueryLogConfig");
        assertThat(create.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(create.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(create.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(create.path("requestParameters").path("destinationArn").asString(), equalTo(destination));
        assertThat(create.path("responseElements").path("resolverQueryLogConfig").path("id").asString(),
                equalTo(config));

        JsonNode associate = only(records, "AssociateResolverQueryLogConfig");
        assertThat(associate.path("requestParameters").path("resourceId").asString(),
                equalTo("vpc-0a1b2c3d4e5f60001"));
        assertThat(associate.path("responseElements").path("resolverQueryLogConfigAssociation").path("id").asString(),
                equalTo(association));

        JsonNode list = only(records, "ListResolverQueryLogConfigs");
        assertThat(list.path("readOnly").asBoolean(), equalTo(true));
        assertThat(list.path("responseElements").isNull(), equalTo(true));

        JsonNode disassociate = only(records, "DisassociateResolverQueryLogConfig");
        assertThat(disassociate.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(disassociate.path("responseElements").path("resolverQueryLogConfigAssociation").path("status")
                .asString(), equalTo("DELETING"));

        JsonNode delete = only(records, "DeleteResolverQueryLogConfig");
        assertThat(delete.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(delete.path("requestParameters").path("resolverQueryLogConfigId").asString(), equalTo(config));
        assertThat(delete.path("requestParameters").path("originSequenceNumber").isInt(), equalTo(true));
        assertThat(delete.path("requestParameters").path("originSequenceNumber").asInt(), equalTo(0));
        JsonNode deleted = delete.path("responseElements").path("resolverQueryLogConfig");
        assertThat(deleted.path("id").asString(), equalTo(config));
        assertThat(deleted.path("status").asString(), equalTo("DELETING"));
        assertThat(deleted.path("associationCount").isInt(), equalTo(true));
        assertThat(deleted.path("associationCount").asInt(), equalTo(0));
        assertThat(deleted.path("shareStatus").asString(), equalTo("NOT_SHARED"));
        assertThat(deleted.path("destinationArn").asString(), equalTo(destination));
    }

    @Test
    void dnsFirewallRuleGroupCallsAreRecordedWithTheirMembersAndAnswers() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-r53r-frg-" + suffix;
        startTrail(account, "ct-r53r-frg-" + suffix, logs);

        String list = call(account, "CreateFirewallDomainList", "{\"CreatorRequestId\":\"fdl-" + suffix
                + "\",\"Name\":\"fdl-" + suffix + "\"}", 200).getString("FirewallDomainList.Id");
        cleanup.register(() -> Route53ResolverRequests.call("DeleteFirewallDomainList",
                "{\"FirewallDomainListId\":\"" + list + "\"}", auth(account, REGION, "route53resolver")));
        String group = call(account, "CreateFirewallRuleGroup", "{\"CreatorRequestId\":\"" + suffix
                + "\",\"Name\":\"frg-" + suffix + "\",\"Tags\":[{\"Key\":\"team\",\"Value\":\"dns\"}]}", 200)
                .getString("FirewallRuleGroup.Id");
        cleanup.register(() -> Route53ResolverRequests.call("DeleteFirewallRuleGroup",
                "{\"FirewallRuleGroupId\":\"" + group + "\"}", auth(account, REGION, "route53resolver")));
        call(account, "CreateFirewallRule", "{\"CreatorRequestId\":\"rule-" + suffix + "\",\"FirewallRuleGroupId\":\""
                + group + "\",\"FirewallDomainListId\":\"" + list + "\",\"Priority\":100,\"Action\":\"BLOCK\","
                + "\"BlockResponse\":\"NODATA\",\"Name\":\"block-" + suffix + "\"}", 200);
        call(account, "UpdateFirewallRule", "{\"FirewallRuleGroupId\":\"" + group + "\",\"FirewallDomainListId\":\""
                + list + "\",\"Action\":\"ALERT\"}", 200);
        call(account, "ListFirewallRules", "{\"FirewallRuleGroupId\":\"" + group + "\"}", 200);
        String association = call(account, "AssociateFirewallRuleGroup", "{\"CreatorRequestId\":\"assoc-" + suffix
                + "\",\"FirewallRuleGroupId\":\"" + group + "\",\"VpcId\":\"vpc-0a1b2c3d4e5f60001\",\"Priority\":101,"
                + "\"Name\":\"assoc-" + suffix + "\",\"MutationProtection\":\"ENABLED\"}", 200)
                .getString("FirewallRuleGroupAssociation.Id");
        JsonPath conflict = call(account, "DisassociateFirewallRuleGroup", "{\"FirewallRuleGroupAssociationId\":\""
                + association + "\"}", 400);
        call(account, "UpdateFirewallRuleGroupAssociation", "{\"FirewallRuleGroupAssociationId\":\"" + association
                + "\",\"MutationProtection\":\"DISABLED\"}", 200);
        call(account, "DisassociateFirewallRuleGroup", "{\"FirewallRuleGroupAssociationId\":\"" + association
                + "\"}", 200);
        call(account, "DeleteFirewallRule", "{\"FirewallRuleGroupId\":\"" + group + "\",\"FirewallDomainListId\":\""
                + list + "\"}", 200);
        call(account, "DeleteFirewallRuleGroup", "{\"FirewallRuleGroupId\":\"" + group + "\"}", 200);

        List<JsonNode> records = resolverRecords(account, logs);
        JsonNode create = only(records, "CreateFirewallRuleGroup");
        assertThat(create.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(create.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(create.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(create.path("requestParameters").path("name").asString(), equalTo("frg-" + suffix));
        assertThat(create.path("requestParameters").path("tags").path(0).path("key").asString(), equalTo("team"));
        assertThat(create.path("responseElements").path("firewallRuleGroup").path("id").asString(), equalTo(group));
        assertThat(create.path("responseElements").path("firewallRuleGroup").path("ruleCount").isInt(),
                equalTo(true));

        JsonNode rule = only(records, "CreateFirewallRule");
        assertThat(rule.path("requestParameters").path("firewallDomainListId").asString(), equalTo(list));
        assertThat(rule.path("requestParameters").path("priority").isInt(), equalTo(true));
        assertThat(rule.path("responseElements").path("firewallRule").path("action").asString(), equalTo("BLOCK"));

        JsonNode update = only(records, "UpdateFirewallRule");
        assertThat(update.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(update.path("responseElements").path("firewallRule").path("action").asString(), equalTo("ALERT"));

        JsonNode listed = only(records, "ListFirewallRules");
        assertThat(listed.path("readOnly").asBoolean(), equalTo(true));
        assertThat(listed.path("requestParameters").path("firewallRuleGroupId").asString(), equalTo(group));
        assertThat(listed.path("responseElements").isNull(), equalTo(true));

        JsonNode associate = only(records, "AssociateFirewallRuleGroup");
        assertThat(associate.path("requestParameters").path("vpcId").asString(), equalTo("vpc-0a1b2c3d4e5f60001"));
        assertThat(associate.path("requestParameters").path("mutationProtection").asString(), equalTo("ENABLED"));
        assertThat(associate.path("responseElements").path("firewallRuleGroupAssociation").path("id").asString(),
                equalTo(association));

        List<JsonNode> disassociations = named(records, "DisassociateFirewallRuleGroup");
        assertThat(disassociations, hasSize(2));
        JsonNode refused = disassociations.stream().filter(record -> record.has("errorCode")).findFirst()
                .orElseThrow();
        assertThat(refused.path("errorCode").asString(), equalTo(conflict.getString("__type")));
        assertThat(refused.path("errorCode").asString(), equalTo("ConflictException"));
        assertThat(refused.path("requestParameters").path("firewallRuleGroupAssociationId").asString(),
                equalTo(association));
        assertThat(refused.path("responseElements").isNull(), equalTo(true));
        JsonNode removed = disassociations.stream().filter(record -> !record.has("errorCode")).findFirst()
                .orElseThrow();
        assertThat(removed.path("responseElements").path("firewallRuleGroupAssociation").path("status").asString(),
                equalTo("DELETING"));

        assertThat(only(records, "UpdateFirewallRuleGroupAssociation").path("requestParameters")
                .path("mutationProtection").asString(), equalTo("DISABLED"));
        assertThat(only(records, "DeleteFirewallRule").path("responseElements").path("firewallRule")
                .path("firewallDomainListId").asString(), equalTo(list));
        assertThat(only(records, "DeleteFirewallRuleGroup").path("responseElements").path("firewallRuleGroup")
                .path("status").asString(), equalTo("DELETING"));
    }

    @Test
    void aRefusedCallIsRecordedWithoutItsMembers() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-r53r-refused-" + suffix;
        startTrail(account, "ct-r53r-refused-" + suffix, logs);
        String user = "ct-user-" + suffix;
        String key = EnforcementFixtures.createUser(cleanup, baseUri.getPort(), auth(account, "iam"), user)
                .accessKeyId();

        Route53ResolverRequests.call("DeleteFirewallDomainList",
                "{\"FirewallDomainListId\":\"rslvr-fdl-0000000000000000\"}", auth(key, REGION, "route53resolver"))
                .statusCode(400).body("__type", equalTo("AccessDeniedException"));
        Route53ResolverRequests.call("DeleteResolverQueryLogConfig",
                "{\"ResolverQueryLogConfigId\":\"rqlc-0000000000000000\"}", auth(key, REGION, "route53resolver"))
                .statusCode(400).body("__type", equalTo("AccessDeniedException"));
        Route53ResolverRequests.call("DisassociateFirewallRuleGroup",
                "{\"FirewallRuleGroupAssociationId\":\"rslvr-frgassoc-0000000000000000\"}",
                auth(key, REGION, "route53resolver"))
                .statusCode(400).body("__type", equalTo("AccessDeniedException"));

        List<JsonNode> records = resolverRecords(account, logs);
        JsonNode refusedDisassociation = only(records, "DisassociateFirewallRuleGroup");
        assertThat(refusedDisassociation.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refusedDisassociation.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(refusedDisassociation.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(refusedDisassociation.path("errorMessage").asString(),
                containsString("route53resolver:DisassociateFirewallRuleGroup"));
        assertThat(refusedDisassociation.path("requestParameters").isNull(), equalTo(true));
        JsonNode refusedLogging = only(records, "DeleteResolverQueryLogConfig");
        assertThat(refusedLogging.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refusedLogging.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(refusedLogging.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(refusedLogging.path("errorMessage").asString(),
                containsString("route53resolver:DeleteResolverQueryLogConfig"));
        assertThat(refusedLogging.path("requestParameters").isNull(), equalTo(true));

        JsonNode refused = only(records, "DeleteFirewallDomainList");
        assertThat(refused.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refused.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(refused.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(refused.path("errorMessage").asString(), containsString("route53resolver:DeleteFirewallDomainList"));
        assertThat(refused.path("awsRegion").asString(), equalTo(REGION));
        assertThat(refused.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(refused.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(refused.path("requestParameters").isNull(), equalTo(true));
        assertThat(refused.path("responseElements").isNull(), equalTo(true));
    }

    private static JsonPath call(String account, String action, String body, int status) {
        return Route53ResolverRequests.call(action, body, auth(account, REGION, "route53resolver"))
                .statusCode(status).extract().jsonPath();
    }

    private static String account() {
        return "6635" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    /** A trail in the calls' Region that leaves global service events out, which Resolver's are not. */
    private void startTrail(String account, String trail, String bucket) {
        given().port(baseUri.getPort()).header("Authorization", auth(account, "s3"))
                .when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth(account, "s3"), bucket));
        cloudTrail(account, "CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + bucket
                + "\",\"IncludeGlobalServiceEvents\":false,\"IsMultiRegionTrail\":true}");
        cleanup.register(() -> cloudTrail(account, "DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        cloudTrail(account, "StartLogging", "{\"Name\":\"" + trail + "\"}");
    }

    private static void cloudTrail(String account, String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), action, body).then().statusCode(200);
    }

    /** The Resolver records of {@code account}, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> resolverRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> "route53resolver.amazonaws.com".equals(record.path("eventSource").asString()))
                .toList();
    }

    private static List<JsonNode> named(List<JsonNode> records, String eventName) {
        return records.stream().filter(record -> eventName.equals(record.path("eventName").asString())).toList();
    }

    private static JsonNode only(List<JsonNode> records, String eventName) {
        List<JsonNode> found = named(records, eventName);
        assertThat(eventName + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}
