package io.floci.aws.services.opensearch;

import io.floci.aws.services.cloudtrail.CloudTrailLogWriter;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.CloudTrailLogFiles;
import io.floci.aws.testing.CloudTrailRequests;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.UserCredentials;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.opensearch.OpenSearchClient;
import software.amazon.awssdk.services.opensearch.model.OpenSearchException;
import software.amazon.awssdk.services.opensearch.model.ResourceNotFoundException;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The OpenSearch Service configuration API calls Floci serves, through both of its APIs, reach a trail's log
 * files from {@code es.amazonaws.com} under their own names, with their members named and typed as the call's
 * model names and types them and the master user's name and password hidden; a failed call keeps its members
 * under its error's type, and a refused one is {@code AccessDenied}.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class OpenSearchCloudTrailIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String AGENT = "opensearch-cloudtrail-test/1.0";
    private static final String HIDDEN = "HIDDEN_DUE_TO_SECURITY_REASONS";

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
    void configurationCallsAreRecordedWithTheirMembers() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-es-logs-" + suffix;
        startTrail(account, "ct-es-" + suffix, logs);
        String domain = "ct-" + suffix;
        String domainArn = "arn:aws:es:" + REGION + ":" + account + ":domain/" + domain;
        String password = "Secret-" + suffix + "1!";

        try (OpenSearchClient client = client(account, "test")) {
            client.createDomain(request -> request.domainName(domain).engineVersion("OpenSearch_2.19")
                    .clusterConfig(cluster -> cluster.instanceType("m5.large.search").instanceCount(1))
                    .ebsOptions(ebs -> ebs.ebsEnabled(true).volumeSize(10).volumeType("gp3"))
                    .advancedOptions(Map.of("rest.action.multi.allow_explicit_index", "true"))
                    .nodeToNodeEncryptionOptions(options -> options.enabled(true))
                    .encryptionAtRestOptions(options -> options.enabled(true))
                    .domainEndpointOptions(options -> options.enforceHTTPS(true))
                    .advancedSecurityOptions(security -> security.enabled(true).internalUserDatabaseEnabled(true)
                            .masterUserOptions(master -> master.masterUserName("admin-" + suffix)
                                    .masterUserPassword(password)))
                    .tagList(tag -> tag.key("team").value("search")));
            cleanup.register(() -> client(account, "test").deleteDomain(request -> request.domainName(domain)));
            client.describeDomain(request -> request.domainName(domain));
            client.listDomainNames(request -> request.engineType("OpenSearch"));
            client.updateDomainConfig(request -> request.domainName(domain)
                    .clusterConfig(cluster -> cluster.instanceCount(2)));
            client.addTags(request -> request.arn(domainArn).tagList(tag -> tag.key("env").value("test")));
            client.listTags(request -> request.arn(domainArn));
            client.removeTags(request -> request.arn(domainArn).tagKeys("env"));
            client.listVersions(request -> { });
            client.deleteDomain(request -> request.domainName(domain));
        }

        List<JsonNode> records = openSearchRecords(account, logs);
        assertThat(records.toString(), not(containsString(password)));
        assertThat(records.toString(), not(containsString("admin-" + suffix)));

        JsonNode create = only(records, "CreateDomain");
        assertThat(create.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(create.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(create.path("eventType").asString(), equalTo("AwsApiCall"));
        assertThat(create.path("eventCategory").asString(), equalTo("Management"));
        assertThat(create.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(create.path("awsRegion").asString(), equalTo(REGION));
        assertThat(create.path("userAgent").asString(), containsString("aws-sdk-java"));
        assertThat(create.has("resources"), equalTo(false));
        JsonNode created = create.path("requestParameters");
        assertThat(created.path("domainName").asString(), equalTo(domain));
        assertThat(created.path("engineVersion").asString(), equalTo("OpenSearch_2.19"));
        assertThat(created.path("clusterConfig").path("instanceType").asString(), equalTo("m5.large.search"));
        assertThat(created.path("clusterConfig").path("instanceCount").isInt(), equalTo(true));
        assertThat(created.path("eBSOptions").path("eBSEnabled").asBoolean(), equalTo(true));
        assertThat(created.path("eBSOptions").path("volumeSize").asInt(), equalTo(10));
        assertThat(created.path("advancedOptions").path("rest.action.multi.allow_explicit_index").asString(),
                equalTo("true"));
        assertThat(created.path("domainEndpointOptions").path("enforceHTTPS").asBoolean(), equalTo(true));
        assertThat(created.path("tagList").path(0).path("key").asString(), equalTo("team"));
        assertThat(created.path("tagList").path(0).path("value").asString(), equalTo("search"));
        JsonNode security = created.path("advancedSecurityOptions");
        assertThat(security.path("enabled").asBoolean(), equalTo(true));
        assertThat(security.path("internalUserDatabaseEnabled").asBoolean(), equalTo(true));
        assertThat(security.path("masterUserOptions").path("masterUserName").asString(), equalTo(HIDDEN));
        assertThat(security.path("masterUserOptions").path("masterUserPassword").asString(), equalTo(HIDDEN));
        JsonNode status = create.path("responseElements").path("domainStatus");
        assertThat(status.path("domainName").asString(), equalTo(domain));
        assertThat(status.path("aRN").asString(), equalTo(domainArn));
        assertThat(status.path("eBSOptions").path("volumeSize").asInt(), equalTo(10));

        JsonNode describe = only(records, "DescribeDomain");
        assertThat(describe.path("readOnly").asBoolean(), equalTo(true));
        assertThat(describe.path("requestParameters").path("domainName").asString(), equalTo(domain));
        assertThat(describe.path("responseElements").isNull(), equalTo(true));

        JsonNode list = only(records, "ListDomainNames");
        assertThat(list.path("readOnly").asBoolean(), equalTo(true));
        assertThat(list.path("requestParameters").path("engineType").asString(), equalTo("OpenSearch"));

        JsonNode update = only(records, "UpdateDomainConfig");
        assertThat(update.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(update.path("requestParameters").path("domainName").asString(), equalTo(domain));
        assertThat(update.path("requestParameters").path("clusterConfig").path("instanceCount").asInt(),
                equalTo(2));
        assertThat(update.path("responseElements").path("domainConfig").path("clusterConfig").path("options")
                .path("instanceCount").asInt(), equalTo(2));

        JsonNode tagged = only(records, "AddTags");
        assertThat(tagged.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(tagged.path("requestParameters").path("aRN").asString(), equalTo(domainArn));
        assertThat(tagged.path("requestParameters").path("tagList").path(0).path("key").asString(), equalTo("env"));
        assertThat(tagged.path("responseElements").isNull(), equalTo(true));
        JsonNode listedTags = only(records, "ListTags");
        assertThat(listedTags.path("readOnly").asBoolean(), equalTo(true));
        assertThat(listedTags.path("requestParameters").path("aRN").asString(), equalTo(domainArn));
        assertThat(only(records, "RemoveTags").path("requestParameters").path("tagKeys").path(0).asString(),
                equalTo("env"));

        JsonNode versions = only(records, "ListVersions");
        assertThat(versions.path("readOnly").asBoolean(), equalTo(true));
        assertThat(versions.path("requestParameters").isNull(), equalTo(true));

        JsonNode delete = only(records, "DeleteDomain");
        assertThat(delete.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(delete.path("requestParameters").path("domainName").asString(), equalTo(domain));
        assertThat(delete.path("responseElements").path("domainStatus").path("deleted").asBoolean(),
                equalTo(true));
    }

    @Test
    void elasticsearchApiCallsAreRecordedUnderTheirOwnNames() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-es-logs-" + suffix;
        startTrail(account, "ct-es-" + suffix, logs);
        String key = auth(account, REGION, "es");
        String domain = "ct-es-" + suffix;
        String password = "Secret-" + suffix + "1!";

        legacy(key).body("{\"DomainName\":\"" + domain + "\",\"ElasticsearchVersion\":\"7.10\","
                        + "\"ElasticsearchClusterConfig\":{\"InstanceType\":\"m5.large.elasticsearch\","
                        + "\"InstanceCount\":1},\"AdvancedSecurityOptions\":{\"Enabled\":true,"
                        + "\"InternalUserDatabaseEnabled\":true,\"MasterUserOptions\":{"
                        + "\"MasterUserName\":\"admin\",\"MasterUserPassword\":\"" + password + "\"}}}")
                .post("/2015-01-01/es/domain").then().statusCode(200);
        cleanup.register(() -> legacy(key).delete("/2015-01-01/es/domain/" + domain));
        legacy(key).get("/2015-01-01/es/domain/" + domain).then().statusCode(200);
        legacy(key).body("{\"ElasticsearchClusterConfig\":{\"InstanceCount\":2}}")
                .post("/2015-01-01/es/domain/" + domain + "/config").then().statusCode(200);
        legacy(key).delete("/2015-01-01/es/domain/" + domain).then().statusCode(200);

        List<JsonNode> records = openSearchRecords(account, logs);
        assertThat(records.toString(), not(containsString(password)));

        JsonNode create = only(records, "CreateElasticsearchDomain");
        assertThat(create.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(create.path("userAgent").asString(), equalTo(AGENT));
        assertThat(create.path("requestParameters").path("domainName").asString(), equalTo(domain));
        assertThat(create.path("requestParameters").path("elasticsearchVersion").asString(), equalTo("7.10"));
        assertThat(create.path("requestParameters").path("elasticsearchClusterConfig").path("instanceCount")
                .isInt(), equalTo(true));
        JsonNode master = create.path("requestParameters").path("advancedSecurityOptions").path("masterUserOptions");
        assertThat(master.path("masterUserName").asString(), equalTo(HIDDEN));
        assertThat(master.path("masterUserPassword").asString(), equalTo(HIDDEN));
        assertThat(create.path("responseElements").path("domainStatus").path("domainName").asString(),
                equalTo(domain));

        JsonNode describe = only(records, "DescribeElasticsearchDomain");
        assertThat(describe.path("readOnly").asBoolean(), equalTo(true));
        assertThat(describe.path("requestParameters").path("domainName").asString(), equalTo(domain));
        assertThat(describe.path("responseElements").isNull(), equalTo(true));

        JsonNode update = only(records, "UpdateElasticsearchDomainConfig");
        assertThat(update.path("requestParameters").path("elasticsearchClusterConfig").path("instanceCount")
                .asInt(), equalTo(2));
        assertThat(update.path("responseElements").path("domainConfig").isObject(), equalTo(true));

        assertThat(only(records, "DeleteElasticsearchDomain").path("requestParameters").path("domainName")
                .asString(), equalTo(domain));
    }

    @Test
    void aFailedCallKeepsItsMembersUnderItsErrorsType() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-es-logs-" + suffix;
        startTrail(account, "ct-es-" + suffix, logs);
        String domain = "missing-" + suffix;

        try (OpenSearchClient client = client(account, "test")) {
            assertThrows(ResourceNotFoundException.class,
                    () -> client.describeDomain(request -> request.domainName(domain)));
        }

        JsonNode describe = only(openSearchRecords(account, logs), "DescribeDomain");
        assertThat(describe.path("errorCode").asString(), equalTo("ResourceNotFoundException"));
        assertThat(describe.path("errorMessage").asString(), containsString(domain));
        assertThat(describe.path("requestParameters").path("domainName").asString(), equalTo(domain));
        assertThat(describe.path("responseElements").isNull(), equalTo(true));
    }

    @Test
    void aRefusedCallIsRecordedAsAccessDenied() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-es-logs-" + suffix;
        startTrail(account, "ct-es-" + suffix, logs);
        String user = "ct-user-" + suffix;
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);

        try (OpenSearchClient client = client(credentials.accessKeyId(), credentials.secretAccessKey())) {
            OpenSearchException refused = assertThrows(OpenSearchException.class,
                    () -> client.deleteDomain(request -> request.domainName("d-" + suffix)));
            assertThat(refused.statusCode(), equalTo(403));
        }

        JsonNode delete = only(openSearchRecords(account, logs), "DeleteDomain");
        assertThat(delete.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(delete.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(delete.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(delete.path("errorMessage").asString(), containsString("es:DeleteDomain"));
        assertThat(delete.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(delete.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(delete.path("requestParameters").isNull(), equalTo(true));
        assertThat(delete.path("responseElements").isNull(), equalTo(true));
    }

    private OpenSearchClient client(String accessKeyId, String secretAccessKey) {
        return AwsTestClients.create(OpenSearchClient.builder(), accessKeyId, secretAccessKey, Region.of(REGION),
                baseUri);
    }

    private RequestSpecification legacy(String authorization) {
        return given().port(baseUri.getPort()).contentType("application/json").header("Authorization", authorization)
                .header("User-Agent", AGENT);
    }

    private static String account() {
        return "6625" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private void startTrail(String account, String trail, String bucket) {
        given().port(baseUri.getPort()).header("Authorization", auth(account, "s3"))
                .when().put("/" + bucket).then().statusCode(200);
        cleanup.register(() -> EnforcementFixtures.removeBucket(baseUri.getPort(), auth(account, "s3"), bucket));
        cloudTrail(account, "CreateTrail", "{\"Name\":\"" + trail + "\",\"S3BucketName\":\"" + bucket + "\"}");
        cleanup.register(() -> cloudTrail(account, "DeleteTrail", "{\"Name\":\"" + trail + "\"}"));
        cloudTrail(account, "StartLogging", "{\"Name\":\"" + trail + "\"}");
    }

    private static void cloudTrail(String account, String action, String body) {
        CloudTrailRequests.invokeCloudTrail(auth(account, "cloudtrail"), action, body).then().statusCode(200);
    }

    /** The OpenSearch Service records of {@code account}, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> openSearchRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        List<JsonNode> records = CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> "es.amazonaws.com".equals(record.path("eventSource").asString()))
                .toList();
        records.forEach(record -> assertThat(record.path("recipientAccountId").asString(), startsWith(account)));
        return records;
    }

    private static JsonNode only(List<JsonNode> records, String eventName) {
        List<JsonNode> found = records.stream().filter(record -> eventName.equals(record.path("eventName").asString()))
                .toList();
        assertThat(eventName + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}
