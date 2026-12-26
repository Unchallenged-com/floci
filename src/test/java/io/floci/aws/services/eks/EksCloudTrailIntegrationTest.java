package io.floci.aws.services.eks;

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
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.eks.EksClient;
import software.amazon.awssdk.services.eks.model.AccessScopeType;
import software.amazon.awssdk.services.eks.model.EksException;
import software.amazon.awssdk.services.eks.model.ResourceNotFoundException;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.floci.aws.testing.IamTestPolicies.EMPTY_POLICY_DOCUMENT;
import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The EKS calls Floci serves reach a trail's log files as management events from {@code eks.amazonaws.com},
 * under their own names, with their members as the call sent them: its path labels under the names its route
 * gives them and as they were encoded, its query parameters as text, and its body. A failed call is recorded
 * under its error, and a call IAM enforcement refuses with its members.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class EksCloudTrailIntegrationTest {

    private static final Region REGION = Region.US_EAST_1;
    private static final String POLICY = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy";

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
    void managementCallsAreRecordedAsTheyWereSent() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-eks-logs-" + suffix;
        startTrail(account, "ct-eks-" + suffix, logs);
        String cluster = "ct-eks-" + suffix;
        String clusterRole = "arn:aws:iam::" + account + ":role/cluster-" + suffix;
        String principal = createRole(account, "viewer-" + suffix);
        String podRole = createRole(account, "pod-" + suffix);

        String associationId;
        String clusterArn;
        try (EksClient eks = AwsTestClients.create(EksClient.builder(), account, REGION, baseUri)) {
            clusterArn = eks.createCluster(request -> request.name(cluster).roleArn(clusterRole)
                    .clientRequestToken("token-" + suffix).tags(Map.of("team", "platform"))
                    .accessConfig(access -> access.authenticationMode("API")
                            .bootstrapClusterCreatorAdminPermissions(false))).cluster().arn();
            cleanup.register(() -> deleteCluster(account, cluster));
            eks.describeCluster(request -> request.name(cluster));
            eks.listAccessPolicies(request -> request.maxResults(2));

            eks.createAccessEntry(request -> request.clusterName(cluster).principalArn(principal));
            eks.associateAccessPolicy(request -> request.clusterName(cluster).principalArn(principal)
                    .policyArn(POLICY).accessScope(scope -> scope.type(AccessScopeType.CLUSTER)));
            eks.disassociateAccessPolicy(request -> request.clusterName(cluster).principalArn(principal)
                    .policyArn(POLICY));

            associationId = eks.createPodIdentityAssociation(request -> request.clusterName(cluster)
                    .namespace("default").serviceAccount("app").roleArn(podRole)).association().associationId();
            eks.deletePodIdentityAssociation(request -> request.clusterName(cluster).associationId(associationId));

            eks.tagResource(request -> request.resourceArn(clusterArn).tags(Map.of("stage", "test")));

            assertThrows(ResourceNotFoundException.class, () -> eks.describeCluster(request -> request
                    .name(cluster + "-missing")));
            assertThrows(ResourceNotFoundException.class, () -> eks.deletePodIdentityAssociation(request -> request
                    .clusterName(cluster).associationId(associationId)));

            eks.deleteCluster(request -> request.name(cluster));
        }

        List<JsonNode> records = eksRecords(account, logs);

        JsonNode create = only(records, "CreateCluster");
        assertThat(create.path("eventSource").asString(), equalTo("eks.amazonaws.com"));
        assertThat(create.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(create.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(create.path("eventType").asString(), equalTo("AwsApiCall"));
        assertThat(create.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(create.has("resources"), equalTo(false));
        JsonNode created = create.path("requestParameters");
        assertThat(created.path("name").asString(), equalTo(cluster));
        assertThat(created.path("roleArn").asString(), equalTo(clusterRole));
        assertThat(created.path("clientRequestToken").asString(), equalTo("token-" + suffix));
        assertThat(created.path("tags").path("team").asString(), equalTo("platform"));
        assertThat(created.path("accessConfig").path("bootstrapClusterCreatorAdminPermissions").isBoolean(),
                equalTo(true));
        JsonNode answered = create.path("responseElements").path("cluster");
        assertThat(answered.path("name").asString(), equalTo(cluster));
        assertThat(answered.path("arn").asString(), equalTo(clusterArn));
        assertThat(answered.path("createdAt").isNumber(), equalTo(true));

        JsonNode describe = onlySucceeded(records, "DescribeCluster");
        assertThat(describe.path("readOnly").asBoolean(), equalTo(true));
        assertThat(describe.path("requestParameters").toString(), equalTo("{\"name\":\"" + cluster + "\"}"));
        assertThat(describe.path("responseElements").isNull(), equalTo(true));

        JsonNode policies = only(records, "ListAccessPolicies");
        assertThat(policies.path("readOnly").asBoolean(), equalTo(true));
        assertThat(policies.path("requestParameters").path("maxResults").isString(), equalTo(true));
        assertThat(policies.path("requestParameters").path("maxResults").asString(), equalTo("2"));

        String encodedPrincipal = URLEncoder.encode(principal, StandardCharsets.UTF_8);
        JsonNode associate = only(records, "AssociateAccessPolicy");
        assertThat(associate.path("readOnly").asBoolean(true), equalTo(false));
        assertThat(associate.path("requestParameters").path("name").asString(), equalTo(cluster));
        assertThat(associate.path("requestParameters").path("principalArn").asString(), equalTo(encodedPrincipal));
        assertThat(associate.path("requestParameters").path("policyArn").asString(), equalTo(POLICY));
        assertThat(associate.path("requestParameters").path("accessScope").path("type").asString(),
                equalTo("cluster"));
        assertThat(associate.path("responseElements").path("associatedAccessPolicy").path("policyArn").asString(),
                equalTo(POLICY));
        JsonNode disassociate = only(records, "DisassociateAccessPolicy").path("requestParameters");
        assertThat(disassociate.path("principalArn").asString(), equalTo(encodedPrincipal));
        assertThat(disassociate.path("policyArn").asString(),
                equalTo(URLEncoder.encode(POLICY, StandardCharsets.UTF_8)));
        assertThat(only(records, "CreateAccessEntry").path("requestParameters").path("principalArn").asString(),
                equalTo(principal));

        JsonNode association = only(records, "CreatePodIdentityAssociation");
        assertThat(association.path("requestParameters").path("name").asString(), equalTo(cluster));
        assertThat(association.path("requestParameters").path("serviceAccount").asString(), equalTo("app"));
        assertThat(association.path("responseElements").path("association").path("associationId").asString(),
                equalTo(associationId));
        JsonNode removed = onlySucceeded(records, "DeletePodIdentityAssociation");
        assertThat(removed.path("requestParameters").path("associationId").asString(), equalTo(associationId));
        assertThat(removed.path("responseElements").path("association").path("associationId").asString(),
                equalTo(associationId));

        JsonNode tagged = only(records, "TagResource").path("requestParameters");
        assertThat(tagged.path("resourceArn").asString(),
                equalTo(URLEncoder.encode(clusterArn, StandardCharsets.UTF_8)));
        assertThat(tagged.path("tags").path("stage").asString(), equalTo("test"));

        JsonNode missing = onlyFailed(records, "DescribeCluster");
        assertThat(missing.path("errorCode").asString(), equalTo("ResourceNotFoundException"));
        assertThat(missing.has("errorMessage"), equalTo(false));
        assertThat(missing.path("requestParameters").path("name").asString(), equalTo(cluster + "-missing"));
        assertThat(missing.path("responseElements").isNull(), equalTo(true));

        JsonNode gone = onlyFailed(records, "DeletePodIdentityAssociation");
        assertThat(gone.path("errorCode").asString(), equalTo("ResourceNotFoundException"));
        assertThat(gone.has("errorMessage"), equalTo(false));
        assertThat(gone.path("responseElements").path("message").asString(), containsString(associationId));
        assertThat(gone.path("responseElements").has("__type"), equalTo(false));

        JsonNode delete = only(records, "DeleteCluster");
        assertThat(delete.path("requestParameters").path("name").asString(), equalTo(cluster));
        assertThat(delete.path("responseElements").path("cluster").path("name").asString(), equalTo(cluster));
    }

    @Test
    void aRefusedCallKeepsItsMembersAndAWriteItsMessage() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String logs = "ct-eks-logs-" + suffix;
        startTrail(account, "ct-eks-" + suffix, logs);
        String user = "ct-user-" + suffix;
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);
        String cluster = "ct-eks-" + suffix;

        try (EksClient eks = AwsTestClients.create(EksClient.builder(), credentials.accessKeyId(),
                credentials.secretAccessKey(), REGION, baseUri)) {
            EksException write = assertThrows(EksException.class, () -> eks.deleteCluster(request -> request
                    .name(cluster)));
            assertThat(write.statusCode(), equalTo(403));
            EksException read = assertThrows(EksException.class, () -> eks.describeCluster(request -> request
                    .name(cluster)));
            assertThat(read.statusCode(), equalTo(403));
        }

        List<JsonNode> records = eksRecords(account, logs);
        JsonNode delete = only(records, "DeleteCluster");
        assertThat(delete.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(delete.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(delete.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(delete.has("errorMessage"), equalTo(false));
        assertThat(delete.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(delete.path("requestParameters").path("name").asString(), equalTo(cluster));
        assertThat(delete.path("responseElements").path("message").asString(), containsString("eks:DeleteCluster"));

        JsonNode describe = only(records, "DescribeCluster");
        assertThat(describe.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(describe.has("errorMessage"), equalTo(false));
        assertThat(describe.path("requestParameters").path("name").asString(), equalTo(cluster));
        assertThat(describe.path("responseElements").isNull(), equalTo(true));
    }

    private static String account() {
        return "6616" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private String createRole(String account, String name) {
        given().port(baseUri.getPort()).header("Authorization", auth(account, "iam"))
                .contentType("application/x-www-form-urlencoded").formParam("Action", "CreateRole")
                .formParam("RoleName", name).formParam("AssumeRolePolicyDocument", EMPTY_POLICY_DOCUMENT)
                .post("/").then().statusCode(200);
        cleanup.register(() -> given().port(baseUri.getPort()).header("Authorization", auth(account, "iam"))
                .contentType("application/x-www-form-urlencoded").formParam("Action", "DeleteRole")
                .formParam("RoleName", name).post("/"));
        return "arn:aws:iam::" + account + ":role/" + name;
    }

    private static void deleteCluster(String account, String cluster) {
        given().port(baseUri.getPort()).header("Authorization", auth(account, REGION.id(), "eks"))
                .delete("/clusters/" + cluster);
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

    /** The EKS records of {@code account}, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> eksRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> "eks.amazonaws.com".equals(record.path("eventSource").asString()))
                .toList();
    }

    private static JsonNode only(List<JsonNode> records, String eventName) {
        return single(records, eventName, records.stream()
                .filter(record -> eventName.equals(record.path("eventName").asString())).toList());
    }

    private static JsonNode onlySucceeded(List<JsonNode> records, String eventName) {
        return single(records, eventName, records.stream()
                .filter(record -> eventName.equals(record.path("eventName").asString()) && !record.has("errorCode"))
                .toList());
    }

    private static JsonNode onlyFailed(List<JsonNode> records, String eventName) {
        return single(records, eventName, records.stream()
                .filter(record -> eventName.equals(record.path("eventName").asString()) && record.has("errorCode"))
                .toList());
    }

    private static JsonNode single(List<JsonNode> records, String eventName, List<JsonNode> found) {
        assertThat(eventName + " in " + records, found, hasSize(1));
        return found.getFirst();
    }
}
