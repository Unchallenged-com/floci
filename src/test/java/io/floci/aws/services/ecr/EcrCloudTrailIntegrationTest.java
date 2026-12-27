package io.floci.aws.services.ecr;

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
import software.amazon.awssdk.services.ecr.EcrClient;
import software.amazon.awssdk.services.ecr.model.EcrException;
import software.amazon.awssdk.services.ecr.model.ImageTagMutability;
import software.amazon.awssdk.services.ecr.model.RepositoryNotFoundException;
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
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The ECR calls Floci serves reach a trail's log files as management events, as "All Amazon ECR API
 * actions are logged by CloudTrail" (https://docs.aws.amazon.com/AmazonECR/latest/userguide/logging-using-cloudtrail.html),
 * each call made through the ECR SDK.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class EcrCloudTrailIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String EVENT_SOURCE = "ecr.amazonaws.com";
    private static final String LIFECYCLE_POLICY = "{\"rules\":[{\"rulePriority\":1,\"description\":\"expire old\","
            + "\"selection\":{\"tagStatus\":\"any\",\"countType\":\"imageCountMoreThan\",\"countNumber\":5},"
            + "\"action\":{\"type\":\"expire\"}}]}";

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
    void callsAreRecordedAsManagementEventsWithTheirMembersAndRepositories() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-ecr-logs-" + suffix;
        String repository = "ct-ecr-" + suffix;
        String other = "ct-ecr-other-" + suffix;
        String repositoryArn = "arn:aws:ecr:" + REGION + ":" + account + ":repository/" + repository;
        String otherArn = "arn:aws:ecr:" + REGION + ":" + account + ":repository/" + other;
        startTrail(account, "ct-ecr-" + suffix, bucket);

        try (EcrClient client = client(account, "test")) {
            client.createRepository(r -> r.repositoryName(repository)
                    .imageScanningConfiguration(s -> s.scanOnPush(false))
                    .tags(t -> t.key("owner").value("ct")));
            client.createRepository(r -> r.repositoryName(other));
            client.describeRepositories(r -> r.repositoryNames(repository, other));
            assertThrows(RepositoryNotFoundException.class,
                    () -> client.describeRepositories(r -> r.repositoryNames(repository + "-missing")));
            client.tagResource(r -> r.resourceArn(repositoryArn).tags(t -> t.key("purpose").value("ct")));
            client.putImageTagMutability(r -> r.repositoryName(repository)
                    .imageTagMutability(ImageTagMutability.IMMUTABLE));
            client.putLifecyclePolicy(r -> r.repositoryName(repository).lifecyclePolicyText(LIFECYCLE_POLICY));
            client.getAuthorizationToken(r -> { });
            client.deleteRepository(r -> r.repositoryName(other).force(true));

            List<JsonNode> records = ecrRecords(account, bucket);

            JsonNode created = only(records, "CreateRepository", repository, false);
            assertThat(created.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
            assertThat(created.path("userAgent").asString(), not(emptyOrNullString()));
            assertThat(created.path("eventCategory").asString(), equalTo("Management"));
            assertThat(created.path("managementEvent").asBoolean(), equalTo(true));
            assertThat(created.path("readOnly").asBoolean(), equalTo(false));
            assertThat(created.path("awsRegion").asString(), equalTo(REGION));
            assertThat(created.has("apiVersion"), equalTo(false));
            assertThat(created.path("requestParameters").path("repositoryName").asString(), equalTo(repository));
            assertThat(created.path("requestParameters").path("imageScanningConfiguration").path("scanOnPush")
                    .asBoolean(true), equalTo(false));
            // As records of 2026 write a repository's tags: "key" and "value", lowercase.
            assertThat(created.path("requestParameters").path("tags").get(0).path("key").asString(),
                    equalTo("owner"));
            assertThat(created.path("requestParameters").path("tags").get(0).path("value").asString(),
                    equalTo("ct"));
            JsonNode repo = created.path("responseElements").path("repository");
            assertThat(repo.path("repositoryArn").asString(), equalTo(repositoryArn));
            assertThat(repo.path("registryId").asString(), equalTo(account));
            // As records of 2026 write a repository's creation time: ISO 8601, to the second.
            assertThat(repo.path("createdAt").asString(), matchesPattern("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z"));
            assertResources(created, repositoryArn);

            // "For readOnly APIs, this field is null" (CloudTrail record contents).
            JsonNode described = only(records, "DescribeRepositories", repository, false);
            assertThat(described.path("readOnly").asBoolean(), equalTo(true));
            assertThat(described.path("requestParameters").path("repositoryNames").get(1).asString(), equalTo(other));
            assertThat(described.path("responseElements").isNull(), equalTo(true));
            assertResources(described, repositoryArn, otherArn);

            JsonNode missing = only(records, "DescribeRepositories", repository + "-missing", true);
            assertThat(missing.path("errorCode").asString(), equalTo("RepositoryNotFoundException"));
            assertThat(missing.path("errorMessage").asString(), containsString(repository + "-missing"));
            assertThat(missing.path("responseElements").isNull(), equalTo(true));
            assertResources(missing, repositoryArn + "-missing");

            // A call that answers nothing is recorded with no responseElements.
            JsonNode tagged = only(records, "TagResource", repositoryArn, false);
            assertThat(tagged.path("requestParameters").path("tags").get(0).path("key").asString(),
                    equalTo("purpose"));
            assertThat(tagged.path("responseElements").isNull(), equalTo(true));
            assertResources(tagged, repositoryArn);

            JsonNode mutability = only(records, "PutImageTagMutability", repository, false);
            assertThat(mutability.path("responseElements").path("imageTagMutability").asString(),
                    equalTo("IMMUTABLE"));
            assertResources(mutability, repositoryArn);

            // As records of 2026 write a lifecycle policy call: its members, and no resources.
            JsonNode lifecycle = only(records, "PutLifecyclePolicy", repository, false);
            assertThat(lifecycle.path("requestParameters").path("lifecyclePolicyText").asString(),
                    equalTo(LIFECYCLE_POLICY));
            assertThat(lifecycle.path("responseElements").path("repositoryName").asString(), equalTo(repository));
            assertThat(lifecycle.has("resources"), equalTo(false));

            JsonNode token = only(records, "GetAuthorizationToken", null, false);
            assertThat(token.path("readOnly").asBoolean(), equalTo(true));
            assertThat(token.path("requestParameters").isNull(), equalTo(true));
            assertThat(token.path("responseElements").isNull(), equalTo(true));
            assertThat(token.has("resources"), equalTo(false));

            JsonNode deleted = only(records, "DeleteRepository", other, false);
            assertThat(deleted.path("requestParameters").path("force").asBoolean(), equalTo(true));
            assertThat(deleted.path("responseElements").path("repository").path("repositoryArn").asString(),
                    equalTo(otherArn));
            assertResources(deleted, otherArn);
        }
    }

    @Test
    void aCallIamEnforcementRefusesIsRecordedAsAccessDeniedWithItsRepository() throws IOException {
        String account = account();
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String bucket = "ct-ecr-logs-" + suffix;
        String repository = "ct-ecr-" + suffix;
        startTrail(account, "ct-ecr-" + suffix, bucket);
        String user = "ct-user-" + suffix;
        UserCredentials credentials = EnforcementFixtures.createUser(cleanup, baseUri.getPort(),
                auth(account, "iam"), user);

        EcrException refusal;
        try (EcrClient client = client(credentials.accessKeyId(), credentials.secretAccessKey())) {
            refusal = assertThrows(EcrException.class, () -> client.batchGetImage(r -> r.repositoryName(repository)
                    .imageIds(i -> i.imageTag("latest"))));
        }

        JsonNode refused = only(ecrRecords(account, bucket), "BatchGetImage", null, true);
        assertThat(refused.path("errorCode").asString(), equalTo("AccessDenied"));
        assertThat(refused.path("sourceIPAddress").asString(), equalTo("127.0.0.1"));
        assertThat(refused.path("userAgent").asString(), not(emptyOrNullString()));
        assertThat(refused.path("errorMessage").asString(), containsString("ecr:BatchGetImage"));
        assertThat(refusal.awsErrorDetails().errorMessage(), containsString("ecr:BatchGetImage"));
        assertThat(refused.path("userIdentity").path("userName").asString(), equalTo(user));
        assertThat(refused.path("readOnly").asBoolean(), equalTo(true));
        // As a 2026 record of a refused BatchGetImage: no members and no answer, but the repository it names.
        assertThat(refused.path("requestParameters").isNull(), equalTo(true));
        assertThat(refused.path("responseElements").isNull(), equalTo(true));
        assertResources(refused, "arn:aws:ecr:" + REGION + ":" + account + ":repository/" + repository);
    }

    /** {@code record}'s resources: the repositories it names, by ARN and account, in order, with no type. */
    private static void assertResources(JsonNode record, String... arns) {
        JsonNode resources = record.path("resources");
        assertThat(record.toString(), resources.size(), equalTo(arns.length));
        for (int i = 0; i < arns.length; i++) {
            assertThat(resources.get(i).path("ARN").asString(), equalTo(arns[i]));
            assertThat(resources.get(i).path("accountId").asString(), equalTo(arns[i].split(":")[4]));
            assertThat(resources.get(i).has("type"), equalTo(false));
        }
    }

    /** An account of its own, so that this test reads only its own records. */
    private static String account() {
        return "6614" + String.format("%08d", (int) (Math.random() * 100_000_000));
    }

    private static EcrClient client(String accessKeyId, String secretAccessKey) {
        return AwsTestClients.create(EcrClient.builder(), accessKeyId, secretAccessKey, Region.US_EAST_1, baseUri);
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

    /** The ECR records of {@code account}, read from the log files delivered to {@code bucket}. */
    private List<JsonNode> ecrRecords(String account, String bucket) throws IOException {
        writer.flushNow();
        return CloudTrailLogFiles.records(bucket, auth(account, "s3")).stream()
                .filter(record -> EVENT_SOURCE.equals(record.path("eventSource").asString()))
                .toList();
    }

    /**
     * The one record of {@code eventName} whose request names {@code subject} (its repository, its first
     * repository or its resource's ARN; any, when null), failed or not.
     */
    private static JsonNode only(List<JsonNode> records, String eventName, String subject, boolean failed) {
        List<JsonNode> found = records.stream()
                .filter(record -> eventName.equals(record.path("eventName").asString()))
                .filter(record -> record.has("errorCode") == failed)
                .filter(record -> subject == null || subject.equals(subjectOf(record.path("requestParameters"))))
                .toList();
        assertThat(eventName + " " + subject + " in " + records, found, hasSize(1));
        return found.getFirst();
    }

    private static String subjectOf(JsonNode request) {
        if (request.has("repositoryName")) {
            return request.path("repositoryName").asString();
        }
        if (request.has("repositoryNames")) {
            return request.path("repositoryNames").get(0).asString();
        }
        return request.path("resourceArn").asString(null);
    }
}
