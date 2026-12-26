package io.floci.aws.services.iam;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.MutableClock;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.RestAssured;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.auth.credentials.AwsSessionCredentials;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.iam.IamClient;
import software.amazon.awssdk.services.iam.model.AccessKey;
import software.amazon.awssdk.services.iam.model.EntityDetails;
import software.amazon.awssdk.services.iam.model.GetServiceLastAccessedDetailsResponse;
import software.amazon.awssdk.services.iam.model.ServiceLastAccessed;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sts.StsClient;
import software.amazon.awssdk.services.sts.model.Credentials;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The Access Advisor reports answer each service's most recent attempt from what the entities made: "The service last
 * accessed data includes all attempts to access an AWS API, not just the successful attempts", in the IAM User Guide's
 * "Things to know about last accessed information", with the entity that made it and the number of entities that
 * attempted the service, as GetServiceLastAccessedDetails and its with-entities variant document them.
 *
 * <p>Each test runs in an account of its own, signed for by its 12-digit account-root key.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class ServiceLastAccessedHistoryIntegrationTest {

    private static final String SQS_AND_S3 = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\","
            + "\"Action\":[\"sqs:ListQueues\",\"s3:ListAllMyBuckets\"],\"Resource\":\"*\"}]}";
    private static final String SEND_ONLY = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\","
            + "\"Action\":\"sqs:SendMessage\",\"Resource\":\"*\"}]}";

    @Inject
    MutableClock clock;

    @Test
    void aUsersAttemptIsItsServicesLastAccess() {
        String account = account();
        try (IamClient admin = admin(account)) {
            String user = name("user");
            admin.createUser(r -> r.userName(user));
            admin.putUserPolicy(r -> r.userName(user).policyName("calls").policyDocument(SQS_AND_S3));
            AccessKey key = admin.createAccessKey(r -> r.userName(user)).accessKey();
            Instant before = clock.instant().truncatedTo(ChronoUnit.SECONDS);
            listQueues(key, Region.EU_WEST_1);
            Instant after = clock.instant();

            GetServiceLastAccessedDetailsResponse report = report(admin, userArn(account, user));

            ServiceLastAccessed sqs = service(report, "sqs");
            assertBetween(before, sqs.lastAuthenticated(), after);
            assertEquals(userArn(account, user), sqs.lastAuthenticatedEntity());
            assertEquals("eu-west-1", sqs.lastAuthenticatedRegion());
            assertEquals(1, sqs.totalAuthenticatedEntities());
            ServiceLastAccessed s3 = service(report, "s3");
            assertNull(s3.lastAuthenticated());
            assertNull(s3.lastAuthenticatedEntity());
            assertNull(s3.totalAuthenticatedEntities());
        }
    }

    @Test
    void anAttemptThePoliciesRefuseIsStillReported() {
        String account = account();
        try (IamClient admin = admin(account)) {
            String user = name("refused");
            admin.createUser(r -> r.userName(user));
            admin.putUserPolicy(r -> r.userName(user).policyName("send").policyDocument(SEND_ONLY));
            AccessKey key = admin.createAccessKey(r -> r.userName(user)).accessKey();
            try (SqsClient sqs = AwsTestClients.create(SqsClient.builder(), key.accessKeyId(), key.secretAccessKey(),
                    Region.US_WEST_2)) {
                assertThrows(AwsServiceException.class, sqs::listQueues);
            }

            ServiceLastAccessed sqs = service(report(admin, userArn(account, user)), "sqs");
            assertNotNull(sqs.lastAuthenticated());
            assertEquals("us-west-2", sqs.lastAuthenticatedRegion());
        }
    }

    @Test
    void aRoleSessionsAttemptIsTheRolesAccess() {
        String account = account();
        try (IamClient admin = admin(account)) {
            String role = role(admin, account, SQS_AND_S3);
            Credentials session = assume(account, role);
            try (SqsClient sqs = AwsTestClients.create(SqsClient.builder(), AwsSessionCredentials.create(
                    session.accessKeyId(), session.secretAccessKey(), session.sessionToken()), Region.EU_WEST_1,
                    URI.create("http://localhost:" + RestAssured.port))) {
                sqs.listQueues();
            }

            ServiceLastAccessed sqs = service(report(admin, roleArn(account, role)), "sqs");
            assertNotNull(sqs.lastAuthenticated());
            assertEquals(roleArn(account, role), sqs.lastAuthenticatedEntity());
            assertEquals(1, sqs.totalAuthenticatedEntities());
        }
    }

    @Test
    void aGroupsReportNamesTheMemberWhoAttemptedLastAndCountsEveryOne() {
        String account = account();
        try (IamClient admin = admin(account)) {
            String group = name("group");
            admin.createGroup(r -> r.groupName(group));
            admin.putGroupPolicy(r -> r.groupName(group).policyName("calls").policyDocument(SQS_AND_S3));
            String first = name("first");
            String second = name("second");
            String idle = name("idle");
            List<AccessKey> keys = List.of(member(admin, group, first), member(admin, group, second));
            member(admin, group, idle);
            listQueues(keys.get(0), Region.EU_WEST_1);
            clock.advance(Duration.ofSeconds(2));
            listQueues(keys.get(1), Region.US_WEST_2);

            String groupArn = "arn:aws:iam::" + account + ":group/" + group;
            String jobId = admin.generateServiceLastAccessedDetails(r -> r.arn(groupArn)).jobId();
            ServiceLastAccessed sqs = service(admin.getServiceLastAccessedDetails(r -> r.jobId(jobId)), "sqs");
            assertEquals(userArn(account, second), sqs.lastAuthenticatedEntity());
            assertEquals("us-west-2", sqs.lastAuthenticatedRegion());
            assertEquals(2, sqs.totalAuthenticatedEntities());

            List<EntityDetails> entities = admin.getServiceLastAccessedDetailsWithEntities(
                    r -> r.jobId(jobId).serviceNamespace("sqs")).entityDetailsList();
            assertEquals(List.of(second, first, idle), entities.stream().map(e -> e.entityInfo().name()).toList());
            assertTrue(entities.get(0).lastAuthenticated().isAfter(entities.get(1).lastAuthenticated()));
            assertNull(entities.get(2).lastAuthenticated());
        }
    }

    @Test
    void aPolicysReportNamesTheEntityThatAttemptedThroughIt() {
        String account = account();
        try (IamClient admin = admin(account)) {
            String policyArn = admin.createPolicy(r -> r.policyName(name("policy")).policyDocument(SQS_AND_S3))
                    .policy().arn();
            String user = name("holder");
            admin.createUser(r -> r.userName(user));
            admin.attachUserPolicy(r -> r.userName(user).policyArn(policyArn));
            String role = role(admin, account, null);
            admin.attachRolePolicy(r -> r.roleName(role).policyArn(policyArn));
            Credentials session = assume(account, role);
            try (SqsClient sqs = AwsTestClients.create(SqsClient.builder(), AwsSessionCredentials.create(
                    session.accessKeyId(), session.secretAccessKey(), session.sessionToken()), Region.EU_WEST_1,
                    URI.create("http://localhost:" + RestAssured.port))) {
                sqs.listQueues();
            }

            String jobId = admin.generateServiceLastAccessedDetails(r -> r.arn(policyArn)).jobId();
            ServiceLastAccessed sqs = service(admin.getServiceLastAccessedDetails(r -> r.jobId(jobId)), "sqs");
            assertEquals(roleArn(account, role), sqs.lastAuthenticatedEntity());
            assertEquals(1, sqs.totalAuthenticatedEntities());
            List<EntityDetails> entities = admin.getServiceLastAccessedDetailsWithEntities(
                    r -> r.jobId(jobId).serviceNamespace("sqs")).entityDetailsList();
            assertEquals(List.of(role, user), entities.stream().map(e -> e.entityInfo().name()).toList());
            assertNotNull(entities.get(0).lastAuthenticated());
            assertNull(entities.get(1).lastAuthenticated());
        }
    }

    @Test
    void aReportKeepsTheAttemptsOfWhenItWasGenerated() {
        String account = account();
        try (IamClient admin = admin(account)) {
            String user = name("later");
            admin.createUser(r -> r.userName(user));
            admin.putUserPolicy(r -> r.userName(user).policyName("calls").policyDocument(SQS_AND_S3));
            AccessKey key = admin.createAccessKey(r -> r.userName(user)).accessKey();
            String jobId = admin.generateServiceLastAccessedDetails(r -> r.arn(userArn(account, user))).jobId();
            listQueues(key, Region.EU_WEST_1);

            assertNull(service(admin.getServiceLastAccessedDetails(r -> r.jobId(jobId)), "sqs").lastAuthenticated());
            assertNotNull(service(report(admin, userArn(account, user)), "sqs").lastAuthenticated());
        }
    }

    private static AccessKey member(IamClient admin, String group, String user) {
        admin.createUser(r -> r.userName(user));
        admin.addUserToGroup(r -> r.groupName(group).userName(user));
        return admin.createAccessKey(r -> r.userName(user)).accessKey();
    }

    private static void listQueues(AccessKey key, Region region) {
        try (SqsClient sqs = AwsTestClients.create(SqsClient.builder(), key.accessKeyId(), key.secretAccessKey(),
                region)) {
            sqs.listQueues();
        }
    }

    private static GetServiceLastAccessedDetailsResponse report(IamClient admin, String arn) {
        String jobId = admin.generateServiceLastAccessedDetails(r -> r.arn(arn)).jobId();
        return admin.getServiceLastAccessedDetails(r -> r.jobId(jobId));
    }

    private static ServiceLastAccessed service(GetServiceLastAccessedDetailsResponse report, String namespace) {
        return report.servicesLastAccessed().stream().filter(s -> s.serviceNamespace().equals(namespace)).findFirst()
                .orElseThrow(() -> new AssertionError(namespace + " not in " + report.servicesLastAccessed()));
    }

    private static String role(IamClient admin, String account, String policy) {
        String role = name("role");
        admin.createRole(r -> r.roleName(role).assumeRolePolicyDocument("{\"Version\":\"2012-10-17\","
                + "\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::" + account
                + ":root\"},\"Action\":\"sts:AssumeRole\"}]}"));
        if (policy != null) {
            admin.putRolePolicy(r -> r.roleName(role).policyName("calls").policyDocument(policy));
        }
        return role;
    }

    private static Credentials assume(String account, String role) {
        try (StsClient sts = AwsTestClients.create(StsClient.builder(), account, Region.US_EAST_1)) {
            return sts.assumeRole(r -> r.roleArn(roleArn(account, role)).roleSessionName("access")).credentials();
        }
    }

    private static String userArn(String account, String user) {
        return "arn:aws:iam::" + account + ":user/" + user;
    }

    private static String roleArn(String account, String role) {
        return "arn:aws:iam::" + account + ":role/" + role;
    }

    private static String name(String prefix) {
        return prefix + "-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private static void assertBetween(Instant before, Instant actual, Instant after) {
        assertNotNull(actual);
        assertTrue(!actual.isBefore(before) && !actual.isAfter(after),
                actual + " is not between " + before + " and " + after);
    }

    private static IamClient admin(String account) {
        return AwsTestClients.create(IamClient.builder(), account, Region.US_EAST_1);
    }

    private static String account() {
        return String.valueOf(ThreadLocalRandom.current().nextLong(200_000_000_000L, 999_999_999_999L));
    }
}
