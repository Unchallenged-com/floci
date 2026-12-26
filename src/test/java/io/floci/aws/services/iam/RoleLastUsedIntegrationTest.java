package io.floci.aws.services.iam;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.IamEnforcementProfile;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.RestAssured;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.auth.credentials.AwsSessionCredentials;
import software.amazon.awssdk.awscore.client.builder.AwsClientBuilder;
import software.amazon.awssdk.awscore.client.builder.AwsSyncClientBuilder;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.iam.IamClient;
import software.amazon.awssdk.services.iam.model.EntityType;
import software.amazon.awssdk.services.iam.model.RoleDetail;
import software.amazon.awssdk.services.iam.model.RoleLastUsed;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sts.StsClient;
import software.amazon.awssdk.services.sts.model.Credentials;

import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A request signed with a role session's credentials is the role's last use, which GetRole and
 * GetAccountAuthorizationDetails answer as {@code RoleLastUsed}: "The date of the role last activity includes the last
 * attempt to access any service in AWS", in the IAM User Guide's "Viewing role access", and "If {@code RoleLastUsed}
 * is present but does not contain a value, then the role has not been used within the tracking period".
 *
 * <p>Each test runs in an account of its own, signed for by its 12-digit account-root key.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class RoleLastUsedIntegrationTest {

    @Inject
    Clock clock;

    @Test
    void aRoleNeverUsedCarriesAnEmptyRoleLastUsed() {
        String account = account();
        try (IamClient admin = admin(account)) {
            String role = role(admin, account);

            RoleLastUsed unused = admin.getRole(r -> r.roleName(role)).role().roleLastUsed();

            assertNotNull(unused);
            assertNull(unused.lastUsedDate());
            assertNull(unused.region());
        }
    }

    @Test
    void assumingTheRoleIsNoUseOfIt() {
        String account = account();
        try (IamClient admin = admin(account)) {
            String role = role(admin, account);
            assume(account, role);

            assertNull(admin.getRole(r -> r.roleName(role)).role().roleLastUsed().lastUsedDate());
        }
    }

    @Test
    void aRequestSignedWithTheRolesSessionIsItsLastUse() {
        String account = account();
        try (IamClient admin = admin(account)) {
            String role = role(admin, account);
            Credentials session = assume(account, role);
            Instant before = clock.instant().truncatedTo(ChronoUnit.SECONDS);
            try (StsClient sts = sessionClient(StsClient.builder(), session, Region.EU_WEST_1)) {
                sts.getCallerIdentity();
            }
            Instant after = clock.instant();

            RoleLastUsed used = admin.getRole(r -> r.roleName(role)).role().roleLastUsed();
            assertBetween(before, used.lastUsedDate(), after);
            assertEquals("eu-west-1", used.region());

            RoleDetail detail = admin.getAccountAuthorizationDetails(r -> r.filter(EntityType.ROLE))
                    .roleDetailList().stream().filter(d -> d.roleName().equals(role)).findFirst().orElseThrow();
            assertEquals(used, detail.roleLastUsed());
        }
    }

    @Test
    void aCallTheRolesPoliciesRefuseIsStillAUse() {
        String account = account();
        try (IamClient admin = admin(account)) {
            String role = role(admin, account);
            Credentials session = assume(account, role);
            try (SqsClient sqs = sessionClient(SqsClient.builder(), session, Region.US_WEST_2)) {
                AwsServiceException refused = assertThrows(AwsServiceException.class, sqs::listQueues);
                assertTrue(refused.awsErrorDetails().errorCode().contains("AccessDenied"),
                        refused.awsErrorDetails().errorCode());
            }

            RoleLastUsed used = admin.getRole(r -> r.roleName(role)).role().roleLastUsed();
            assertNotNull(used.lastUsedDate());
            assertEquals("us-west-2", used.region());
        }
    }

    @Test
    void aUseInARegionIamDoesNotTrackIsNotRecorded() {
        String account = account();
        try (IamClient admin = admin(account)) {
            String role = role(admin, account);
            Credentials session = assume(account, role);
            try (StsClient sts = sessionClient(StsClient.builder(), session, Region.of("mx-central-1"))) {
                sts.getCallerIdentity();
            }

            assertNull(admin.getRole(r -> r.roleName(role)).role().roleLastUsed().lastUsedDate());
        }
    }

    @Test
    void aRoleCreatedAgainUnderTheNameOfAUsedOneIsUnused() {
        String account = account();
        try (IamClient admin = admin(account)) {
            String role = role(admin, account);
            Credentials session = assume(account, role);
            try (StsClient sts = sessionClient(StsClient.builder(), session, Region.EU_WEST_1)) {
                sts.getCallerIdentity();
            }
            admin.deleteRole(r -> r.roleName(role));
            admin.createRole(r -> r.roleName(role).assumeRolePolicyDocument(trust(account)));

            assertNull(admin.getRole(r -> r.roleName(role)).role().roleLastUsed().lastUsedDate());
        }
    }

    private static String role(IamClient admin, String account) {
        String role = "last-used-" + UUID.randomUUID().toString().substring(0, 8);
        admin.createRole(r -> r.roleName(role).assumeRolePolicyDocument(trust(account)));
        return role;
    }

    private static String trust(String account) {
        return "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":"
                + "\"arn:aws:iam::" + account + ":root\"},\"Action\":\"sts:AssumeRole\"}]}";
    }

    private static Credentials assume(String account, String role) {
        try (StsClient sts = AwsTestClients.create(StsClient.builder(), account, Region.US_EAST_1)) {
            return sts.assumeRole(r -> r.roleArn("arn:aws:iam::" + account + ":role/" + role)
                    .roleSessionName("last-used")).credentials();
        }
    }

    private static <B extends AwsClientBuilder<B, C> & AwsSyncClientBuilder<B, C>, C> C sessionClient(
            B builder, Credentials session, Region region) {
        return AwsTestClients.create(builder, AwsSessionCredentials.create(session.accessKeyId(),
                session.secretAccessKey(), session.sessionToken()), region,
                URI.create("http://localhost:" + RestAssured.port));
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
