package io.floci.aws.services.ecr.registry;

import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.common.RequestContext;
import io.floci.aws.services.ecr.model.RegistryTokenCreator;
import io.floci.aws.services.ecr.model.RegistryTokenKeys;
import io.floci.aws.services.ecr.registry.EcrRegistryTokens.RegistryCaller;
import io.floci.aws.services.iam.IamService;
import io.floci.aws.services.iam.TokenCreator;
import io.floci.aws.services.iam.model.SessionCredential;
import io.floci.aws.testing.ParallelLocks;
import io.floci.core.storage.PersistentStorage;
import io.floci.core.storage.StorageBackend;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.ResourceAccessMode;
import org.junit.jupiter.api.parallel.ResourceLock;
import tools.jackson.core.type.TypeReference;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * A registry token outlives a restart, as a token AWS issued is valid for its 12 hours whatever happens to the
 * service: the keys it is signed with are stored through the ECR store, so a second {@link EcrRegistryTokens} over the
 * same files, as a restarted Floci builds it, takes the token the first issued, and the credential Floci's own pulls
 * present stays the same. Under IAM enforcement, the caller a token was issued to is kept as well, so its uses are
 * still decided on that caller's policies.
 */
@ResourceLock(value = ParallelLocks.PORTS, mode = ResourceAccessMode.READ)
class EcrRegistryTokensPersistenceTest {

    private static final String ACCOUNT = "000000000000";
    private static final String REGION = "us-east-1";
    private static final String ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE";

    @Test
    void aTokenIssuedBeforeARestartIsTakenAfterIt(@TempDir Path directory) {
        String token = tokens(directory).issue("http://" + ACCOUNT + ".dkr.ecr." + REGION + ".localhost:4566")
                .getAuthorizationToken();

        EcrRegistryTokens restarted = tokens(directory);

        RegistryCaller caller = assertInstanceOf(EcrRegistryTokens.Valid.class,
                restarted.check("Basic " + token, REGION)).caller();
        assertEquals(ACCESS_KEY_ID, caller.accessKeyId());
        assertEquals(ACCOUNT, caller.accountId());
        assertEquals(REGION, caller.region());
    }

    @Test
    void flocisOwnCredentialIsTheSameAfterARestart(@TempDir Path directory) {
        String before = tokens(directory).flociPassword();

        EcrRegistryTokens restarted = tokens(directory);

        assertEquals(before, restarted.flociPassword());
        String header = "Basic " + Base64.getEncoder().encodeToString(("AWS:" + before)
                .getBytes(StandardCharsets.UTF_8));
        assertEquals(RegistryCaller.FLOCI, assertInstanceOf(EcrRegistryTokens.Valid.class,
                restarted.check(header, REGION)).caller());
    }

    @Test
    void theCallerATokenWasIssuedToIsKeptAcrossARestart(@TempDir Path directory) {
        SessionCredential session = new SessionCredential();
        session.setAccessKeyId("ASIAIOSFODNN7EXAMPLE");
        session.setRoleArn("arn:aws:iam::" + ACCOUNT + ":role/puller");
        IamService.CallerArns caller = new IamService.CallerArns(
                "arn:aws:sts::" + ACCOUNT + ":assumed-role/puller/session", "arn:aws:iam::" + ACCOUNT + ":role/puller",
                "AssumedRole", "AROAEXAMPLE:session", null, false, Map.of("team", "build"),
                new IamService.CallerArns.SessionMfa(true, 30), null, Instant.parse("2026-12-16T00:00:00Z"));
        Instant expiresAt = Instant.parse("2026-12-16T12:00:00Z");
        creators(directory).put("token-1", new RegistryTokenCreator("token-1",
                new TokenCreator(caller, ACCOUNT, session), expiresAt));

        RegistryTokenCreator restarted = creators(directory).get("token-1").orElseThrow();

        assertEquals(expiresAt, restarted.getExpiresAt());
        assertEquals(caller, restarted.creator().caller());
        assertEquals(ACCOUNT, restarted.creator().accountId());
        assertEquals("arn:aws:iam::" + ACCOUNT + ":role/puller", restarted.creator().session().getRoleArn());
    }

    private static StorageBackend<String, RegistryTokenCreator> creators(Path directory) {
        PersistentStorage<String, RegistryTokenCreator> store = new PersistentStorage<>(
                directory.resolve("registry-token-creators.json"),
                new TypeReference<Map<String, RegistryTokenCreator>>() {
                });
        store.load();
        return store;
    }

    private static EcrRegistryTokens tokens(Path directory) {
        RequestContext request = new RequestContext();
        request.setAccessKeyId(ACCESS_KEY_ID);
        return new EcrRegistryTokens(request, new RegionResolver(REGION, ACCOUNT), keys(directory));
    }

    private static StorageBackend<String, RegistryTokenKeys> keys(Path directory) {
        PersistentStorage<String, RegistryTokenKeys> store = new PersistentStorage<>(
                directory.resolve("registry-token-keys.json"), new TypeReference<Map<String, RegistryTokenKeys>>() {
                });
        store.load();
        return store;
    }
}
