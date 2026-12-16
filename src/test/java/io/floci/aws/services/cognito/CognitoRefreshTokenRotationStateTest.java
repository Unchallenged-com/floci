package io.floci.aws.services.cognito;

import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.services.acm.AcmService;
import io.floci.aws.services.cognito.model.RefreshTokenRotation;
import io.floci.aws.services.cognito.model.UserPool;
import io.floci.aws.testing.ParallelLocks;
import io.floci.core.storage.InMemoryStorage;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceAccessMode;
import org.junit.jupiter.api.parallel.ResourceLock;

import java.time.Clock;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * Where each session's rotated refresh tokens stand is kept only while it can still matter: the entries
 * of a pool go with it, a session's with its revocation, after which none of its tokens refreshes, and
 * those of sessions that can no longer refresh, expired or of a deleted client, with the next rotation.
 */
@ResourceLock(value = ParallelLocks.PORTS, mode = ResourceAccessMode.READ)
class CognitoRefreshTokenRotationStateTest {

    private static final String PASSWORD = "Rotation-Passw0rd!";

    private InMemoryStorage<String, RefreshTokenRotation> rotations;
    private CognitoService service;

    @BeforeEach
    void setUp() {
        rotations = new InMemoryStorage<>();
        AcmService acmService = mock(AcmService.class);
        CognitoCertificateStubs.everyCertificateIsIssued(acmService);
        service = new CognitoService(new InMemoryStorage<>(), new InMemoryStorage<>(), new InMemoryStorage<>(),
                new InMemoryStorage<>(), new InMemoryStorage<>(), new InMemoryStorage<>(), new InMemoryStorage<>(),
                new InMemoryStorage<>(), new InMemoryStorage<>(), rotations, "http://localhost:4566", null,
                new RegionResolver("us-east-1", "000000000000"), null, acmService, null, null, null,
                Clock.systemUTC(), false, null);
    }

    @Test
    void deletingAPoolRemovesTheRotationStateOfItsSessionsOnly() {
        String deletedClient = rotatingClient(pool("deleted"));
        String keptClient = rotatingClient(pool("kept"));
        refresh(deletedClient, signIn(deletedClient));
        refresh(keptClient, signIn(keptClient));
        assertEquals(2, rotations.keys().size());

        service.deleteUserPool(service.describeUserPoolClient(deletedClient).getUserPoolId());

        assertEquals(1, rotations.keys().size());
        String keptPool = service.describeUserPoolClient(keptClient).getUserPoolId();
        assertTrue(rotations.keys().iterator().next().startsWith(keptPool + ":"));
    }

    @Test
    void revokingASessionRemovesItsRotationState() {
        String clientId = rotatingClient(pool("revoked"));
        String rotated = refresh(clientId, signIn(clientId));
        assertEquals(1, rotations.keys().size());

        service.revokeToken(clientId, rotated, null);

        assertEquals(0, rotations.keys().size());
    }

    @Test
    void aRotationRemovesTheStateOfExpiredSessions() throws InterruptedException {
        String poolId = pool("expiring");
        String expiring = rotatingClient(poolId, 2);
        String kept = rotatingClient(poolId);
        refresh(expiring, signIn(expiring));
        refresh(kept, signIn(kept));
        assertEquals(2, rotations.keys().size());

        Thread.sleep(2_100);
        String current = refresh(kept, signIn(kept));

        assertEquals(2, rotations.keys().size(), "the expired session's state is gone, the live ones stay");
        assertNotNull(refresh(kept, current));
    }

    @Test
    void aRotationRemovesTheStateOfSessionsOfADeletedClient() {
        String poolId = pool("clients");
        String deleted = rotatingClient(poolId);
        String kept = rotatingClient(poolId);
        refresh(deleted, signIn(deleted));
        refresh(kept, signIn(kept));
        assertEquals(2, rotations.keys().size());

        service.deleteUserPoolClient(poolId, deleted);
        refresh(kept, signIn(kept));

        assertEquals(2, rotations.keys().size(), "the deleted client's session's state is gone");
    }

    private String pool(String name) {
        UserPool pool = service.createUserPool(Map.of("PoolName", name), "us-east-1");
        service.adminCreateUser(pool.getId(), "alice", Map.of(), "TempPass1!");
        service.adminSetUserPassword(pool.getId(), "alice", PASSWORD, true);
        return pool.getId();
    }

    private String rotatingClient(String poolId) {
        return rotatingClient(poolId, null);
    }

    /** With refresh tokens valid {@code refreshSeconds} seconds, or the default 30 days when null. */
    private String rotatingClient(String poolId, Integer refreshSeconds) {
        return service.createUserPoolClient(poolId, "rotating", false, false, List.of(), List.of(), null,
                List.of(), null, List.of("ALLOW_USER_PASSWORD_AUTH"), null, null, List.of(), null, List.of(),
                refreshSeconds, null, refreshSeconds == null ? null : Map.of("RefreshToken", "seconds"), List.of(),
                Map.of("Feature", "ENABLED"), null).getClientId();
    }

    private String signIn(String clientId) {
        Map<?, ?> result = (Map<?, ?>) service.initiateAuth(clientId, "USER_PASSWORD_AUTH",
                Map.of("USERNAME", "alice", "PASSWORD", PASSWORD)).get("AuthenticationResult");
        return (String) result.get("RefreshToken");
    }

    private String refresh(String clientId, String refreshToken) {
        Map<?, ?> result = (Map<?, ?>) service.getTokensFromRefreshToken(clientId, refreshToken)
                .get("AuthenticationResult");
        return (String) result.get("RefreshToken");
    }
}
