package io.floci.aws.services.iam;

import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.services.iam.model.IamRole;
import io.floci.aws.services.iam.model.RoleLastUsed;
import io.floci.aws.testing.ManualClock;
import io.floci.core.storage.InMemoryStorage;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * How a role's last use is kept: to the second, as {@code RoleLastUsed}'s example gives it, and reported only for "the
 * trailing 400 days".
 */
class RoleLastUsedStateTest {

    private static final Instant START = Instant.parse("2026-12-07T10:00:00.250Z");
    private static final String SESSION_KEY = "ASIAROLELASTUSED0001";
    private static final String TRUST = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\","
            + "\"Principal\":{\"AWS\":\"arn:aws:iam::000000000000:root\"},\"Action\":\"sts:AssumeRole\"}]}";

    private final ManualClock clock = new ManualClock(START);
    private final IamService iam = new IamService(new InMemoryStorage<>(), new InMemoryStorage<>(),
            new InMemoryStorage<>(), new InMemoryStorage<>(), new InMemoryStorage<>(), new InMemoryStorage<>(),
            new InMemoryStorage<>(), new RegionResolver("us-east-1", "000000000000"), false, clock);

    @Test
    void aUseIsKeptToTheSecond() {
        IamRole role = usedRole();

        assertEquals(Optional.of(new RoleLastUsed(Instant.parse("2026-12-07T10:00:00Z"), "eu-west-1")),
                iam.findRoleLastUsed(role));
    }

    @Test
    void aLaterUseInAnotherRegionReplacesTheRecordedOne() {
        IamRole role = usedRole();
        clock.advance(Duration.ofSeconds(1));
        iam.recordAccessKeyUse(SESSION_KEY, "us-west-2", () -> "sqs");

        assertEquals(Optional.of(new RoleLastUsed(Instant.parse("2026-12-07T10:00:01Z"), "us-west-2")),
                iam.findRoleLastUsed(role));
    }

    @Test
    void aUseIsReportedForTheTrailing400DaysOnly() {
        IamRole role = usedRole();
        clock.advance(Duration.ofDays(400).minusMillis(250));

        assertEquals(Instant.parse("2026-12-07T10:00:00Z"),
                iam.findRoleLastUsed(role).map(RoleLastUsed::lastUsedDate).orElse(null));

        clock.advance(Duration.ofSeconds(1));

        assertEquals(Optional.empty(), iam.findRoleLastUsed(role));
    }

    private IamRole usedRole() {
        IamRole role = iam.createRole("worker", "/", TRUST, null, 3600, Map.of());
        iam.registerSession(SESSION_KEY, "secret", "token", role.getArn(), START.plus(Duration.ofDays(500)), null);
        iam.recordAccessKeyUse(SESSION_KEY, "eu-west-1", () -> "sts");
        return role;
    }
}
