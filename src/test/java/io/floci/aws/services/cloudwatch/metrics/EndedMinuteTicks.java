package io.floci.aws.services.cloudwatch.metrics;

import java.time.Instant;

/**
 * Ticks for a test that runs a {@link MinuteMetricsPublisher} instead of waiting for the minute to end. The publisher
 * publishes each ended minute once, so a second test class ticking it within the same minute would publish nothing:
 * every tick from here ends a later minute than the one before it in this JVM.
 */
public final class EndedMinuteTicks {

    private static Instant last = Instant.EPOCH;

    private EndedMinuteTicks() {
    }

    /** A tick that ends at least the current minute, and a later one than any tick returned before. */
    public static synchronized Instant next() {
        Instant tick = Instant.now().plusSeconds(30);
        if (tick.isBefore(last.plusSeconds(60))) {
            tick = last.plusSeconds(60);
        }
        last = tick;
        return tick;
    }
}
