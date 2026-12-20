package dev.burstwatch.report;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * The result of analysing one log.
 *
 * @param eventCount  number of events read
 * @param sourceCount number of distinct source IPs in the log
 * @param logStart    time of the first event, empty for an empty log
 * @param logEnd      time of the last event, empty for an empty log
 * @param sources     flagged sources, ranked
 */
public record Analysis(int eventCount, int sourceCount, Optional<Instant> logStart, Optional<Instant> logEnd,
                       List<SourceReport> sources) {
    public Analysis {
        sources = List.copyOf(sources);
    }
}
