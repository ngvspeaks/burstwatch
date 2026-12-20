package dev.burstwatch.rules;

import java.time.Instant;
import java.util.Objects;

/**
 * One rule match.
 *
 * @param rule          name of the rule that fired
 * @param source        source IP the evidence came from
 * @param firstSeen     time of the first event counted as evidence
 * @param lastSeen      time of the last event counted as evidence
 * @param evidenceCount number of log events counted as evidence
 * @param reason        plain-English explanation
 */
public record Finding(String rule, String source, Instant firstSeen, Instant lastSeen,
                      int evidenceCount, String reason) {
    public Finding {
        Objects.requireNonNull(rule, "rule");
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(firstSeen, "firstSeen");
        Objects.requireNonNull(lastSeen, "lastSeen");
        Objects.requireNonNull(reason, "reason");
    }
}
