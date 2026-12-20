package dev.burstwatch.report;

import dev.burstwatch.rules.Finding;

import java.time.Instant;
import java.util.Comparator;
import java.util.List;

/**
 * Everything flagged for one source.
 *
 * @param source        source IP
 * @param findings      findings for this source, ordered by first seen then rule name
 * @param firstSeen     earliest evidence across all findings
 * @param lastSeen      latest evidence across all findings
 * @param evidenceCount sum of evidence counts (an event can count towards several rules)
 */
public record SourceReport(String source, List<Finding> findings, Instant firstSeen, Instant lastSeen,
                           int evidenceCount) {

    /** Most distinct rules first, then most evidence, then source for a stable order. */
    public static final Comparator<SourceReport> RANKING =
            Comparator.comparingInt(SourceReport::distinctRules).reversed()
                    .thenComparing(Comparator.comparingInt(SourceReport::evidenceCount).reversed())
                    .thenComparing(SourceReport::source);

    public SourceReport {
        findings = List.copyOf(findings);
    }

    static SourceReport of(String source, List<Finding> findings) {
        List<Finding> ordered = findings.stream()
                .sorted(Comparator.comparing(Finding::firstSeen).thenComparing(Finding::rule))
                .toList();
        Instant first = ordered.stream().map(Finding::firstSeen).min(Comparator.naturalOrder()).orElseThrow();
        Instant last = ordered.stream().map(Finding::lastSeen).max(Comparator.naturalOrder()).orElseThrow();
        int evidence = ordered.stream().mapToInt(Finding::evidenceCount).sum();
        return new SourceReport(source, ordered, first, last, evidence);
    }

    public int distinctRules() {
        return (int) findings.stream().map(Finding::rule).distinct().count();
    }

    public List<String> rules() {
        return findings.stream().map(Finding::rule).distinct().toList();
    }
}
