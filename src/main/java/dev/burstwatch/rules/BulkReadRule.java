package dev.burstwatch.rules;

import dev.burstwatch.model.EventType;
import dev.burstwatch.model.LogEvent;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Flags an account that reads a large number of records in a short window.
 * Windows are found per account; the finding is reported against each source IP
 * that contributed reads to that window.
 */
public final class BulkReadRule implements Rule {

    public static final String NAME = "bulk-read";
    private final Thresholds t;

    public BulkReadRule(Thresholds t) {
        this.t = t;
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        List<Finding> findings = new ArrayList<>();
        Events.groupBy(events, e -> e.type() == EventType.RECORD_READ && e.hasUsername(), LogEvent::username)
                .forEach((account, reads) -> SlidingWindow.best(reads, t.bulkReadWindow(), List::size)
                        .filter(w -> w.size() >= t.bulkReadMinCount())
                        .ifPresent(w -> Events.groupBy(w, e -> true, LogEvent::ip).forEach((ip, fromIp) ->
                                findings.add(Events.finding(NAME, ip, fromIp,
                                        "account '%s' read %d records within %s (%d from this source)"
                                                .formatted(account, w.size(), Events.span(w), fromIp.size()))))));
        findings.sort(Comparator.comparing(Finding::source));
        return findings;
    }
}
