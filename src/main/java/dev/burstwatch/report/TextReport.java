package dev.burstwatch.report;

import dev.burstwatch.rules.Finding;

import java.io.PrintStream;

/** Plain-text ranked summary. Prints only what was found in the log. */
public final class TextReport {

    public void print(Analysis a, PrintStream out) {
        out.printf("burstwatch: %d events from %d sources", a.eventCount(), a.sourceCount());
        if (a.logStart().isPresent()) {
            out.printf(", %s to %s", a.logStart().get(), a.logEnd().orElseThrow());
        }
        out.println();
        if (a.sources().isEmpty()) {
            out.println("No sources matched any rule.");
            return;
        }
        out.printf("%d source%s matched at least one rule.%n", a.sources().size(), a.sources().size() == 1 ? "" : "s");

        int rank = 1;
        for (SourceReport s : a.sources()) {
            out.println();
            out.printf("#%d  %s  %d rule%s, %d evidence events%n", rank++, s.source(), s.distinctRules(),
                    s.distinctRules() == 1 ? "" : "s", s.evidenceCount());
            out.printf("    first seen %s, last seen %s%n", s.firstSeen(), s.lastSeen());
            for (Finding f : s.findings()) {
                out.printf("    - %-22s %s%n", f.rule(), f.reason());
                out.printf("      %-22s %s to %s, %d events%n", "", f.firstSeen(), f.lastSeen(), f.evidenceCount());
            }
        }
    }
}
