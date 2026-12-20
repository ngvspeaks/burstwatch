package dev.burstwatch.report;

import dev.burstwatch.model.LogEvent;
import dev.burstwatch.rules.Finding;
import dev.burstwatch.rules.Rule;
import dev.burstwatch.rules.Thresholds;

import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.stream.Collectors;

/** Runs every rule over a log and groups the findings by source. */
public final class Analyzer {

    private final List<Rule> rules;

    public Analyzer(Thresholds thresholds) {
        this(Rule.all(thresholds));
    }

    public Analyzer(List<Rule> rules) {
        this.rules = List.copyOf(rules);
    }

    public Analysis analyze(List<LogEvent> events) {
        List<LogEvent> sorted = events.stream().sorted(Comparator.comparing(LogEvent::time)).toList();

        Map<String, List<Finding>> bySource = rules.stream()
                .flatMap(rule -> rule.evaluate(sorted).stream())
                .collect(Collectors.groupingBy(Finding::source, TreeMap::new, Collectors.toList()));

        List<SourceReport> ranked = bySource.entrySet().stream()
                .map(e -> SourceReport.of(e.getKey(), e.getValue()))
                .sorted(SourceReport.RANKING)
                .toList();

        int sources = (int) sorted.stream().map(LogEvent::ip).distinct().count();
        return new Analysis(sorted.size(), sources,
                sorted.stream().findFirst().map(LogEvent::time),
                sorted.isEmpty() ? Optional.empty() : Optional.of(sorted.get(sorted.size() - 1).time()),
                ranked);
    }
}
