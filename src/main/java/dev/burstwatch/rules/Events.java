package dev.burstwatch.rules;

import dev.burstwatch.model.LogEvent;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.stream.Collectors;

/** Small helpers shared by the rules. */
final class Events {

    private Events() {
    }

    /** Groups matching events by key, keeping time order inside each group and sorting keys. */
    static Map<String, List<LogEvent>> groupBy(List<LogEvent> events, Predicate<LogEvent> filter,
                                               Function<LogEvent, String> key) {
        return events.stream()
                .filter(filter)
                .collect(Collectors.groupingBy(key, TreeMap::new, Collectors.toList()));
    }

    static Finding finding(String rule, String source, List<LogEvent> evidence, String reason) {
        return new Finding(rule, source, evidence.get(0).time(),
                evidence.get(evidence.size() - 1).time(), evidence.size(), reason);
    }

    /** Human-friendly span such as "7.98 s". */
    static String span(List<LogEvent> evidence) {
        Duration d = Duration.between(evidence.get(0).time(), evidence.get(evidence.size() - 1).time());
        return "%.2f s".formatted(d.toMillis() / 1000.0);
    }

    static boolean isNotFoundOrForbidden(LogEvent e) {
        return e.status() == 403 || e.status() == 404;
    }
}
