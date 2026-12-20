package dev.burstwatch.rules;

import dev.burstwatch.model.EventType;
import dev.burstwatch.model.LogEvent;

import java.util.ArrayList;
import java.util.List;

/**
 * Flags a source probing many distinct paths where most requests come back
 * 403 or 404, which is what directory and endpoint guessing looks like.
 */
public final class PathEnumerationRule implements Rule {

    public static final String NAME = "path-enumeration";
    private final Thresholds t;

    public PathEnumerationRule(Thresholds t) {
        this.t = t;
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        List<Finding> findings = new ArrayList<>();
        Events.groupBy(events, e -> e.type() == EventType.REQUEST, LogEvent::ip).forEach((ip, own) ->
                SlidingWindow.best(own, t.enumerationWindow(), this::score)
                        .filter(w -> score(w) > 0)
                        .ifPresent(w -> {
                            List<LogEvent> misses = w.stream().filter(Events::isNotFoundOrForbidden).toList();
                            findings.add(Events.finding(NAME, ip, misses,
                                    "%d distinct paths returned 403/404 within %s; %d%% of %d requests failed"
                                            .formatted(distinctPaths(misses), Events.span(misses),
                                                    Math.round(100.0 * misses.size() / w.size()), w.size())));
                        }));
        return findings;
    }

    /**
     * Distinct failing paths if the window qualifies, otherwise 0. Windows must start
     * with a failing request so the evidence does not include unrelated earlier traffic.
     */
    private int score(List<LogEvent> window) {
        if (window.isEmpty() || !Events.isNotFoundOrForbidden(window.get(0))) {
            return 0;
        }
        List<LogEvent> misses = window.stream().filter(Events::isNotFoundOrForbidden).toList();
        int distinct = distinctPaths(misses);
        double share = (double) misses.size() / window.size();
        return distinct >= t.enumerationMinDistinctPaths() && share >= t.enumerationMinErrorShare()
                ? distinct : 0;
    }

    private static int distinctPaths(List<LogEvent> events) {
        return (int) events.stream().map(LogEvent::path).distinct().count();
    }
}
