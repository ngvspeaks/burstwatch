package dev.burstwatch.rules;

import dev.burstwatch.model.LogEvent;

import java.util.ArrayList;
import java.util.List;

/** Flags a source that sends a very large number of requests in a short sliding window. */
public final class RequestBurstRule implements Rule {

    public static final String NAME = "request-burst";
    private final Thresholds t;

    public RequestBurstRule(Thresholds t) {
        this.t = t;
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        List<Finding> findings = new ArrayList<>();
        Events.groupBy(events, e -> true, LogEvent::ip).forEach((ip, own) ->
                SlidingWindow.best(own, t.burstWindow(), List::size)
                        .filter(w -> w.size() >= t.burstMinEvents())
                        .ifPresent(w -> findings.add(Events.finding(NAME, ip, w,
                                "%d requests in %s (limit %d per %d s)".formatted(
                                        w.size(), Events.span(w), t.burstMinEvents(),
                                        t.burstWindow().toSeconds())))));
        return findings;
    }
}
