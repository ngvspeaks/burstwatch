package dev.burstwatch.rules;

import dev.burstwatch.model.EventType;
import dev.burstwatch.model.LogEvent;

import java.util.ArrayList;
import java.util.List;

/** Flags a source that creates several accounts within a few seconds. */
public final class RapidSignupRule implements Rule {

    public static final String NAME = "rapid-signup";
    private final Thresholds t;

    public RapidSignupRule(Thresholds t) {
        this.t = t;
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        List<Finding> findings = new ArrayList<>();
        Events.groupBy(events, e -> e.type() == EventType.SIGNUP && e.succeeded(), LogEvent::ip)
                .forEach((ip, signups) -> SlidingWindow.best(signups, t.signupWindow(), List::size)
                        .filter(w -> w.size() >= t.signupMinCount())
                        .ifPresent(w -> findings.add(Events.finding(NAME, ip, w,
                                "%d successful sign-ups within %s".formatted(w.size(), Events.span(w))))));
        return findings;
    }
}
