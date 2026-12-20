package dev.burstwatch.rules;

import dev.burstwatch.model.EventType;
import dev.burstwatch.model.LogEvent;

import java.util.ArrayList;
import java.util.List;

/**
 * Flags a source with failed logins against many different usernames but only a
 * few attempts per username: trying common passwords across many accounts
 * rather than guessing hard at one.
 */
public final class PasswordSprayRule implements Rule {

    public static final String NAME = "password-spray";
    private final Thresholds t;

    public PasswordSprayRule(Thresholds t) {
        this.t = t;
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        List<Finding> findings = new ArrayList<>();
        Events.groupBy(events, e -> e.type() == EventType.LOGIN && !e.succeeded() && e.hasUsername(),
                LogEvent::ip).forEach((ip, failures) ->
                SlidingWindow.best(failures, t.sprayWindow(), this::score)
                        .filter(w -> score(w) > 0)
                        .ifPresent(w -> findings.add(Events.finding(NAME, ip, w,
                                "%d failed logins across %d distinct usernames within %s (%.1f attempts per username)"
                                        .formatted(w.size(), usernames(w), Events.span(w),
                                                (double) w.size() / usernames(w))))));
        return findings;
    }

    private int score(List<LogEvent> window) {
        int users = usernames(window);
        if (users < t.sprayMinUsernames()) {
            return 0;
        }
        double perUser = (double) window.size() / users;
        return perUser <= t.sprayMaxAttemptsPerUsername() ? users : 0;
    }

    private static int usernames(List<LogEvent> events) {
        return (int) events.stream().map(LogEvent::username).distinct().count();
    }
}
