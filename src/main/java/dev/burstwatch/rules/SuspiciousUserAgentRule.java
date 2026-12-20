package dev.burstwatch.rules;

import dev.burstwatch.model.LogEvent;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Flags sources whose user agent contains a configured tool name (case-insensitive).
 * A match only means the string appeared; user agents are trivially spoofed.
 */
public final class SuspiciousUserAgentRule implements Rule {

    public static final String NAME = "suspicious-user-agent";
    private final Thresholds t;

    public SuspiciousUserAgentRule(Thresholds t) {
        this.t = t;
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        List<Finding> findings = new ArrayList<>();
        Events.groupBy(events, e -> match(e.userAgent()).isPresent(), LogEvent::ip).forEach((ip, hits) -> {
            LogEvent first = hits.get(0);
            String token = match(first.userAgent()).orElseThrow();
            findings.add(Events.finding(NAME, ip, hits,
                    "%d events with a user agent containing '%s' from the configured list (e.g. \"%s\")"
                            .formatted(hits.size(), token, first.userAgent())));
        });
        return findings;
    }

    private Optional<String> match(String userAgent) {
        String ua = userAgent.toLowerCase(Locale.ROOT);
        return t.suspiciousUserAgents().stream()
                .filter(token -> ua.contains(token.toLowerCase(Locale.ROOT)))
                .findFirst();
    }
}
