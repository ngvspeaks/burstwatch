package dev.burstwatch.rules;

import dev.burstwatch.model.LogEvent;

import java.util.List;

/** A detection rule. Rules are pure: the same events always give the same findings. */
public sealed interface Rule
        permits RequestBurstRule, PathEnumerationRule, PasswordSprayRule,
                RapidSignupRule, BulkReadRule, SuspiciousUserAgentRule {

    /** Short stable name used in reports. */
    String name();

    /**
     * Evaluates the rule.
     *
     * @param events log events sorted by time
     * @return findings, at most one per source, in source order
     */
    List<Finding> evaluate(List<LogEvent> events);

    /** All built-in rules configured with {@code t}. */
    static List<Rule> all(Thresholds t) {
        return List.of(
                new RequestBurstRule(t),
                new PathEnumerationRule(t),
                new PasswordSprayRule(t),
                new RapidSignupRule(t),
                new BulkReadRule(t),
                new SuspiciousUserAgentRule(t));
    }
}
