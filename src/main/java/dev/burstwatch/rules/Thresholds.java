package dev.burstwatch.rules;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Properties;
import java.util.Set;

/**
 * Every tunable number in one place. Defaults are chosen so that ordinary and
 * "busy human" activity stays well below each limit.
 *
 * <table>
 *   <caption>Defaults and property keys</caption>
 *   <tr><th>Property</th><th>Default</th><th>Meaning</th></tr>
 *   <tr><td>burst.window.seconds</td><td>10</td><td>sliding window for request bursts</td></tr>
 *   <tr><td>burst.min.events</td><td>120</td><td>events from one source in that window to flag (12/s)</td></tr>
 *   <tr><td>enumeration.window.seconds</td><td>300</td><td>window for path enumeration</td></tr>
 *   <tr><td>enumeration.min.distinct.paths</td><td>40</td><td>distinct paths returning 403/404</td></tr>
 *   <tr><td>enumeration.min.error.share</td><td>0.6</td><td>share of the source's requests that are 403/404</td></tr>
 *   <tr><td>spray.window.seconds</td><td>600</td><td>window for password spraying</td></tr>
 *   <tr><td>spray.min.usernames</td><td>20</td><td>distinct usernames with failed logins</td></tr>
 *   <tr><td>spray.max.attempts.per.username</td><td>3.0</td><td>average failures per username, at most</td></tr>
 *   <tr><td>signup.window.seconds</td><td>10</td><td>window for sign-ups</td></tr>
 *   <tr><td>signup.min.count</td><td>5</td><td>successful sign-ups from one source in that window</td></tr>
 *   <tr><td>bulkread.window.seconds</td><td>60</td><td>window for record reads</td></tr>
 *   <tr><td>bulkread.min.count</td><td>100</td><td>record reads by one account in that window</td></tr>
 *   <tr><td>useragent.suspicious</td><td>artex,cairn,pentagi,hexstrike</td><td>comma-separated, case-insensitive substrings</td></tr>
 * </table>
 */
public record Thresholds(
        Duration burstWindow,
        int burstMinEvents,
        Duration enumerationWindow,
        int enumerationMinDistinctPaths,
        double enumerationMinErrorShare,
        Duration sprayWindow,
        int sprayMinUsernames,
        double sprayMaxAttemptsPerUsername,
        Duration signupWindow,
        int signupMinCount,
        Duration bulkReadWindow,
        int bulkReadMinCount,
        List<String> suspiciousUserAgents) {

    private static final Set<String> KEYS = Set.of(
            "burst.window.seconds", "burst.min.events",
            "enumeration.window.seconds", "enumeration.min.distinct.paths", "enumeration.min.error.share",
            "spray.window.seconds", "spray.min.usernames", "spray.max.attempts.per.username",
            "signup.window.seconds", "signup.min.count",
            "bulkread.window.seconds", "bulkread.min.count",
            "useragent.suspicious");

    public Thresholds {
        positive("burst window", burstWindow);
        positive("enumeration window", enumerationWindow);
        positive("spray window", sprayWindow);
        positive("signup window", signupWindow);
        positive("bulk read window", bulkReadWindow);
        atLeastOne("burst.min.events", burstMinEvents);
        atLeastOne("enumeration.min.distinct.paths", enumerationMinDistinctPaths);
        atLeastOne("spray.min.usernames", sprayMinUsernames);
        atLeastOne("signup.min.count", signupMinCount);
        atLeastOne("bulkread.min.count", bulkReadMinCount);
        if (enumerationMinErrorShare < 0 || enumerationMinErrorShare > 1) {
            throw new IllegalArgumentException("enumeration.min.error.share must be between 0 and 1");
        }
        if (sprayMaxAttemptsPerUsername < 1) {
            throw new IllegalArgumentException("spray.max.attempts.per.username must be at least 1");
        }
        suspiciousUserAgents = List.copyOf(suspiciousUserAgents);
    }

    public static Thresholds defaults() {
        return new Thresholds(
                Duration.ofSeconds(10), 120,
                Duration.ofMinutes(5), 40, 0.6,
                Duration.ofMinutes(10), 20, 3.0,
                Duration.ofSeconds(10), 5,
                Duration.ofSeconds(60), 100,
                List.of("artex", "cairn", "pentagi", "hexstrike"));
    }

    /** Defaults overridden by any keys present in a properties file. Unknown keys are rejected. */
    public static Thresholds load(Path file) throws IOException {
        Properties p = new Properties();
        try (Reader r = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            p.load(r);
        }
        return fromProperties(p);
    }

    public static Thresholds fromProperties(Properties p) {
        for (String key : p.stringPropertyNames()) {
            if (!KEYS.contains(key)) {
                throw new IllegalArgumentException("unknown threshold key: " + key);
            }
        }
        Thresholds d = defaults();
        return new Thresholds(
                seconds(p, "burst.window.seconds", d.burstWindow),
                integer(p, "burst.min.events", d.burstMinEvents),
                seconds(p, "enumeration.window.seconds", d.enumerationWindow),
                integer(p, "enumeration.min.distinct.paths", d.enumerationMinDistinctPaths),
                decimal(p, "enumeration.min.error.share", d.enumerationMinErrorShare),
                seconds(p, "spray.window.seconds", d.sprayWindow),
                integer(p, "spray.min.usernames", d.sprayMinUsernames),
                decimal(p, "spray.max.attempts.per.username", d.sprayMaxAttemptsPerUsername),
                seconds(p, "signup.window.seconds", d.signupWindow),
                integer(p, "signup.min.count", d.signupMinCount),
                seconds(p, "bulkread.window.seconds", d.bulkReadWindow),
                integer(p, "bulkread.min.count", d.bulkReadMinCount),
                list(p, "useragent.suspicious", d.suspiciousUserAgents));
    }

    private static Duration seconds(Properties p, String key, Duration fallback) {
        String v = p.getProperty(key);
        return v == null ? fallback : Duration.ofSeconds(parse(key, v, Long::parseLong));
    }

    private static int integer(Properties p, String key, int fallback) {
        String v = p.getProperty(key);
        return v == null ? fallback : parse(key, v, Integer::parseInt);
    }

    private static double decimal(Properties p, String key, double fallback) {
        String v = p.getProperty(key);
        return v == null ? fallback : parse(key, v, Double::parseDouble);
    }

    private static List<String> list(Properties p, String key, List<String> fallback) {
        String v = p.getProperty(key);
        if (v == null) {
            return fallback;
        }
        return Arrays.stream(v.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
    }

    private static <T> T parse(String key, String value, java.util.function.Function<String, T> parser) {
        try {
            return parser.apply(value.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("bad value for " + key + ": " + value, e);
        }
    }

    private static void positive(String what, Duration d) {
        if (d == null || d.isZero() || d.isNegative()) {
            throw new IllegalArgumentException(what + " must be positive");
        }
    }

    private static void atLeastOne(String key, int value) {
        if (value < 1) {
            throw new IllegalArgumentException(key + " must be at least 1");
        }
    }
}
