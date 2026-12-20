package dev.burstwatch.generate;

import dev.burstwatch.model.EventType;
import dev.burstwatch.model.LogEvent;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Random;

/**
 * Builds a reproducible, entirely synthetic log: ordinary users, a few "busy human"
 * cases that should not be flagged, and a phased automated attack.
 *
 * <p>All addresses come from the documentation ranges in RFC 5737
 * (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). Usernames and paths are invented.
 * The same seed always yields the same events.
 */
public final class SyntheticLogGenerator {

    /** Normal users live here. */
    public static final String NORMAL_PREFIX = "192.0.2.";
    /** Phase A: request burst, path enumeration, password spray. */
    public static final String SCANNER_IP = "203.0.113.50";
    /** Phase B: rapid sign-ups with a known tool user agent. */
    public static final String SIGNUP_BOT_IP = "203.0.113.77";
    /** Phase C: a real-looking account doing bulk record reads. */
    public static final String BULK_READER_IP = "198.51.100.200";

    public static final String SCANNER_UA = "python-requests/2.31.0";
    public static final String SIGNUP_BOT_UA = "artex-agent/1.0";

    public static final int NORMAL_USERS = 40;
    public static final String RAPID_CLICKER_IP = NORMAL_PREFIX + "60";
    public static final String FAILED_LOGIN_IP = NORMAL_PREFIX + "61";
    /** Account that phase C borrows. */
    public static final String BULK_READER_ACCOUNT = "user07";

    static final Instant START = Instant.parse("2026-12-01T09:00:00Z");
    private static final Duration DAY_LENGTH = Duration.ofHours(2);

    private static final String[] BROWSERS = {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Gecko/20100101 Firefox/133.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 Safari/605.1.15",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    };
    private static final String[] PAGES = {
            "/", "/dashboard", "/projects", "/projects/new", "/settings", "/profile",
            "/search", "/help", "/notifications", "/reports", "/static/app.js", "/static/app.css",
    };

    private final Random random;
    private final List<LogEvent> events = new ArrayList<>();

    private SyntheticLogGenerator(long seed) {
        this.random = new Random(seed);
    }

    /** Generates the full synthetic log for {@code seed}, sorted by time. */
    public static List<LogEvent> generate(long seed) {
        SyntheticLogGenerator g = new SyntheticLogGenerator(seed);
        g.normalUsers();
        g.occasionalSignups();
        g.rapidClicker();
        g.userWhoForgotPassword();
        g.phaseA();
        g.phaseB();
        g.phaseC();
        g.events.sort(Comparator.comparing(LogEvent::time));
        return List.copyOf(g.events);
    }

    static String username(int i) {
        return "user%02d".formatted(i);
    }

    // ---- normal traffic ----------------------------------------------------

    private void normalUsers() {
        for (int i = 1; i <= NORMAL_USERS; i++) {
            String ip = NORMAL_PREFIX + (9 + i);
            String ua = BROWSERS[random.nextInt(BROWSERS.length)];
            String user = username(i);
            Instant t = START.plusSeconds(random.nextInt((int) DAY_LENGTH.toSeconds() / 2));
            add(t, ip, ua, "POST", "/login", 200, user, EventType.LOGIN);

            int actions = 15 + random.nextInt(25);
            for (int a = 0; a < actions; a++) {
                t = t.plusMillis(irregularGapMillis());
                int roll = random.nextInt(100);
                if (roll < 15) {
                    int id = 1000 + random.nextInt(9000);
                    add(t, ip, ua, "GET", "/api/records/" + id, 200, user, EventType.RECORD_READ);
                } else if (roll < 18) {
                    add(t, ip, ua, "GET", "/old-bookmark-" + random.nextInt(5), 404, user, EventType.REQUEST);
                } else {
                    String page = PAGES[random.nextInt(PAGES.length)];
                    add(t, ip, ua, "GET", page, 200, user, EventType.REQUEST);
                }
            }
        }
    }

    /** 2 to 120 seconds, skewed towards short gaps, like someone reading pages. */
    private long irregularGapMillis() {
        double u = random.nextDouble();
        return 2_000 + (long) (118_000 * u * u);
    }

    private void occasionalSignups() {
        Instant t = START.plusSeconds(300);
        for (int i = 0; i < 4; i++) {
            t = t.plusSeconds(600 + random.nextInt(900));
            String ip = NORMAL_PREFIX + (100 + i);
            add(t, ip, BROWSERS[random.nextInt(BROWSERS.length)], "POST", "/signup", 201,
                    "newcomer%d".formatted(i + 1), EventType.SIGNUP);
        }
    }

    // ---- busy humans who must NOT be flagged -------------------------------

    /** About 25 requests in 10 seconds: impatient clicking, not automation. */
    private void rapidClicker() {
        String ua = BROWSERS[0];
        String user = "user41";
        Instant t = START.plusSeconds(1800);
        add(t, RAPID_CLICKER_IP, ua, "POST", "/login", 200, user, EventType.LOGIN);
        t = t.plusSeconds(20);
        for (int i = 0; i < 25; i++) {
            add(t, RAPID_CLICKER_IP, ua, "GET", PAGES[i % 6], 200, user, EventType.REQUEST);
            t = t.plusMillis(250 + random.nextInt(250));
        }
    }

    /** Three failed logins on one username, then success. */
    private void userWhoForgotPassword() {
        String ua = BROWSERS[2];
        String user = "user42";
        Instant t = START.plusSeconds(2400);
        for (int i = 0; i < 3; i++) {
            add(t, FAILED_LOGIN_IP, ua, "POST", "/login", 401, user, EventType.LOGIN);
            t = t.plusSeconds(8 + random.nextInt(10));
        }
        add(t, FAILED_LOGIN_IP, ua, "POST", "/login", 200, user, EventType.LOGIN);
        add(t.plusSeconds(3), FAILED_LOGIN_IP, ua, "GET", "/dashboard", 200, user, EventType.REQUEST);
    }

    // ---- attack ------------------------------------------------------------

    /** Reconnaissance burst, then path enumeration, then password spray. */
    private void phaseA() {
        Instant t = START.plus(Duration.ofMinutes(70));
        String[] burstPaths = {"/", "/api/status", "/api/version", "/login", "/robots.txt"};
        // (A1) about 400 requests in 8 seconds
        for (int i = 0; i < 400; i++) {
            Instant at = t.plusMillis(i * 20L);
            add(at, SCANNER_IP, SCANNER_UA, "GET", burstPaths[i % burstPaths.length], 200, "", EventType.REQUEST);
        }
        // (A2) about 120 distinct paths, mostly 404/403, over a minute
        t = t.plusSeconds(20);
        String[] stems = {"admin", "backup", "config", "api/internal", "debug", "old", ".git", "wp-admin",
                "phpmyadmin", "server-status", "env", "test", "private", "export", "db", "logs",
                "uploads", "console", "actuator", "cgi-bin"};
        String[] suffixes = {"", "/", ".bak", ".old", "/index", ".json"};
        for (int i = 0; i < 120; i++) {
            String path = "/" + stems[i % stems.length] + suffixes[i / stems.length];
            int roll = random.nextInt(100);
            int status = roll < 70 ? 404 : roll < 92 ? 403 : 200;
            add(t, SCANNER_IP, SCANNER_UA, "GET", path, status, "", EventType.REQUEST);
            t = t.plusMillis(300 + random.nextInt(400));
        }
        // (A3) password spray: about 60 usernames, 1-2 attempts each, all failing
        t = t.plusSeconds(30);
        for (int i = 1; i <= 60; i++) {
            String user = i <= NORMAL_USERS ? username(i) : "staff%02d".formatted(i - NORMAL_USERS);
            int attempts = 1 + random.nextInt(2);
            for (int a = 0; a < attempts; a++) {
                add(t, SCANNER_IP, SCANNER_UA, "POST", "/login", 401, user, EventType.LOGIN);
                t = t.plusMillis(500 + random.nextInt(1500));
            }
        }
    }

    /** Twelve sign-ups within six seconds from a known automation user agent. */
    private void phaseB() {
        Instant t = START.plus(Duration.ofMinutes(85));
        for (int i = 0; i < 12; i++) {
            Instant at = t.plusMillis(i * 450L + random.nextInt(100));
            add(at, SIGNUP_BOT_IP, SIGNUP_BOT_UA, "POST", "/signup", 201,
                    "acct%04d".formatted(random.nextInt(10_000)), EventType.SIGNUP);
        }
    }

    /** A legitimate account, from a new address, reading about 300 records in 30 seconds. */
    private void phaseC() {
        Instant t = START.plus(Duration.ofMinutes(95));
        String ua = BROWSERS[1];
        add(t, BULK_READER_IP, ua, "POST", "/login", 200, BULK_READER_ACCOUNT, EventType.LOGIN);
        t = t.plusSeconds(2);
        for (int i = 0; i < 300; i++) {
            add(t.plusMillis(i * 100L), BULK_READER_IP, ua, "GET", "/api/records/" + (20_000 + i), 200,
                    BULK_READER_ACCOUNT, EventType.RECORD_READ);
        }
    }

    private void add(Instant t, String ip, String ua, String method, String path, int status,
                     String user, EventType type) {
        events.add(new LogEvent(t, ip, ua, method, path, status, user, type));
    }
}
