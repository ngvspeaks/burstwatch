package dev.burstwatch.rules;

import dev.burstwatch.model.EventType;
import dev.burstwatch.model.LogEvent;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/** Tiny builder for hand-written test logs. Times are offsets in milliseconds from T0. */
final class TestLogs {

    static final Instant T0 = Instant.parse("2026-12-01T12:00:00Z");
    static final String BROWSER = "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0";

    private final List<LogEvent> events = new ArrayList<>();

    TestLogs add(long millis, String ip, String ua, String method, String path, int status,
                 String user, EventType type) {
        events.add(new LogEvent(T0.plusMillis(millis), ip, ua, method, path, status, user, type));
        return this;
    }

    TestLogs request(long millis, String ip, String path, int status) {
        return add(millis, ip, BROWSER, "GET", path, status, "", EventType.REQUEST);
    }

    TestLogs login(long millis, String ip, String user, boolean ok) {
        return add(millis, ip, BROWSER, "POST", "/login", ok ? 200 : 401, user, EventType.LOGIN);
    }

    TestLogs signup(long millis, String ip, String user, int status) {
        return add(millis, ip, BROWSER, "POST", "/signup", status, user, EventType.SIGNUP);
    }

    TestLogs read(long millis, String ip, String user, int recordId) {
        return add(millis, ip, BROWSER, "GET", "/api/records/" + recordId, 200, user, EventType.RECORD_READ);
    }

    List<LogEvent> build() {
        return events.stream().sorted(Comparator.comparing(LogEvent::time)).toList();
    }
}
