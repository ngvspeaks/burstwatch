package dev.burstwatch.report;

import dev.burstwatch.model.EventType;
import dev.burstwatch.model.LogEvent;
import dev.burstwatch.rules.Thresholds;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AnalyzerTest {

    private static final Instant T0 = Instant.parse("2026-12-01T12:00:00Z");

    private static LogEvent signup(String ip, String ua, long millis, String user) {
        return new LogEvent(T0.plusMillis(millis), ip, ua, "POST", "/signup", 201, user, EventType.SIGNUP);
    }

    @Test
    void ranksByDistinctRulesThenEvidence() {
        List<LogEvent> events = new ArrayList<>();
        // 203.0.113.1: rapid sign-ups AND a listed user agent -> 2 rules
        for (int i = 0; i < 6; i++) {
            events.add(signup("203.0.113.1", "hexstrike/0.1", i * 500L, "a" + i));
        }
        // 203.0.113.2: rapid sign-ups only, but more evidence -> 1 rule
        for (int i = 0; i < 9; i++) {
            events.add(signup("203.0.113.2", "Mozilla/5.0", i * 500L, "b" + i));
        }
        // 203.0.113.3: same as .2 but less evidence -> ranked after .2
        for (int i = 0; i < 7; i++) {
            events.add(signup("203.0.113.3", "Mozilla/5.0", i * 500L, "c" + i));
        }
        events.add(signup("192.0.2.9", "Mozilla/5.0", 0, "quiet"));

        Analysis a = new Analyzer(Thresholds.defaults()).analyze(events);

        assertEquals(List.of("203.0.113.1", "203.0.113.2", "203.0.113.3"),
                a.sources().stream().map(SourceReport::source).toList());
        assertEquals(2, a.sources().get(0).distinctRules());
        assertEquals(4, a.sourceCount());
        assertEquals(events.size(), a.eventCount());
    }

    @Test
    void emptyLogGivesEmptyAnalysis() {
        Analysis a = new Analyzer(Thresholds.defaults()).analyze(List.of());
        assertTrue(a.sources().isEmpty());
        assertTrue(a.logStart().isEmpty());
    }
}
