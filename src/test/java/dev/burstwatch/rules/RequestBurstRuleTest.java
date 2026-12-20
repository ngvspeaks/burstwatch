package dev.burstwatch.rules;

import org.junit.jupiter.api.Test;

import java.util.List;

import static dev.burstwatch.rules.TestLogs.T0;
import static org.junit.jupiter.api.Assertions.*;

class RequestBurstRuleTest {

    private final Rule rule = new RequestBurstRule(Thresholds.defaults());

    @Test
    void flagsFourHundredRequestsInEightSeconds() {
        TestLogs log = new TestLogs();
        for (int i = 0; i < 400; i++) {
            log.request(i * 20L, "203.0.113.50", "/api/status", 200);
        }

        List<Finding> findings = rule.evaluate(log.build());

        assertEquals(1, findings.size());
        Finding f = findings.get(0);
        assertEquals("request-burst", f.rule());
        assertEquals("203.0.113.50", f.source());
        assertEquals(400, f.evidenceCount());
        assertEquals(T0, f.firstSeen());
        assertEquals(T0.plusMillis(399 * 20L), f.lastSeen());
        assertTrue(f.reason().startsWith("400 requests in 7.98 s"), f.reason());
    }

    @Test
    void ignoresBusyHumanClickingTwentyFiveTimesInTenSeconds() {
        TestLogs log = new TestLogs();
        for (int i = 0; i < 25; i++) {
            log.request(i * 400L, "192.0.2.60", "/dashboard", 200);
        }
        assertTrue(rule.evaluate(log.build()).isEmpty());
    }

    @Test
    void ignoresManyRequestsSpreadOverTime() {
        TestLogs log = new TestLogs();
        for (int i = 0; i < 500; i++) {
            log.request(i * 1_000L, "192.0.2.20", "/page", 200); // 1 per second
        }
        assertTrue(rule.evaluate(log.build()).isEmpty());
    }

    @Test
    void countsEachSourceSeparately() {
        TestLogs log = new TestLogs();
        for (int i = 0; i < 100; i++) {
            log.request(i * 50L, "192.0.2.21", "/a", 200);
            log.request(i * 50L, "192.0.2.22", "/a", 200);
        }
        assertTrue(rule.evaluate(log.build()).isEmpty(), "200 events in total but only 100 per source");
    }
}
