package dev.burstwatch.rules;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class PathEnumerationRuleTest {

    private final Rule rule = new PathEnumerationRule(Thresholds.defaults());

    @Test
    void flagsManyDistinctPathsMostlyNotFound() {
        TestLogs log = new TestLogs();
        for (int i = 0; i < 100; i++) {
            int status = i % 10 == 0 ? 200 : (i % 3 == 0 ? 403 : 404);
            log.request(i * 500L, "203.0.113.50", "/probe-" + i, status);
        }

        List<Finding> findings = rule.evaluate(log.build());

        assertEquals(1, findings.size());
        Finding f = findings.get(0);
        assertEquals("path-enumeration", f.rule());
        assertEquals(90, f.evidenceCount());
        assertTrue(f.reason().startsWith("90 distinct paths returned 403/404"), f.reason());
    }

    @Test
    void ignoresBrowsingManyPagesThatExist() {
        TestLogs log = new TestLogs();
        for (int i = 0; i < 100; i++) {
            log.request(i * 2_000L, "192.0.2.30", "/docs/page-" + i, 200);
        }
        assertTrue(rule.evaluate(log.build()).isEmpty());
    }

    @Test
    void ignoresAFewBrokenLinks() {
        TestLogs log = new TestLogs();
        for (int i = 0; i < 10; i++) {
            log.request(i * 2_000L, "192.0.2.31", "/old-link-" + i, 404);
        }
        assertTrue(rule.evaluate(log.build()).isEmpty());
    }

    @Test
    void ignoresManyNotFoundsWhenMostTrafficSucceeds() {
        TestLogs log = new TestLogs();
        for (int i = 0; i < 50; i++) {
            log.request(i * 1_000L, "192.0.2.32", "/missing-" + i, 404);
            log.request(i * 1_000L + 300, "192.0.2.32", "/app", 200);
            log.request(i * 1_000L + 600, "192.0.2.32", "/app", 200);
        }
        assertTrue(rule.evaluate(log.build()).isEmpty(), "only a third of requests fail");
    }
}
