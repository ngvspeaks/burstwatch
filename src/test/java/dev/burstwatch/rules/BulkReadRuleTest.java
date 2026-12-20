package dev.burstwatch.rules;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class BulkReadRuleTest {

    private final Rule rule = new BulkReadRule(Thresholds.defaults());

    @Test
    void flagsThreeHundredReadsInThirtySeconds() {
        TestLogs log = new TestLogs();
        for (int i = 0; i < 300; i++) {
            log.read(i * 100L, "198.51.100.200", "user07", 20_000 + i);
        }

        List<Finding> findings = rule.evaluate(log.build());

        assertEquals(1, findings.size());
        Finding f = findings.get(0);
        assertEquals("bulk-read", f.rule());
        assertEquals("198.51.100.200", f.source());
        assertTrue(f.reason().contains("account 'user07'"), f.reason());
        assertTrue(f.evidenceCount() >= 100);
    }

    @Test
    void reportsEverySourceThatReadForTheAccount() {
        TestLogs log = new TestLogs();
        for (int i = 0; i < 150; i++) {
            log.read(i * 100L, i % 2 == 0 ? "198.51.100.1" : "198.51.100.2", "shared", i);
        }
        List<String> sources = rule.evaluate(log.build()).stream().map(Finding::source).toList();
        assertEquals(List.of("198.51.100.1", "198.51.100.2"), sources);
    }

    @Test
    void ignoresOrdinaryReading() {
        TestLogs log = new TestLogs();
        for (int i = 0; i < 20; i++) {
            log.read(i * 3_000L, "192.0.2.15", "user05", i);
        }
        assertTrue(rule.evaluate(log.build()).isEmpty());
    }

    @Test
    void ignoresManyReadsSpreadOverAnHour() {
        TestLogs log = new TestLogs();
        for (int i = 0; i < 300; i++) {
            log.read(i * 12_000L, "192.0.2.16", "analyst", i);
        }
        assertTrue(rule.evaluate(log.build()).isEmpty());
    }
}
