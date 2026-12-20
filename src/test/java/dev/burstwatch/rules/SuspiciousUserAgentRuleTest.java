package dev.burstwatch.rules;

import dev.burstwatch.model.EventType;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.*;

class SuspiciousUserAgentRuleTest {

    private final Rule rule = new SuspiciousUserAgentRule(Thresholds.defaults());

    private static TestLogs withAgent(String ip, String ua, int count) {
        TestLogs log = new TestLogs();
        for (int i = 0; i < count; i++) {
            log.add(i * 1_000L, ip, ua, "GET", "/", 200, "", EventType.REQUEST);
        }
        return log;
    }

    @Test
    void flagsListedToolName() {
        List<Finding> findings = rule.evaluate(withAgent("203.0.113.77", "artex-agent/1.0", 3).build());

        assertEquals(1, findings.size());
        Finding f = findings.get(0);
        assertEquals("suspicious-user-agent", f.rule());
        assertEquals(3, f.evidenceCount());
        assertTrue(f.reason().contains("'artex'"), f.reason());
    }

    @Test
    void matchesCaseInsensitively() {
        assertEquals(1, rule.evaluate(withAgent("203.0.113.8", "Mozilla/5.0 HexStrike-AI", 1).build()).size());
    }

    @Test
    void ignoresOrdinaryBrowsers() {
        assertTrue(rule.evaluate(withAgent("192.0.2.10", TestLogs.BROWSER, 5).build()).isEmpty());
    }

    @Test
    void usesConfiguredList() {
        Properties p = new Properties();
        p.setProperty("useragent.suspicious", "my-scanner");
        Rule custom = new SuspiciousUserAgentRule(Thresholds.fromProperties(p));

        assertTrue(custom.evaluate(withAgent("203.0.113.77", "artex-agent/1.0", 1).build()).isEmpty());
        assertEquals(1, custom.evaluate(withAgent("203.0.113.5", "my-scanner/2", 1).build()).size());
    }
}
