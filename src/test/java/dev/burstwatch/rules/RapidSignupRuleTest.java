package dev.burstwatch.rules;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class RapidSignupRuleTest {

    private final Rule rule = new RapidSignupRule(Thresholds.defaults());

    @Test
    void flagsTwelveSignupsInSixSeconds() {
        TestLogs log = new TestLogs();
        for (int i = 0; i < 12; i++) {
            log.signup(i * 500L, "203.0.113.77", "acct" + i, 201);
        }

        List<Finding> findings = rule.evaluate(log.build());

        assertEquals(1, findings.size());
        assertEquals("rapid-signup", findings.get(0).rule());
        assertEquals(12, findings.get(0).evidenceCount());
        assertEquals("12 successful sign-ups within 5.50 s", findings.get(0).reason());
    }

    @Test
    void ignoresSignupsMinutesApart() {
        TestLogs log = new TestLogs();
        for (int i = 0; i < 12; i++) {
            log.signup(i * 120_000L, "192.0.2.100", "person" + i, 201);
        }
        assertTrue(rule.evaluate(log.build()).isEmpty());
    }

    @Test
    void ignoresFailedSignups() {
        TestLogs log = new TestLogs();
        for (int i = 0; i < 12; i++) {
            log.signup(i * 300L, "192.0.2.101", "taken", 409); // retrying a taken name
        }
        assertTrue(rule.evaluate(log.build()).isEmpty());
    }
}
