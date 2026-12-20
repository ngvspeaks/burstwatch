package dev.burstwatch.rules;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class PasswordSprayRuleTest {

    private final Rule rule = new PasswordSprayRule(Thresholds.defaults());

    @Test
    void flagsFewFailuresAcrossManyUsernames() {
        TestLogs log = new TestLogs();
        long t = 0;
        for (int u = 0; u < 60; u++) {
            int attempts = u % 2 == 0 ? 1 : 2;
            for (int a = 0; a < attempts; a++) {
                log.login(t, "203.0.113.50", "user" + u, false);
                t += 1_000;
            }
        }

        List<Finding> findings = rule.evaluate(log.build());

        assertEquals(1, findings.size());
        Finding f = findings.get(0);
        assertEquals("password-spray", f.rule());
        assertEquals(90, f.evidenceCount());
        assertTrue(f.reason().contains("60 distinct usernames"), f.reason());
    }

    @Test
    void ignoresBusyHumanFailingThreeTimesOnOneUsername() {
        TestLogs log = new TestLogs()
                .login(0, "192.0.2.61", "user42", false)
                .login(10_000, "192.0.2.61", "user42", false)
                .login(25_000, "192.0.2.61", "user42", false)
                .login(40_000, "192.0.2.61", "user42", true);
        assertTrue(rule.evaluate(log.build()).isEmpty());
    }

    @Test
    void ignoresSuccessfulLoginsFromASharedAddress() {
        TestLogs log = new TestLogs();
        for (int u = 0; u < 40; u++) {
            log.login(u * 5_000L, "192.0.2.1", "user" + u, true); // office NAT, everyone logs in fine
        }
        assertTrue(rule.evaluate(log.build()).isEmpty());
    }

    @Test
    void ignoresHeavyGuessingAtFewAccounts() {
        TestLogs log = new TestLogs();
        long t = 0;
        for (int u = 0; u < 20; u++) {
            for (int a = 0; a < 10; a++) {
                log.login(t, "203.0.113.9", "user" + u, false);
                t += 100;
            }
        }
        assertTrue(rule.evaluate(log.build()).isEmpty(),
                "10 attempts per username is brute force, not spraying");
    }
}
