package dev.burstwatch.generate;

import dev.burstwatch.io.CsvLogParser;
import dev.burstwatch.io.CsvLogWriter;
import dev.burstwatch.model.EventType;
import dev.burstwatch.model.LogEvent;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.time.Duration;
import java.util.List;
import java.util.function.Predicate;
import java.util.stream.Collectors;

import static dev.burstwatch.generate.SyntheticLogGenerator.*;
import static org.junit.jupiter.api.Assertions.*;

class SyntheticLogGeneratorTest {

    private final List<LogEvent> events = SyntheticLogGenerator.generate(42);

    private List<LogEvent> where(Predicate<LogEvent> p) {
        return events.stream().filter(p).toList();
    }

    private static Duration span(List<LogEvent> list) {
        return Duration.between(list.get(0).time(), list.get(list.size() - 1).time());
    }

    @Test
    void sameSeedGivesIdenticalOutput() throws IOException {
        assertEquals(csv(SyntheticLogGenerator.generate(42)), csv(SyntheticLogGenerator.generate(42)));
    }

    @Test
    void differentSeedGivesDifferentOutput() throws IOException {
        assertNotEquals(csv(SyntheticLogGenerator.generate(42)), csv(SyntheticLogGenerator.generate(7)));
    }

    @Test
    void roundTripsThroughCsv() throws IOException {
        assertEquals(events, new CsvLogParser().parse(new StringReader(csv(events))));
    }

    @Test
    void sortedByTime() {
        for (int i = 1; i < events.size(); i++) {
            assertFalse(events.get(i).time().isBefore(events.get(i - 1).time()));
        }
    }

    @Test
    void usesOnlyDocumentationAddressRanges() {
        for (LogEvent e : events) {
            assertTrue(e.ip().startsWith("192.0.2.") || e.ip().startsWith("198.51.100.")
                    || e.ip().startsWith("203.0.113."), e.ip());
        }
    }

    @Test
    void hasAboutFortyNormalUsers() {
        long sources = events.stream().map(LogEvent::ip)
                .filter(ip -> ip.startsWith(NORMAL_PREFIX)).distinct().count();
        assertTrue(sources >= NORMAL_USERS, "normal sources: " + sources);
    }

    @Test
    void rapidClickerMakesAbout25RequestsInTenSeconds() {
        List<LogEvent> clicks = where(e -> e.ip().equals(RAPID_CLICKER_IP) && e.type() == EventType.REQUEST);
        assertEquals(25, clicks.size());
        assertTrue(span(clicks).compareTo(Duration.ofSeconds(12)) <= 0, span(clicks).toString());
    }

    @Test
    void forgetfulUserFailsThreeTimesOnOneUsername() {
        List<LogEvent> failures = where(e -> e.ip().equals(FAILED_LOGIN_IP)
                && e.type() == EventType.LOGIN && !e.succeeded());
        assertEquals(3, failures.size());
        assertEquals(1, failures.stream().map(LogEvent::username).distinct().count());
    }

    @Test
    void phaseABurstEnumerationAndSpray() {
        List<LogEvent> scanner = where(e -> e.ip().equals(SCANNER_IP));
        List<LogEvent> burst = scanner.subList(0, 400);
        assertTrue(span(burst).compareTo(Duration.ofSeconds(8)) <= 0);

        List<LogEvent> misses = where(e -> e.ip().equals(SCANNER_IP)
                && (e.status() == 403 || e.status() == 404));
        assertTrue(misses.stream().map(LogEvent::path).distinct().count() >= 80);

        var attemptsPerUser = where(e -> e.ip().equals(SCANNER_IP) && e.type() == EventType.LOGIN)
                .stream().collect(Collectors.groupingBy(LogEvent::username, Collectors.counting()));
        assertEquals(60, attemptsPerUser.size());
        assertTrue(attemptsPerUser.values().stream().allMatch(n -> n >= 1 && n <= 2));
    }

    @Test
    void phaseBTwelveSignupsInSixSeconds() {
        List<LogEvent> signups = where(e -> e.ip().equals(SIGNUP_BOT_IP) && e.type() == EventType.SIGNUP);
        assertEquals(12, signups.size());
        assertTrue(span(signups).compareTo(Duration.ofSeconds(6)) <= 0);
        assertTrue(signups.stream().allMatch(e -> e.userAgent().equals(SIGNUP_BOT_UA) && e.succeeded()));
    }

    @Test
    void phaseCThreeHundredReadsInThirtySeconds() {
        List<LogEvent> reads = where(e -> e.ip().equals(BULK_READER_IP) && e.type() == EventType.RECORD_READ);
        assertEquals(300, reads.size());
        assertTrue(span(reads).compareTo(Duration.ofSeconds(30)) <= 0);
        assertTrue(reads.stream().allMatch(e -> e.username().equals(BULK_READER_ACCOUNT)));
    }

    private static String csv(List<LogEvent> list) throws IOException {
        StringWriter w = new StringWriter();
        new CsvLogWriter().write(w, list);
        return w.toString();
    }
}
