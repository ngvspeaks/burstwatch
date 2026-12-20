package dev.burstwatch.io;

import dev.burstwatch.model.EventType;
import dev.burstwatch.model.LogEvent;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.StringReader;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CsvLogParserTest {

    private final CsvLogParser parser = new CsvLogParser();

    private List<LogEvent> parse(String body) throws IOException {
        return parser.parse(new StringReader(CsvLogParser.HEADER + "\n" + body));
    }

    @Test
    void parsesAllFields() throws IOException {
        List<LogEvent> events = parse(
                "2026-12-01T10:00:00Z,192.0.2.10,Mozilla/5.0 (X11; Linux),POST,/login,401,alice,LOGIN\n");

        assertEquals(1, events.size());
        LogEvent e = events.get(0);
        assertEquals(Instant.parse("2026-12-01T10:00:00Z"), e.time());
        assertEquals("192.0.2.10", e.ip());
        assertEquals("Mozilla/5.0 (X11; Linux)", e.userAgent());
        assertEquals("POST", e.method());
        assertEquals("/login", e.path());
        assertEquals(401, e.status());
        assertEquals("alice", e.username());
        assertEquals(EventType.LOGIN, e.type());
        assertFalse(e.succeeded());
    }

    @Test
    void emptyUsernameAndLowercaseTypeAreAccepted() throws IOException {
        LogEvent e = parse("2026-12-01T10:00:00.250Z,192.0.2.11,curl/8.0,GET,/,200,,request\n").get(0);

        assertEquals("", e.username());
        assertFalse(e.hasUsername());
        assertEquals(EventType.REQUEST, e.type());
        assertTrue(e.succeeded());
    }

    @Test
    void skipsBlankLines() throws IOException {
        List<LogEvent> events = parse("""
                2026-12-01T10:00:00Z,192.0.2.10,ua,GET,/a,200,,REQUEST

                2026-12-01T10:00:01Z,192.0.2.10,ua,GET,/b,200,,REQUEST
                """);
        assertEquals(2, events.size());
    }

    @Test
    void rejectsWrongHeader() {
        assertThrows(LogFormatException.class,
                () -> parser.parse(new StringReader("time,ip\n")));
    }

    @Test
    void rejectsEmptyInput() {
        assertThrows(LogFormatException.class, () -> parser.parse(new StringReader("")));
    }

    @Test
    void rejectsWrongFieldCountWithLineNumber() {
        LogFormatException ex = assertThrows(LogFormatException.class,
                () -> parse("2026-12-01T10:00:00Z,192.0.2.10,ua,GET,/a,200,REQUEST\n"));
        assertTrue(ex.getMessage().startsWith("line 2:"), ex.getMessage());
    }

    @Test
    void rejectsBadTimeStatusAndType() {
        assertThrows(LogFormatException.class,
                () -> parse("yesterday,192.0.2.10,ua,GET,/a,200,,REQUEST\n"));
        assertThrows(LogFormatException.class,
                () -> parse("2026-12-01T10:00:00Z,192.0.2.10,ua,GET,/a,OK,,REQUEST\n"));
        assertThrows(LogFormatException.class,
                () -> parse("2026-12-01T10:00:00Z,192.0.2.10,ua,GET,/a,200,,LOGOUT\n"));
    }
}
