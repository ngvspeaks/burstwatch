package dev.burstwatch.io;

import dev.burstwatch.model.EventType;
import dev.burstwatch.model.LogEvent;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Reads logs in the burstwatch CSV format.
 *
 * <pre>time,ip,user_agent,method,path,status,username,event_type</pre>
 *
 * Times are ISO-8601 UTC instants (for example {@code 2026-12-01T10:00:00Z}).
 * Fields never contain commas, so no quoting is supported. Blank lines are skipped.
 */
public final class CsvLogParser {

    public static final String HEADER = "time,ip,user_agent,method,path,status,username,event_type";
    private static final int FIELDS = 8;

    public List<LogEvent> parse(Path file) throws IOException {
        try (Reader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            return parse(reader);
        }
    }

    public List<LogEvent> parse(Reader reader) throws IOException {
        BufferedReader in = reader instanceof BufferedReader b ? b : new BufferedReader(reader);
        String header = in.readLine();
        if (header == null) {
            throw new LogFormatException("empty input: expected header '" + HEADER + "'");
        }
        if (!stripBom(header).trim().equals(HEADER)) {
            throw new LogFormatException("unexpected header '" + header + "', expected '" + HEADER + "'");
        }
        List<LogEvent> events = new ArrayList<>();
        String line;
        int lineNo = 1;
        while ((line = in.readLine()) != null) {
            lineNo++;
            if (line.isBlank()) {
                continue;
            }
            events.add(parseLine(line, lineNo));
        }
        return events;
    }

    static LogEvent parseLine(String line, int lineNo) {
        String[] f = line.split(",", -1);
        if (f.length != FIELDS) {
            throw new LogFormatException("line " + lineNo + ": expected " + FIELDS + " fields but found " + f.length);
        }
        try {
            return new LogEvent(
                    Instant.parse(f[0].trim()),
                    f[1].trim(),
                    f[2].trim(),
                    f[3].trim(),
                    f[4].trim(),
                    Integer.parseInt(f[5].trim()),
                    f[6].trim(),
                    EventType.valueOf(f[7].trim().toUpperCase(Locale.ROOT)));
        } catch (DateTimeParseException e) {
            throw new LogFormatException("line " + lineNo + ": bad time '" + f[0] + "'", e);
        } catch (NumberFormatException e) {
            throw new LogFormatException("line " + lineNo + ": bad status '" + f[5] + "'", e);
        } catch (IllegalArgumentException e) {
            throw new LogFormatException("line " + lineNo + ": unknown event_type '" + f[7] + "'", e);
        }
    }

    private static String stripBom(String s) {
        return s.startsWith("\uFEFF") ? s.substring(1) : s;
    }
}
