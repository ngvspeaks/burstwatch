package dev.burstwatch.io;

import dev.burstwatch.model.LogEvent;

import java.io.IOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/** Writes events in the format read by {@link CsvLogParser}. */
public final class CsvLogWriter {

    public void write(Path file, List<LogEvent> events) throws IOException {
        try (Writer out = Files.newBufferedWriter(file, StandardCharsets.UTF_8)) {
            write(out, events);
        }
    }

    public void write(Writer out, List<LogEvent> events) throws IOException {
        out.write(CsvLogParser.HEADER);
        out.write('\n');
        for (LogEvent e : events) {
            out.write(String.join(",",
                    e.time().toString(),
                    field(e.ip()),
                    field(e.userAgent()),
                    field(e.method()),
                    field(e.path()),
                    Integer.toString(e.status()),
                    field(e.username()),
                    e.type().name()));
            out.write('\n');
        }
    }

    private static String field(String value) {
        if (value.indexOf(',') >= 0 || value.indexOf('\n') >= 0) {
            throw new IllegalArgumentException("field must not contain a comma or newline: " + value);
        }
        return value;
    }
}
