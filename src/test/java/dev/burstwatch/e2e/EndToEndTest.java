package dev.burstwatch.e2e;

import dev.burstwatch.generate.SyntheticLogGenerator;
import dev.burstwatch.io.CsvLogParser;
import dev.burstwatch.io.CsvLogWriter;
import dev.burstwatch.model.LogEvent;
import dev.burstwatch.report.Analysis;
import dev.burstwatch.report.Analyzer;
import dev.burstwatch.report.SourceReport;
import dev.burstwatch.rules.Thresholds;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

/** Generates the seed-42 demo log on disk, reads it back and analyses it with default thresholds. */
class EndToEndTest {

    @Test
    void flagsTheThreeAttackSourcesAndNoNormalUser(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("demo.csv");
        new CsvLogWriter().write(file, SyntheticLogGenerator.generate(42));
        List<LogEvent> events = new CsvLogParser().parse(file);

        Analysis analysis = new Analyzer(Thresholds.defaults()).analyze(events);
        Map<String, SourceReport> flagged = analysis.sources().stream()
                .collect(Collectors.toMap(SourceReport::source, Function.identity()));

        assertEquals(List.of(SyntheticLogGenerator.SCANNER_IP, SyntheticLogGenerator.SIGNUP_BOT_IP,
                        SyntheticLogGenerator.BULK_READER_IP),
                analysis.sources().stream().map(SourceReport::source).toList(),
                "ranked by distinct rules");

        assertEquals(List.of("request-burst", "path-enumeration", "password-spray"),
                flagged.get(SyntheticLogGenerator.SCANNER_IP).rules());
        assertEquals(List.of("rapid-signup", "suspicious-user-agent"),
                flagged.get(SyntheticLogGenerator.SIGNUP_BOT_IP).rules());
        assertEquals(List.of("bulk-read"), flagged.get(SyntheticLogGenerator.BULK_READER_IP).rules());

        assertTrue(flagged.keySet().stream().noneMatch(ip -> ip.startsWith(SyntheticLogGenerator.NORMAL_PREFIX)),
                "no 192.0.2.x source may be flagged: " + flagged.keySet());
    }
}
