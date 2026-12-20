package dev.burstwatch.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class MainTest {

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    private int run(String... args) {
        out.reset();
        err.reset();
        return Main.run(args, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    private String out() {
        return out.toString(StandardCharsets.UTF_8);
    }

    @Test
    void generateThenAnalyzeText(@TempDir Path dir) {
        String log = dir.resolve("demo.csv").toString();
        assertEquals(0, run("generate", log));
        assertEquals(0, run("analyze", log));
        assertTrue(out().contains("#1  203.0.113.50  3 rules"), out());
        assertFalse(out().contains("192.0.2."), out());
    }

    @Test
    void analyzeJsonIsValidAndRanked(@TempDir Path dir) throws Exception {
        String log = dir.resolve("demo.csv").toString();
        run("generate", log, "42");
        assertEquals(0, run("analyze", log, "--json"));

        JsonNode root = new ObjectMapper().readTree(out());
        assertEquals("203.0.113.50", root.at("/flagged/0/source").asText());
        assertEquals(3, root.at("/flagged/0/rules").size());
        assertEquals(3, root.get("flagged").size());
    }

    @Test
    void badUsageAndMissingFileFailCleanly(@TempDir Path dir) {
        assertEquals(2, run());
        assertEquals(2, run("analyze"));
        assertEquals(2, run("frobnicate"));
        assertEquals(1, run("analyze", dir.resolve("nope.csv").toString()));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("file not found"));
    }
}
