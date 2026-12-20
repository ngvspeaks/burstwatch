package dev.burstwatch.rules;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.*;

class ThresholdsTest {

    @Test
    void emptyPropertiesGiveDefaults() {
        assertEquals(Thresholds.defaults(), Thresholds.fromProperties(new Properties()));
    }

    @Test
    void fileOverridesOnlyTheKeysItSets(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("t.properties");
        Files.writeString(file, """
                # stricter burst detection
                burst.window.seconds = 5
                burst.min.events = 50
                useragent.suspicious = artex, my-scanner
                """);

        Thresholds t = Thresholds.load(file);

        assertEquals(Duration.ofSeconds(5), t.burstWindow());
        assertEquals(50, t.burstMinEvents());
        assertEquals(List.of("artex", "my-scanner"), t.suspiciousUserAgents());
        assertEquals(Thresholds.defaults().signupMinCount(), t.signupMinCount());
    }

    @Test
    void rejectsUnknownKeysAndBadValues() {
        Properties typo = new Properties();
        typo.setProperty("burst.min.event", "10");
        assertThrows(IllegalArgumentException.class, () -> Thresholds.fromProperties(typo));

        Properties notNumber = new Properties();
        notNumber.setProperty("signup.min.count", "five");
        assertThrows(IllegalArgumentException.class, () -> Thresholds.fromProperties(notNumber));

        Properties outOfRange = new Properties();
        outOfRange.setProperty("enumeration.min.error.share", "1.5");
        assertThrows(IllegalArgumentException.class, () -> Thresholds.fromProperties(outOfRange));
    }
}
