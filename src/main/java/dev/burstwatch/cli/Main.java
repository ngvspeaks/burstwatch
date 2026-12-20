package dev.burstwatch.cli;

import dev.burstwatch.generate.SyntheticLogGenerator;
import dev.burstwatch.io.CsvLogParser;
import dev.burstwatch.io.CsvLogWriter;
import dev.burstwatch.io.LogFormatException;
import dev.burstwatch.model.LogEvent;
import dev.burstwatch.report.Analysis;
import dev.burstwatch.report.Analyzer;
import dev.burstwatch.report.JsonReport;
import dev.burstwatch.report.TextReport;
import dev.burstwatch.rules.Thresholds;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.List;

/** Command-line entry point. */
public final class Main {

    static final long DEFAULT_SEED = 42L;

    private static final String USAGE = """
            usage:
              burstwatch generate <out.csv> [seed]
                  write a synthetic demo log (default seed 42)
              burstwatch analyze <log.csv> [--json] [--thresholds <file.properties>]
                  rank sources by the rules they trigger
            """;

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err));
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        if (args.length == 0) {
            err.print(USAGE);
            return 2;
        }
        try {
            return switch (args[0]) {
                case "generate" -> generate(args, out, err);
                case "analyze" -> analyze(args, out, err);
                case "-h", "--help", "help" -> {
                    out.print(USAGE);
                    yield 0;
                }
                default -> usage(err, "unknown command: " + args[0]);
            };
        } catch (NoSuchFileException e) {
            err.println("error: file not found: " + e.getFile());
            return 1;
        } catch (IOException | LogFormatException | IllegalArgumentException e) {
            err.println("error: " + e.getMessage());
            return 1;
        }
    }

    private static int generate(String[] args, PrintStream out, PrintStream err) throws IOException {
        if (args.length < 2 || args.length > 3) {
            return usage(err, null);
        }
        long seed = DEFAULT_SEED;
        if (args.length == 3) {
            try {
                seed = Long.parseLong(args[2]);
            } catch (NumberFormatException e) {
                return usage(err, "seed must be a whole number: " + args[2]);
            }
        }
        List<LogEvent> events = SyntheticLogGenerator.generate(seed);
        Path file = Path.of(args[1]);
        new CsvLogWriter().write(file, events);
        out.printf("wrote %d synthetic events to %s (seed %d)%n", events.size(), file, seed);
        return 0;
    }

    private static int analyze(String[] args, PrintStream out, PrintStream err) throws IOException {
        Path log = null;
        Path thresholdsFile = null;
        boolean json = false;
        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--json" -> json = true;
                case "--thresholds" -> {
                    if (++i >= args.length) {
                        return usage(err, "--thresholds needs a file");
                    }
                    thresholdsFile = Path.of(args[i]);
                }
                default -> {
                    if (args[i].startsWith("--") || log != null) {
                        return usage(err, "unexpected argument: " + args[i]);
                    }
                    log = Path.of(args[i]);
                }
            }
        }
        if (log == null) {
            return usage(err, "missing log file");
        }
        Thresholds thresholds = thresholdsFile == null ? Thresholds.defaults() : Thresholds.load(thresholdsFile);
        Analysis analysis = new Analyzer(thresholds).analyze(new CsvLogParser().parse(log));
        if (json) {
            new JsonReport().print(analysis, out);
        } else {
            new TextReport().print(analysis, out);
        }
        return 0;
    }

    private static int usage(PrintStream err, String problem) {
        if (problem != null) {
            err.println(problem);
        }
        err.print(USAGE);
        return 2;
    }
}
