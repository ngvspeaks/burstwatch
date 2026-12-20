package dev.burstwatch.cli;

import dev.burstwatch.generate.SyntheticLogGenerator;
import dev.burstwatch.io.CsvLogWriter;
import dev.burstwatch.model.LogEvent;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Path;
import java.util.List;

/** Command-line entry point. */
public final class Main {

    static final long DEFAULT_SEED = 42L;

    private static final String USAGE = """
            usage:
              burstwatch generate <out.csv> [seed]   write a synthetic demo log (default seed 42)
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
                case "-h", "--help", "help" -> {
                    out.print(USAGE);
                    yield 0;
                }
                default -> {
                    err.println("unknown command: " + args[0]);
                    err.print(USAGE);
                    yield 2;
                }
            };
        } catch (IOException e) {
            err.println("error: " + e.getMessage());
            return 1;
        }
    }

    private static int generate(String[] args, PrintStream out, PrintStream err) throws IOException {
        if (args.length < 2 || args.length > 3) {
            err.print(USAGE);
            return 2;
        }
        long seed = DEFAULT_SEED;
        if (args.length == 3) {
            try {
                seed = Long.parseLong(args[2]);
            } catch (NumberFormatException e) {
                err.println("seed must be a whole number: " + args[2]);
                return 2;
            }
        }
        List<LogEvent> events = SyntheticLogGenerator.generate(seed);
        Path file = Path.of(args[1]);
        new CsvLogWriter().write(file, events);
        out.printf("wrote %d synthetic events to %s (seed %d)%n", events.size(), file, seed);
        return 0;
    }
}
