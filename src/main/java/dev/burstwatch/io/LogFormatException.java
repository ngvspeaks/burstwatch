package dev.burstwatch.io;

/** Thrown when a log file does not match the expected CSV format. */
public class LogFormatException extends RuntimeException {
    public LogFormatException(String message) {
        super(message);
    }

    public LogFormatException(String message, Throwable cause) {
        super(message, cause);
    }
}
