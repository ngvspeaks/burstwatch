package dev.burstwatch.rules;

import dev.burstwatch.model.LogEvent;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.function.ToIntFunction;

/** Finds the highest-scoring time window in a sorted list of events. */
final class SlidingWindow {

    private SlidingWindow() {
    }

    /**
     * Slides a window of length {@code length} so that it starts at each event in turn,
     * scores the events inside it, and returns the best-scoring window. Ties keep the
     * earliest window, so results are deterministic.
     *
     * <p>Cost is O(n × events per window), which is fine for the log sizes this tool targets.
     *
     * @param events sorted by time
     * @return the best window, or empty if {@code events} is empty
     */
    static Optional<List<LogEvent>> best(List<LogEvent> events, Duration length,
                                         ToIntFunction<List<LogEvent>> score) {
        List<LogEvent> best = null;
        int bestScore = Integer.MIN_VALUE;
        int end = 0;
        for (int start = 0; start < events.size(); start++) {
            Instant limit = events.get(start).time().plus(length);
            if (end < start) {
                end = start;
            }
            while (end < events.size() && events.get(end).time().isBefore(limit)) {
                end++;
            }
            List<LogEvent> window = events.subList(start, end);
            int s = score.applyAsInt(window);
            if (s > bestScore) {
                bestScore = s;
                best = window;
            }
        }
        return Optional.ofNullable(best).map(List::copyOf);
    }
}
