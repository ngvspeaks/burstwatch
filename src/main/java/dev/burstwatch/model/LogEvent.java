package dev.burstwatch.model;

import java.time.Instant;
import java.util.Objects;

/**
 * One line of a web or auth log.
 *
 * @param time      when the event happened (UTC)
 * @param ip        source address
 * @param userAgent client user agent, may be empty
 * @param method    HTTP method
 * @param path      request path
 * @param status    HTTP status code
 * @param username  account involved, empty if none
 * @param type      what kind of event this is
 */
public record LogEvent(
        Instant time,
        String ip,
        String userAgent,
        String method,
        String path,
        int status,
        String username,
        EventType type) {

    public LogEvent {
        Objects.requireNonNull(time, "time");
        Objects.requireNonNull(ip, "ip");
        Objects.requireNonNull(type, "type");
        userAgent = userAgent == null ? "" : userAgent;
        method = method == null ? "" : method;
        path = path == null ? "" : path;
        username = username == null ? "" : username;
    }

    /** True for 2xx statuses. */
    public boolean succeeded() {
        return status >= 200 && status < 300;
    }

    public boolean hasUsername() {
        return !username.isEmpty();
    }
}
