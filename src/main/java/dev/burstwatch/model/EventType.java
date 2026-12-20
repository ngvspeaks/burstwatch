package dev.burstwatch.model;

/** The kind of activity a log line records. */
public enum EventType {
    /** A plain HTTP request. */
    REQUEST,
    /** A login attempt; status 2xx means success, anything else is a failure. */
    LOGIN,
    /** An account sign-up; status 2xx means the account was created. */
    SIGNUP,
    /** A read of a single data record (for example GET /api/records/{id}). */
    RECORD_READ
}
