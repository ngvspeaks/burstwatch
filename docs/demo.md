# 40-second terminal demo

A script for a short screen recording (asciinema, OBS, or the OS screen recorder).
Every command and every line of output below was produced by running it against
this repository; nothing is mocked.

## Before you record

- Java 21 and Maven 3.9+ on the `PATH`.
- Run `mvn -q package` once beforehand so Maven's dependencies are already downloaded.
  Then the build in the recording takes a few seconds instead of downloading.
- Terminal at least 130 columns wide so the report lines don't wrap; a large font.
- Start in the repository root with a clean screen: `clear`.

## Script

| Time | Type this | What viewers see |
|---|---|---|
| 0–3 s | *(nothing; let the title or prompt sit)* | empty prompt in the repo |
| 3–12 s | `mvn -B clean package \| grep -E '^\[INFO\] (Tests run: [0-9]+, Failures: [0-9]+, Errors: [0-9]+, Skipped: [0-9]+$\|BUILD)'` | the test summary and `BUILD SUCCESS` |
| 12–17 s | `java -jar target/burstwatch.jar generate demo.csv` | `wrote 2141 synthetic events to demo.csv (seed 42)` |
| 17–21 s | `head -3 demo.csv` | the CSV header and two normal-user lines |
| 21–40 s | `java -jar target/burstwatch.jar analyze demo.csv` | the ranked report; hold still for the last ~12 s so it can be read |

Copy-paste version:

```sh
clear
mvn -B clean package | grep -E '^\[INFO\] (Tests run: [0-9]+, Failures: [0-9]+, Errors: [0-9]+, Skipped: [0-9]+$|BUILD)'
java -jar target/burstwatch.jar generate demo.csv
head -3 demo.csv
java -jar target/burstwatch.jar analyze demo.csv
```

## Expected output

```
$ mvn -B clean package | grep -E '^\[INFO\] (Tests run: [0-9]+, Failures: [0-9]+, Errors: [0-9]+, Skipped: [0-9]+$|BUILD)'
[INFO] Tests run: 50, Failures: 0, Errors: 0, Skipped: 0
[INFO] BUILD SUCCESS
$ java -jar target/burstwatch.jar generate demo.csv
wrote 2141 synthetic events to demo.csv (seed 42)
$ head -3 demo.csv
time,ip,user_agent,method,path,status,username,event_type
2026-12-01T09:01:20Z,192.0.2.38,Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148,POST,/login,200,user29,LOGIN
2026-12-01T09:01:23.046Z,192.0.2.38,Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148,GET,/projects/new,200,user29,REQUEST
$ java -jar target/burstwatch.jar analyze demo.csv
burstwatch: 2141 events from 49 sources, 2026-12-01T09:01:20Z to 2026-12-01T10:35:31.900Z
3 sources matched at least one rule.

#1  203.0.113.50  3 rules, 607 evidence events
    first seen 2026-12-01T10:10:00Z, last seen 2026-12-01T10:13:44.603Z
    - request-burst          400 requests in 7.98 s (limit 120 per 10 s)
                             2026-12-01T10:10:00Z to 2026-12-01T10:10:07.980Z, 400 events
    - path-enumeration       111 distinct paths returned 403/404 within 57.81 s; 93% of 120 requests failed
                             2026-12-01T10:10:20Z to 2026-12-01T10:11:17.813Z, 111 events
    - password-spray         96 failed logins across 60 distinct usernames within 116.24 s (1.6 attempts per username)
                             2026-12-01T10:11:48.368Z to 2026-12-01T10:13:44.603Z, 96 events

#2  203.0.113.77  2 rules, 24 evidence events
    first seen 2026-12-01T10:25:00.042Z, last seen 2026-12-01T10:25:04.995Z
    - rapid-signup           12 successful sign-ups within 4.95 s
                             2026-12-01T10:25:00.042Z to 2026-12-01T10:25:04.995Z, 12 events
    - suspicious-user-agent  12 events with a user agent containing 'artex' from the configured list (e.g. "artex-agent/1.0")
                             2026-12-01T10:25:00.042Z to 2026-12-01T10:25:04.995Z, 12 events

#3  198.51.100.200  1 rule, 300 evidence events
    first seen 2026-12-01T10:35:02Z, last seen 2026-12-01T10:35:31.900Z
    - bulk-read              account 'user07' read 300 records within 29.90 s (300 from this source)
                             2026-12-01T10:35:02Z to 2026-12-01T10:35:31.900Z, 300 events
```

The run is deterministic: seed 42 always gives the same 2,141 events and the same report.

## Optional extras (if you have more time)

```sh
java -jar target/burstwatch.jar analyze demo.csv --json | head -20   # machine-readable output
java -jar target/burstwatch.jar generate demo-7.csv 7 && java -jar target/burstwatch.jar analyze demo-7.csv   # another seed
```

## Talking points (for captions or voice-over)

- Six small rules count speed and breadth per source: bursts, enumeration, spraying,
  rapid sign-ups, bulk reads, listed tool names in user agents.
- The two "busy human" cases in the log (rapid clicking, three failed logins) are not flagged.
- All data is synthetic, from documentation IP ranges. This is a demo, not a production IDS.
