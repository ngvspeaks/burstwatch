# burstwatch

A small, deterministic command-line tool, written in Java 21, that reads web and auth
logs and flags **automation-style** behaviour: request bursts, path enumeration,
password spraying, rapid sign-ups, bulk record reads and listed tool names in user agents.

It is a rules-based demo with a built-in synthetic log generator, so you can try it
without any real data.

## The problem

Public reporting in late 2026 (see [Sources](#sources)) describes intrusion activity
driven by automated, AI-assisted tooling. The indicators it lists are about **speed and
breadth** more than any single bad request:

- bursts of reconnaissance traffic and rapid API querying
- accounts created within seconds of each other
- password spraying against login endpoints
- bulk access to records
- known tool names in user agents

Each one is easy to see in an ordinary access log if you count the right things over
a short time window. burstwatch does that counting with six small rules and prints a
ranked list of the sources that matched.

## How it works

```mermaid
flowchart LR
    CSV["log CSV"] --> Parser["CsvLogParser<br/>(LogEvent records)"]
    Parser --> Rules["Rules<br/>request-burst · path-enumeration<br/>password-spray · rapid-signup<br/>bulk-read · suspicious-user-agent"]
    Thresholds["Thresholds<br/>(defaults or .properties)"] --> Rules
    Rules --> Findings["Findings<br/>rule, source, first/last seen,<br/>evidence count, reason"]
    Findings --> Analyzer["Analyzer<br/>group by source IP, rank"]
    Analyzer --> Report["Ranked report<br/>text or --json"]
```

1. **Parse.** `CsvLogParser` turns each line into an immutable `LogEvent` record and
   fails with a line number on malformed input.
2. **Evaluate rules.** Each rule filters the events it cares about, groups them (by
   source IP, or by account for `bulk-read`) and slides a time window that starts at
   each event in turn. It keeps the strongest window, with ties going to the earliest,
   so the same log always gives the same findings.
3. **Report findings.** A rule that crosses its threshold emits a `Finding`: rule name,
   source IP, first and last seen, evidence count and a plain-English reason.
4. **Rank.** The `Analyzer` groups findings by source and sorts sources by number of
   distinct rules triggered, then by total evidence. The report prints only what is in
   the log.

## CSV format

One header line, exactly:

```
time,ip,user_agent,method,path,status,username,event_type
```

| Field | Notes |
|---|---|
| `time` | ISO-8601 UTC instant, e.g. `2026-12-01T10:25:00.042Z` |
| `ip` | source address |
| `user_agent` | may be empty |
| `method`, `path` | HTTP method and path |
| `status` | HTTP status code; for `LOGIN` and `SIGNUP`, 2xx means success |
| `username` | may be empty |
| `event_type` | `REQUEST`, `LOGIN`, `SIGNUP` or `RECORD_READ` (case-insensitive) |

Fields must not contain commas; there is no quoting. Blank lines are skipped.

```
2026-12-01T09:01:20Z,192.0.2.38,Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148,POST,/login,200,user29,LOGIN
```

## Rules and default thresholds

| Rule | Counts | Flags when (defaults) | Property keys |
|---|---|---|---|
| `request-burst` | all events per source IP | ≥ 120 events in a 10 s window | `burst.window.seconds`, `burst.min.events` |
| `path-enumeration` | `REQUEST` events per source IP | ≥ 40 distinct paths returned 403/404 within 300 s **and** ≥ 60% of that source's requests in the window were 403/404 | `enumeration.window.seconds`, `enumeration.min.distinct.paths`, `enumeration.min.error.share` |
| `password-spray` | failed `LOGIN` events per source IP | ≥ 20 distinct usernames within 600 s **and** ≤ 3.0 failed attempts per username on average | `spray.window.seconds`, `spray.min.usernames`, `spray.max.attempts.per.username` |
| `rapid-signup` | successful `SIGNUP` events per source IP | ≥ 5 within 10 s | `signup.window.seconds`, `signup.min.count` |
| `bulk-read` | `RECORD_READ` events per account | ≥ 100 within 60 s; reported against each source IP that contributed reads | `bulkread.window.seconds`, `bulkread.min.count` |
| `suspicious-user-agent` | events per source IP | user agent contains `artex`, `cairn`, `pentagi` or `hexstrike` (case-insensitive substring) | `useragent.suspicious` (comma-separated) |

All thresholds live in one `Thresholds` record. Override any of them with a
`.properties` file passed as `--thresholds <file>`; keys you leave out keep their
defaults, and unknown keys or bad values are rejected. See
[`examples/thresholds.properties`](examples/thresholds.properties).

## How to run

Requires Java 21 and Maven 3.9+.

```sh
# build: compiles, runs the tests, writes target/burstwatch.jar
mvn clean package

# generate a synthetic log (default seed 42; pass another number to change it)
java -jar target/burstwatch.jar generate demo.csv
java -jar target/burstwatch.jar generate demo-7.csv 7

# analyze it
java -jar target/burstwatch.jar analyze demo.csv
java -jar target/burstwatch.jar analyze demo.csv --json
java -jar target/burstwatch.jar analyze demo.csv --thresholds examples/thresholds.properties
```

Exit codes: `0` success, `1` unreadable or malformed input, `2` usage error.

### The synthetic log

`generate` writes an entirely made-up log. The same seed always gives byte-identical output.

- **Normal traffic:** 40 users on 192.0.2.10–49, each logging in and then making 15–40
  requests with irregular 2–120 s gaps, plus 4 ordinary sign-ups minutes apart.
- **Busy humans who should not be flagged:** 192.0.2.60 clicks 25 times in about 9 s;
  192.0.2.61 fails three logins on its own username, then succeeds.
- **Attack phase A, 203.0.113.50:** 400 requests in 8 s, then 120 probe paths (mostly
  403/404), then failed logins across 60 usernames with 1–2 attempts each.
- **Attack phase B, 203.0.113.77, user agent `artex-agent/1.0`:** 12 sign-ups within 6 s.
- **Attack phase C, 198.51.100.200:** an ordinary account reads 300 records in 30 s.

All addresses are from the RFC 5737 documentation ranges. No real people, systems or
traffic are represented.

## Example output

Real output from `mvn clean package` followed by the demo commands, unedited:

```
$ mvn clean package
...
[INFO] Tests run: 50, Failures: 0, Errors: 0, Skipped: 0
[INFO] BUILD SUCCESS

$ java -jar target/burstwatch.jar generate demo.csv
wrote 2141 synthetic events to demo.csv (seed 42)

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

The three attack sources are flagged, ranked by distinct rules. None of the 46
192.0.2.x sources, including the two busy-human cases, is flagged. A source's evidence
total is the sum across its rules, so 607 for 203.0.113.50 is 400 + 111 + 96.

## Tests

`mvn test` runs 50 JUnit 5 tests:

- **Each rule** has a positive case and at least one negative case. The negatives
  include the busy-human cases (25 clicks in 10 s; three failed logins on one
  username), a shared address with many successful logins, heavy guessing at few
  accounts (brute force, not spraying), sign-ups minutes apart, failed sign-ups, and
  many record reads spread over an hour.
- **End to end:** generates seed 42 to a file, parses it back, analyzes it with default
  thresholds and asserts that exactly 203.0.113.50, 203.0.113.77 and 198.51.100.200 are
  flagged, in that order, with the expected rules, and that no 192.0.2.x source is.
- **Parser, generator, thresholds and CLI:** header and field validation with line
  numbers, seed reproducibility, CSV round-trip, phase sizes and timings, properties
  overrides, `--json` validity and exit codes.

## Limits

- **This is a rules-based demo on synthetic data, not a production IDS.** It has only
  been run against the logs its own generator produces and the hand-written test cases.
- **It will miss slow and distributed attacks.** Every rule counts per source IP (or per
  account) inside a fixed window. Activity spread across many addresses, or slowed down
  to stay under a threshold, will not be flagged.
- **Thresholds need tuning on real traffic.** The defaults were chosen to separate the
  synthetic attack from the synthetic normal users. They have not been calibrated against
  any real environment.
- **It can produce false positives.** Many users behind one shared NAT or proxy address
  look like a single source; load tests, monitoring checks, crawlers and batch exports
  can trip the burst, enumeration or bulk-read rules.
- **User agents are trivially spoofed.** A `suspicious-user-agent` match only means the
  string appeared in the log.
- **No accuracy figures are claimed.** There is no measured detection or false-positive
  rate. The only results are the test run and the demo output shown above.
- It does not detect, attribute or claim to cover any specific real-world campaign or tool.

## Sources

- The Hacker News, *FBI warns hackers are using autonomous AI*:
  <https://thehackernews.com/2026/12/fbi-warns-hackers-are-using-autonomous.html>
- Cybersecurity Dive, on the CrowdStrike report on agentic AI cyberattacks:
  <https://www.cybersecuritydive.com/news/agentic-ai-cyberattacks-harnesses-crowdstrike/833714/>

The rule ideas follow the indicators described in that public reporting. The default
user-agent list is a set of tool names mentioned in public reporting and is configurable.

## Project layout

```
src/main/java/dev/burstwatch/
  model/     LogEvent, EventType
  io/        CsvLogParser, CsvLogWriter, LogFormatException
  generate/  SyntheticLogGenerator
  rules/     Rule (sealed), RequestBurstRule, PathEnumerationRule, PasswordSprayRule,
             RapidSignupRule, BulkReadRule, SuspiciousUserAgentRule, Thresholds, Finding
  report/    Analyzer, Analysis, SourceReport, TextReport, JsonReport
  cli/       Main
docs/demo.md               script for a short terminal recording
examples/thresholds.properties
```

Dependencies: Jackson (`jackson-databind`, for `--json`) and JUnit 5 (tests only).
