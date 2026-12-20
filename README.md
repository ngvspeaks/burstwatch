# burstwatch

A small, deterministic command-line tool that reads web and auth logs and flags
**automation-style** behaviour: the speed, breadth and regularity that scripted or
AI-agent-driven tooling tends to show and people usually don't.

It is a portfolio project. It is intentionally simple: six readable rules, one
thresholds file, no machine learning, no network access. It ships with a synthetic
log generator so you can try it without any real data.

## Quick start

Requires Java 21 and Maven.

```sh
mvn package                                   # builds and runs the tests
java -jar target/burstwatch.jar generate demo.csv      # synthetic log, seed 42
java -jar target/burstwatch.jar analyze demo.csv       # ranked text report
java -jar target/burstwatch.jar analyze demo.csv --json
java -jar target/burstwatch.jar analyze demo.csv --thresholds examples/thresholds.properties
```

Example output (seed 42, trimmed):

```
burstwatch: 2141 events from 49 sources, 2026-12-01T09:01:20Z to 2026-12-01T10:35:31.900Z
3 sources matched at least one rule.

#1  203.0.113.50  3 rules, 607 evidence events
    - request-burst          400 requests in 7.98 s (limit 120 per 10 s)
    - path-enumeration       111 distinct paths returned 403/404 within 57.81 s; 93% of 120 requests failed
    - password-spray         96 failed logins across 60 distinct usernames within 116.24 s (1.6 attempts per username)

#2  203.0.113.77  2 rules, 24 evidence events
    - rapid-signup           12 successful sign-ups within 4.95 s
    - suspicious-user-agent  12 events with a user agent containing 'artex' from the configured list (e.g. "artex-agent/1.0")

#3  198.51.100.200  1 rule, 300 evidence events
    - bulk-read              account 'user07' read 300 records within 29.90 s (300 from this source)
```

Sources are ranked by the number of distinct rules they triggered, then by evidence.
The report only states what is in the log. A source's evidence total is the sum
across its rules, so one event can be counted by more than one rule.

## Log format

CSV with this exact header. Times are ISO-8601 UTC; fields never contain commas.

```
time,ip,user_agent,method,path,status,username,event_type
2026-12-01T10:25:00.042Z,203.0.113.77,artex-agent/1.0,POST,/signup,201,acct5582,SIGNUP
```

`event_type` is one of `REQUEST`, `LOGIN`, `SIGNUP`, `RECORD_READ`.
For `LOGIN` and `SIGNUP`, a 2xx status means success. `username` may be empty.

## Rules

| Rule | Looks at | Flags when (defaults) |
|---|---|---|
| `request-burst` | all events per source IP | ≥ 120 events in any 10 s window |
| `path-enumeration` | requests per source IP | ≥ 40 distinct paths returning 403/404 within 5 min, and ≥ 60% of the source's requests in that window failed |
| `password-spray` | failed logins per source IP | ≥ 20 distinct usernames within 10 min, averaging ≤ 3 attempts per username |
| `rapid-signup` | successful sign-ups per source IP | ≥ 5 within 10 s |
| `bulk-read` | record reads per account | ≥ 100 within 60 s (reported against each source IP that contributed) |
| `suspicious-user-agent` | user agent per source IP | contains `artex`, `cairn`, `pentagi` or `hexstrike` (case-insensitive) |

Every rule uses a sliding window that starts at each event in turn and keeps the
strongest window, with ties resolved to the earliest, so results are reproducible.
All numbers live in the `Thresholds` record and can be overridden with a
`.properties` file (see [`examples/thresholds.properties`](examples/thresholds.properties)).
Unknown keys are rejected so typos don't silently fall back to defaults.

The defaults are deliberately set well above "busy human" activity. The generator
includes two such cases that must not be flagged, and the tests check this:
someone clicking about 25 times in 10 seconds, and someone who fails three logins
on their own username before getting it right.

## Synthetic data

`generate <out.csv> [seed]` writes a fully synthetic log: about 40 ordinary users,
the two busy-human cases, and a phased attack:

- **A** `203.0.113.50`: a burst of 400 requests in 8 s, then about 120 probe paths
  (mostly 404/403), then a password spray across 60 usernames, 1–2 attempts each.
- **B** `203.0.113.77` with user agent `artex-agent/1.0`: 12 sign-ups within 6 s.
- **C** `198.51.100.200`: an ordinary account reading 300 records in 30 s.

All addresses are from the RFC 5737 documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24). All usernames, paths and timings are invented.
The same seed always produces byte-identical output.

## Background

The rule ideas come from public reporting on indicators of automated, AI-assisted
intrusion activity: a December 2026 FBI public service announcement as reported by
The Hacker News (bursts of reconnaissance and rapid API querying, accounts created
seconds apart, password spraying, bulk record access, and tool names such as "artex"
in user agents), and tool names published by CISA (Cairn, PentAGI, HexStrike).

## Limitations

- burstwatch spots **patterns**, not actors. It does not detect, attribute or claim
  to cover any specific real-world campaign or tool.
- User agents are trivially spoofed; a user-agent match only means the string appeared.
- Attackers who spread activity across many IPs or slow down below the thresholds
  will not be flagged. Shared addresses (NAT, proxies) can make several people look
  like one source.
- Windowing is O(n × events per window), which is fine for the small-to-medium files this tool is aimed at.

## Development

```sh
mvn test
```

Dependencies: Jackson (JSON output) and JUnit 5 (tests). Layout:

```
model/     LogEvent, EventType
io/        CsvLogParser, CsvLogWriter
generate/  SyntheticLogGenerator
rules/     Rule (sealed), six rules, Thresholds, Finding
report/    Analyzer, SourceReport, TextReport, JsonReport
cli/       Main
```
