# SOC Log Analyzer & Threat Indicator Triage

A lightweight, zero-dependency Python CLI tool for parsing authentication logs, detecting brute-force bursts over a sliding window, correlating post-burst successful logins, enriching source IPs against local block/allow lists, and exporting triage reports in Markdown or JSON.

## Features

- **Resilient Log Parsing:** Parses structured authentication events into UTC timestamps and separates malformed lines instead of crashing.
- **Sliding-Window Brute-Force Detection:** Identifies source IPs reaching a configurable failed-login threshold within a rolling time window.
- **Compromise Correlation:** Flags successful authentication events from an alerting IP shortly after a brute-force burst ends.
- **Local Threat & Allowlist Enrichment:** Cross-references flagged IPs against `data/known_bad_ips.txt` and `data/allowlist_ips.txt` to assign severity (`HIGH`, `MEDIUM`, or `LOW (ALLOWLISTED)`).
- **Dual Output Formats:** Generates analyst-friendly Markdown (`reports/triage_report.md`) or structured JSON (`reports/triage_report.json`).

## Project Structure

```text
soc-log-analyzer/
├── data/
│   ├── allowlist_ips.txt
│   └── known_bad_ips.txt
├── reports/
├── sample_logs/
│   └── auth.log
├── tests/
│   └── test_analyzer.py
├── analyzer.py
└── README.md
```
