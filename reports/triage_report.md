# SOC Log Triage Report

- **Source Log:** `sample_logs\auth.log`
- **Parsed Events:** 8
- **Malformed Lines:** 0
- **Brute-Force Alerts:** 1

## Flagged Indicators & Enrichment

### IP `203.0.113.45` — Severity: **HIGH**

- **Burst Failures:** 4 failures within 120s (2026-12-16T08:05:01+00:00 to 2026-12-16T08:05:44+00:00)
- **Total Failed Attempts:** 4
- **Targeted Users:** admin
- **Threat Context:** Matched `known_bad_ips.txt`
