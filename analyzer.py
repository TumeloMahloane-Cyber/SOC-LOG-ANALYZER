import argparse
import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

LOG_PATTERN = re.compile(
    r"^(?P<ts>\S+)\s+user=(?P<user>\S+)\s+ip=(?P<ip>\S+)\s+status=(?P<status>\S+)\s+service=(?P<service>\S+)$"
)


def parse_timestamp(ts_str: str) -> datetime:
    """Parse ISO-8601 UTC timestamp (ending in Z or offset)."""
    normalized = ts_str.replace("Z", "+00:00")
    return datetime.fromisoformat(normalized).astimezone(timezone.utc)


def load_ip_set(filepath: Path) -> set[str]:
    """Load non-empty, non-comment IP addresses from a text file."""
    if not filepath.exists():
        return set()
    ips = set()
    for line in filepath.read_text(encoding="utf-8").splitlines():
        cleaned = line.strip()
        if cleaned and not cleaned.startswith("#"):
            ips.add(cleaned)
    return ips


def parse_logs(log_path: Path) -> tuple[list[dict], list[str]]:
    """Parse valid log entries and record any malformed lines."""
    events = []
    malformed = []

    for line_num, raw_line in enumerate(log_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        match = LOG_PATTERN.match(line)
        if not match:
            malformed.append(f"Line {line_num}: {line}")
            continue
        data = match.groupdict()
        try:
            data["dt"] = parse_timestamp(data["ts"])
        except ValueError:
            malformed.append(f"Line {line_num} (bad timestamp): {line}")
            continue
        events.append(data)

    return events, malformed


def detect_brute_force(events: list[dict], threshold: int, window_seconds: int) -> list[dict]:
    """Flag IPs with at least `threshold` FAILED attempts within `window_seconds`."""
    failed_by_ip: dict[str, list[datetime]] = defaultdict(list)
    users_by_ip: dict[str, set[str]] = defaultdict(set)

    for ev in events:
        if ev["status"].upper() == "FAILED":
            failed_by_ip[ev["ip"]].append(ev["dt"])
            users_by_ip[ev["ip"]].add(ev["user"])

    alerts = []
    for ip, times in failed_by_ip.items():
        times.sort()
        left = 0
        max_burst = 0
        burst_start = times[0]
        burst_end = times[0]

        for right in range(len(times)):
            while (times[right] - times[left]).total_seconds() > window_seconds:
                left += 1
            count = right - left + 1
            if count > max_burst:
                max_burst = count
                burst_start = times[left]
                burst_end = times[right]

        if max_burst >= threshold:
            alerts.append(
                {
                    "ip": ip,
                    "failed_attempts_in_window": max_burst,
                    "total_failed": len(times),
                    "window_seconds": window_seconds,
                    "start_utc": burst_start.isoformat(),
                    "end_utc": burst_end.isoformat(),
                    "burst_end_dt": burst_end,
                    "targeted_users": sorted(users_by_ip[ip]),
                }
            )

    return alerts


def detect_post_burst_success(
    events: list[dict],
    alerts: list[dict],
    followup_window_seconds: int = 300,
) -> list[dict]:
    """Flag successful logins from an alert IP occurring after a brute-force burst."""
    success_by_ip: dict[str, list[dict]] = defaultdict(list)
    for ev in events:
        if ev["status"].upper() == "SUCCESS":
            success_by_ip[ev["ip"]].append(ev)

    compromise_leads = []
    for alert in alerts:
        ip = alert["ip"]
        burst_end: datetime = alert["burst_end_dt"]

        for succ in success_by_ip.get(ip, []):
            delta = (succ["dt"] - burst_end).total_seconds()
            if 0 <= delta <= followup_window_seconds:
                compromise_leads.append(
                    {
                        "ip": ip,
                        "user": succ["user"],
                        "service": succ["service"],
                        "login_time_utc": succ["dt"].isoformat(),
                        "seconds_after_burst_end": int(delta),
                        "followup_window_seconds": followup_window_seconds,
                    }
                )

    return compromise_leads


def enrich_alerts(alerts: list[dict], bad_ips: set[str], allow_ips: set[str]) -> list[dict]:
    """Attach threat intelligence context and severity ratings to alerts."""
    enriched = []
    for alert in alerts:
        ip = alert["ip"]
        in_bad = ip in bad_ips
        in_allow = ip in allow_ips

        if in_bad and not in_allow:
            risk = "HIGH"
        elif not in_allow:
            risk = "MEDIUM"
        else:
            risk = "LOW (ALLOWLISTED)"

        ti_status = "Matched known_bad_ips.txt" if in_bad else "Not in local bad IP list"
        if in_allow:
            ti_status += "; present in allowlist_ips.txt"

        item = {k: v for k, v in alert.items() if k != "burst_end_dt"}
        item["severity"] = risk
        item["threat_context"] = ti_status
        enriched.append(item)
    return enriched


def build_triage_payload(
    log_path: Path,
    total_events: int,
    malformed: list[str],
    alerts: list[dict],
    compromise_leads: list[dict],
    bad_ips: set[str],
    allow_ips: set[str],
) -> dict:
    """Build structured triage data suitable for JSON export or Markdown rendering."""
    return {
        "source_log": str(log_path),
        "parsed_events": total_events,
        "malformed_lines": malformed,
        "alerts": enrich_alerts(alerts, bad_ips, allow_ips),
        "potential_compromises": compromise_leads,
    }


def render_markdown_report(payload: dict) -> str:
    """Render a clean Markdown triage report from structured triage data."""
    alerts = payload["alerts"]
    compromises = payload["potential_compromises"]
    malformed = payload["malformed_lines"]

    lines = [
        "# SOC Log Triage Report",
        "",
        f"- **Source Log:** `{payload['source_log']}`",
        f"- **Parsed Events:** {payload['parsed_events']}",
        f"- **Malformed Lines:** {len(malformed)}",
        f"- **Brute-Force Alerts:** {len(alerts)}",
        f"- **Potential Compromises (Success After Burst):** {len(compromises)}",
        "",
        "## Flagged Indicators & Enrichment",
        "",
    ]

    if not alerts:
        lines.append("No brute-force bursts met the alert threshold.")
        lines.append("")
    else:
        for alert in alerts:
            lines.extend(
                [
                    f"### IP `{alert['ip']}` — Severity: **{alert['severity']}**",
                    f"- **Burst Failures:** {alert['failed_attempts_in_window']} failures within {alert['window_seconds']}s ({alert['start_utc']} to {alert['end_utc']})",
                    f"- **Total Failed Attempts:** {alert['total_failed']}",
                    f"- **Targeted Users:** {', '.join(alert['targeted_users'])}",
                    f"- **Threat Context:** {alert['threat_context']}",
                    "",
                ]
            )

    lines.extend(["## Post-Brute-Force Success Correlation", ""])
    if not compromises:
        lines.append("No successful logins observed shortly after a flagged brute-force burst.")
        lines.append("")
    else:
        for lead in compromises:
            lines.extend(
                [
                    f"- **CRITICAL LEAD:** IP `{lead['ip']}` logged in as user `{lead['user']}` (`{lead['service']}`) at `{lead['login_time_utc']}` (+{lead['seconds_after_burst_end']}s after burst end).",
                ]
            )
        lines.append("")

    if malformed:
        lines.extend(["## Skipped / Malformed Lines", ""])
        for item in malformed:
            lines.append(f"- `{item}`")
        lines.append("")

    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze auth logs for brute-force patterns, compromises, and enrich IPs.")
    parser.add_argument("--log", type=Path, default=Path("sample_logs/auth.log"), help="Path to log file")
    parser.add_argument("--threshold", type=int, default=3, help="Failed attempts to trigger an alert")
    parser.add_argument("--window", type=int, default=120, help="Sliding time window in seconds")
    parser.add_argument("--followup-window", type=int, default=300, help="Seconds after burst end to watch for SUCCESS")
    parser.add_argument("--format", choices=["md", "json"], default="md", help="Report output format")
    parser.add_argument("--out", type=Path, default=None, help="Output report path (defaults by format)")
    args = parser.parse_args()

    default_out = Path("reports/triage_report.json") if args.format == "json" else Path("reports/triage_report.md")
    out_path = args.out or default_out

    events, malformed = parse_logs(args.log)
    alerts = detect_brute_force(events, threshold=args.threshold, window_seconds=args.window)
    compromises = detect_post_burst_success(events, alerts, followup_window_seconds=args.followup_window)
    bad_ips = load_ip_set(Path("data/known_bad_ips.txt"))
    allow_ips = load_ip_set(Path("data/allowlist_ips.txt"))

    payload = build_triage_payload(args.log, len(events), malformed, alerts, compromises, bad_ips, allow_ips)

    if args.format == "json":
        content = json.dumps(payload, indent=2)
    else:
        content = render_markdown_report(payload)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8")

    print(f"Analyzed {len(events)} events from {args.log}.")
    print(f"Generated {len(alerts)} alert(s) and {len(compromises)} post-burst success lead(s).")
    print(f"Report saved to {out_path}")


if __name__ == "__main__":
    main()