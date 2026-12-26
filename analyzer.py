#!/usr/bin/env python3
"""
SOC Log Analyzer & Brute-Force Detector
========================================
Detect login attacks in authentication logs — the way a SOC analyst does.

Supported log formats (auto-detected):
  * CSV        timestamp,ip,username,status
  * JSON Lines {"timestamp": "...", "ip": "...", "username": "...", "status": "failed"}
  * Linux auth.log / secure (OpenSSH "Failed password" / "Accepted password")

Detections:
  * BRUTE_FORCE              many failures, one user, one IP, short window
  * PASSWORD_SPRAYING        one IP failing against many usernames
  * DISTRIBUTED_BRUTE_FORCE  many IPs attacking one user
  * SUSPICIOUS_SUCCESS       success right after many failures (possible compromise)
  * OFF_HOURS_SUCCESS        successful login in the middle of the night (optional)

Zero dependencies. Python 3.8+.

Examples:
  python analyzer.py sample_data/login_logs.csv
  python analyzer.py /var/log/auth.log --threshold 5 --window 10
  python analyzer.py logs.jsonl --format json --fail-on high
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

__version__ = "2.0.0"

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SUCCESS_WORDS = {"success", "successful", "accepted", "ok", "pass", "passed"}
FAILURE_WORDS = {"failed", "failure", "fail", "denied", "rejected", "invalid"}

# Dec 26 10:15:01 host sshd[1234]: Failed password for admin from 1.2.3.4 port 22 ssh2
# Dec 26 10:15:01 host sshd[1234]: Failed password for invalid user test from 1.2.3.4 ...
# 2026-12-26T10:15:01 host sshd[1234]: Accepted password for ali from 1.2.3.4 ...
SSHD_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"
    r".*sshd\[\d+\]:\s+(?P<result>Failed|Accepted)\s+\w+\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
)


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------

def parse_time(value: str, default_year: int | None = None) -> datetime:
    """Parse common timestamp formats. Raises ValueError if unknown."""
    value = value.strip().replace("T", " ").rstrip("Z")
    # Drop timezone offsets like +05:00 (analysis is relative, not absolute)
    value = re.sub(r"([+-]\d{2}:?\d{2})$", "", value).strip()
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M",
                "%d/%b/%Y:%H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    # Syslog style without year: "Dec 26 10:15:01"
    try:
        dt = datetime.strptime(value, "%b %d %H:%M:%S")
        return dt.replace(year=default_year or datetime.now().year)
    except ValueError:
        pass
    # Unix epoch seconds
    try:
        return datetime.fromtimestamp(float(value))
    except (ValueError, OverflowError, OSError):
        raise ValueError(f"Cannot understand timestamp: {value!r}") from None


def normalise_status(value: str) -> str | None:
    v = str(value).strip().lower()
    if v in SUCCESS_WORDS:
        return "success"
    if v in FAILURE_WORDS:
        return "failed"
    return None


def _event(time, ip, user, status):
    return {"time": time, "ip": str(ip).strip(),
            "user": str(user).strip(), "status": status}


def parse_csv(lines):
    reader = csv.DictReader(lines)
    if not reader.fieldnames:
        return [], 0
    headers = {h.strip().lower(): h for h in reader.fieldnames if h}
    aliases = {
        "timestamp": ["timestamp", "time", "date", "datetime", "@timestamp"],
        "ip": ["ip", "src_ip", "source_ip", "client_ip", "remote_ip"],
        "username": ["username", "user", "account", "login"],
        "status": ["status", "result", "outcome", "action"],
    }
    cols = {}
    for field, names in aliases.items():
        for name in names:
            if name in headers:
                cols[field] = headers[name]
                break
    if len(cols) < 4:
        return [], 0
    rows, skipped = [], 0
    for line in reader:
        try:
            status = normalise_status(line[cols["status"]])
            if status is None:
                skipped += 1
                continue
            rows.append(_event(parse_time(line[cols["timestamp"]]),
                               line[cols["ip"]], line[cols["username"]], status))
        except (ValueError, KeyError, AttributeError):
            skipped += 1
    return rows, skipped


def parse_json_lines(lines):
    rows, skipped = [], 0
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            ts = obj.get("timestamp") or obj.get("time") or obj.get("@timestamp")
            ip = obj.get("ip") or obj.get("src_ip") or obj.get("source_ip")
            user = obj.get("username") or obj.get("user") or obj.get("account")
            status = normalise_status(obj.get("status") or obj.get("result") or "")
            if ts is None or ip is None or user is None or status is None:
                skipped += 1
                continue
            rows.append(_event(parse_time(str(ts)), ip, user, status))
        except (ValueError, TypeError):
            skipped += 1
    return rows, skipped


def parse_auth_log(lines, default_year=None):
    rows, skipped = [], 0
    for line in lines:
        m = SSHD_RE.search(line)
        if not m:
            if "sshd" in line:
                skipped += 1
            continue
        try:
            rows.append(_event(
                parse_time(m.group("ts"), default_year=default_year),
                m.group("ip"), m.group("user"),
                "success" if m.group("result") == "Accepted" else "failed"))
        except ValueError:
            skipped += 1
    return rows, skipped


def load_logs(path, fmt="auto", default_year=None):
    """Load a log file. Returns (rows, skipped_count, detected_format)."""
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        return [], 0, "empty"

    if fmt == "auto":
        first = non_empty[0].strip()
        if first.startswith("{"):
            fmt = "json"
        elif "sshd[" in text[:4000]:
            fmt = "authlog"
        else:
            fmt = "csv"

    if fmt == "json":
        rows, skipped = parse_json_lines(lines)
    elif fmt == "authlog":
        rows, skipped = parse_auth_log(lines, default_year=default_year)
    else:
        rows, skipped = parse_csv(lines)

    rows.sort(key=lambda r: r["time"])
    return rows, skipped, fmt


# --------------------------------------------------------------------------
# Detection
# --------------------------------------------------------------------------

def max_in_window(times, window):
    """Largest number of events inside any sliding time window."""
    best, left = 0, 0
    for right in range(len(times)):
        while times[right] - times[left] > window:
            left += 1
        best = max(best, right - left + 1)
    return best


def detect(rows, threshold=5, window_minutes=10, spray_users=4,
           distributed_ips=3, distributed_failures=10,
           allowlist=None, off_hours=False):
    """Run all detections. Returns alerts sorted by severity."""
    allowlist = set(allowlist or [])
    rows = [r for r in rows if r["ip"] not in allowlist]
    window = timedelta(minutes=window_minutes)
    alerts = []
    failures = [r for r in rows if r["status"] == "failed"]
    successes = [r for r in rows if r["status"] == "success"]

    def add(type_, severity, ip, user, detail, count):
        alerts.append({"type": type_, "severity": severity, "ip": ip,
                       "user": user, "detail": detail, "count": count})

    # 1) Brute force: same IP + same user
    by_ip_user = defaultdict(list)
    for r in failures:
        by_ip_user[(r["ip"], r["user"])].append(r["time"])
    for (ip, user), times in sorted(by_ip_user.items()):
        peak = max_in_window(times, window)
        if peak >= threshold:
            add("BRUTE_FORCE", "HIGH" if peak >= threshold * 2 else "MEDIUM",
                ip, user,
                f"{peak} failed logins for user '{user}' from {ip} within "
                f"{window_minutes} minutes (total failures: {len(times)})", peak)

    # 2) Password spraying: same IP, many usernames
    users_by_ip, fails_by_ip = defaultdict(set), defaultdict(int)
    for r in failures:
        users_by_ip[r["ip"]].add(r["user"])
        fails_by_ip[r["ip"]] += 1
    for ip, users in sorted(users_by_ip.items()):
        if len(users) >= spray_users:
            add("PASSWORD_SPRAYING", "HIGH", ip, ", ".join(sorted(users)),
                f"{ip} tried {len(users)} different usernames "
                f"({fails_by_ip[ip]} failed logins): {', '.join(sorted(users))}",
                fails_by_ip[ip])

    # 3) Distributed brute force: many IPs, one user
    ips_by_user, fails_by_user = defaultdict(set), defaultdict(int)
    for r in failures:
        ips_by_user[r["user"]].add(r["ip"])
        fails_by_user[r["user"]] += 1
    for user, ips in sorted(ips_by_user.items()):
        if len(ips) >= distributed_ips and fails_by_user[user] >= distributed_failures:
            add("DISTRIBUTED_BRUTE_FORCE", "HIGH", ", ".join(sorted(ips)), user,
                f"User '{user}' was attacked from {len(ips)} different IPs "
                f"({fails_by_user[user]} failed logins): {', '.join(sorted(ips))}",
                fails_by_user[user])

    # 4) Suspicious success: success after >= 3 failures in previous 30 min
    for s in successes:
        recent = [t for t in by_ip_user.get((s["ip"], s["user"]), [])
                  if s["time"] - timedelta(minutes=30) <= t <= s["time"]]
        if len(recent) >= 3:
            add("SUSPICIOUS_SUCCESS", "CRITICAL", s["ip"], s["user"],
                f"User '{s['user']}' logged in successfully from {s['ip']} at "
                f"{s['time']} after {len(recent)} failed attempts. "
                f"Possible account compromise - investigate first.", len(recent))

    # 5) Off-hours success (optional): 00:00-05:00 local log time
    if off_hours:
        for s in successes:
            if s["time"].hour < 5:
                add("OFF_HOURS_SUCCESS", "LOW", s["ip"], s["user"],
                    f"User '{s['user']}' logged in from {s['ip']} at "
                    f"{s['time']} (outside normal hours).", 1)

    alerts.sort(key=lambda a: (SEVERITY_ORDER[a["severity"]], -a["count"]))
    return alerts


def summary(rows):
    ips, users = defaultdict(int), defaultdict(int)
    for r in rows:
        if r["status"] == "failed":
            ips[r["ip"]] += 1
            users[r["user"]] += 1
    return {
        "total_events": len(rows),
        "failed": sum(1 for r in rows if r["status"] == "failed"),
        "success": sum(1 for r in rows if r["status"] == "success"),
        "unique_ips": len({r["ip"] for r in rows}),
        "unique_users": len({r["user"] for r in rows}),
        "top_attacker_ips": sorted(ips.items(), key=lambda x: -x[1])[:5],
        "most_targeted_users": sorted(users.items(), key=lambda x: -x[1])[:5],
    }


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------

def render_text(alerts, stats, skipped=0, fmt="csv"):
    out = ["=" * 64,
           " SOC LOG ANALYZER - Login Attack Detector",
           "=" * 64,
           f" Format: {fmt}  |  Events: {stats['total_events']}  |  "
           f"Failed: {stats['failed']}  |  Success: {stats['success']}"
           + (f"  |  Skipped lines: {skipped}" if skipped else ""),
           "-" * 64]
    if not alerts:
        out.append(" No attacks detected. Login activity looks normal.")
    for a in alerts:
        out.append(f" [{a['severity']}] {a['type']}")
        out.append(f"   {a['detail']}")
    out.append("-" * 64)
    out.append(" Top attacker IPs: " + (
        ", ".join(f"{ip} ({n})" for ip, n in stats["top_attacker_ips"]) or "none"))
    out.append(" Most targeted users: " + (
        ", ".join(f"{u} ({n})" for u, n in stats["most_targeted_users"]) or "none"))
    return "\n".join(out)


def render_markdown(alerts, stats, skipped=0, fmt="csv"):
    lines = ["# SOC Log Analysis Report", "",
             f"- Log format: **{fmt}**",
             f"- Total login events: **{stats['total_events']}**",
             f"- Failed logins: **{stats['failed']}**",
             f"- Successful logins: **{stats['success']}**",
             f"- Unique IPs / users: **{stats['unique_ips']} / {stats['unique_users']}**",
             f"- Alerts raised: **{len(alerts)}**"]
    if skipped:
        lines.append(f"- Lines skipped (unparseable): **{skipped}**")
    lines += ["", "## Alerts", ""]
    if not alerts:
        lines.append("No attacks detected. All login activity looks normal.")
    for i, a in enumerate(alerts, 1):
        lines += [f"### {i}. [{a['severity']}] {a['type']}",
                  f"- Source IP(s): `{a['ip']}`",
                  f"- User(s): `{a['user']}`",
                  f"- What happened: {a['detail']}", ""]
    lines += ["## Most active attacker IPs", ""]
    lines += [f"- `{ip}` - {n} failed logins" for ip, n in stats["top_attacker_ips"]] or ["- none"]
    lines += ["", "## Most targeted users", ""]
    lines += [f"- `{u}` - {n} failed logins" for u, n in stats["most_targeted_users"]] or ["- none"]
    lines += ["", "## Recommended actions", "",
              "1. Block or rate-limit attacker IPs at the firewall.",
              "2. Force a password reset for any account with a suspicious success.",
              "3. Enable MFA (multi-factor authentication) for all users.",
              "4. Lock accounts temporarily after 5 failed attempts.",
              "5. Disable password login for SSH; use key-based authentication.", ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(
        prog="soc-analyzer",
        description="Detect brute force, password spraying and suspicious "
                    "logins in authentication logs (CSV, JSON Lines, Linux auth.log).")
    p.add_argument("logfile", help="log file to analyse")
    p.add_argument("--format", choices=["auto", "csv", "json", "authlog"],
                   default="auto", dest="log_format",
                   help="log format (default: auto-detect)")
    p.add_argument("--threshold", type=int, default=5,
                   help="failures inside the window that count as brute force (default 5)")
    p.add_argument("--window", type=int, default=10,
                   help="brute-force time window in minutes (default 10)")
    p.add_argument("--spray-users", type=int, default=4,
                   help="different usernames from one IP that count as spraying (default 4)")
    p.add_argument("--allowlist", default="",
                   help="comma-separated IPs to ignore, e.g. 192.168.1.1,10.0.0.5")
    p.add_argument("--off-hours", action="store_true",
                   help="also alert on successful logins between 00:00 and 05:00")
    p.add_argument("--year", type=int, default=None,
                   help="year for syslog timestamps that have none (default: current year)")
    p.add_argument("--output", choices=["text", "json"], default="text",
                   help="terminal output format (default text)")
    p.add_argument("--report", default="report.md",
                   help="Markdown report path (default report.md; use 'none' to skip)")
    p.add_argument("--alerts-json", default="alerts.json",
                   help="alerts JSON path (default alerts.json; use 'none' to skip)")
    p.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"],
                   default="none",
                   help="exit with code 2 if an alert at/above this severity is found "
                        "(useful in scripts and CI)")
    p.add_argument("--version", action="version", version=f"soc-analyzer {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if not Path(args.logfile).is_file():
        print(f"ERROR: file not found: {args.logfile}", file=sys.stderr)
        return 1

    rows, skipped, fmt = load_logs(args.logfile, fmt=args.log_format,
                                   default_year=args.year)
    if not rows:
        print(f"ERROR: no login events could be parsed from {args.logfile} "
              f"(detected format: {fmt}). Check the file format.", file=sys.stderr)
        return 1

    allowlist = [ip.strip() for ip in args.allowlist.split(",") if ip.strip()]
    alerts = detect(rows, threshold=args.threshold, window_minutes=args.window,
                    spray_users=args.spray_users, allowlist=allowlist,
                    off_hours=args.off_hours)
    stats = summary(rows)

    if args.output == "json":
        print(json.dumps({"summary": {**stats,
                                      "top_attacker_ips": stats["top_attacker_ips"],
                                      "most_targeted_users": stats["most_targeted_users"]},
                          "alerts": alerts, "skipped_lines": skipped,
                          "format": fmt}, indent=2))
    else:
        print(render_text(alerts, stats, skipped, fmt))

    if args.report.lower() != "none":
        Path(args.report).write_text(
            render_markdown(alerts, stats, skipped, fmt), encoding="utf-8")
        if args.output == "text":
            print(f"\n Report saved: {args.report}")
    if args.alerts_json.lower() != "none":
        Path(args.alerts_json).write_text(json.dumps(alerts, indent=2), encoding="utf-8")
        if args.output == "text":
            print(f" Alerts JSON:  {args.alerts_json}")

    if args.fail_on != "none" and alerts:
        worst = min(SEVERITY_ORDER[a["severity"]] for a in alerts)
        if worst <= SEVERITY_ORDER[args.fail_on.upper()]:
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
