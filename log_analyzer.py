#!/usr/bin/env python3
"""
SOC Log Analyzer
-----------------
A lightweight SIEM-style correlation engine for SSH auth logs.

Detects:
  1. Brute-force attacks   -> many failed logins from one IP in a short window
  2. Credential stuffing   -> one username attacked from many different IPs
  3. Compromise after attack -> a successful login from an IP that just failed repeatedly

Usage:
  python3 log_analyzer.py sample_logs/sample_auth.log
  python3 log_analyzer.py sample_logs/sample_auth.log --fail-threshold 5 --window 120
  python3 log_analyzer.py sample_logs/sample_auth.log --format json
"""

import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime

FAIL_RE = re.compile(r"^(\w+\s+\d+\s+\d+:\d+:\d+).*Failed password for (?:invalid user )?(\S+) from (\S+)")
OK_RE = re.compile(r"^(\w+\s+\d+\s+\d+:\d+:\d+).*Accepted password for (\S+) from (\S+)")


def parse_timestamp(ts_str, year):
    return datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")


def parse_log(path, year):
    fails = []   # (timestamp, user, ip)
    oks = []     # (timestamp, user, ip)
    with open(path) as f:
        for line in f:
            m = FAIL_RE.search(line)
            if m:
                ts, user, ip = m.groups()
                fails.append((parse_timestamp(ts, year), user, ip))
                continue
            m = OK_RE.search(line)
            if m:
                ts, user, ip = m.groups()
                oks.append((parse_timestamp(ts, year), user, ip))
    return fails, oks


def detect_bruteforce(fails, threshold, window_seconds):
    """Many failed logins from ONE IP within a time window."""
    by_ip = defaultdict(list)
    for ts, user, ip in fails:
        by_ip[ip].append((ts, user))

    findings = []
    for ip, events in by_ip.items():
        events.sort()
        for i, (ts0, _) in enumerate(events):
            window = [e for e in events if 0 <= (e[0] - ts0).total_seconds() <= window_seconds]
            if len(window) >= threshold:
                users = sorted({u for _, u in window})
                findings.append({
                    "type": "brute_force",
                    "severity": "high",
                    "source_ip": ip,
                    "attempt_count": len(window),
                    "window_seconds": window_seconds,
                    "usernames_tried": users,
                    "first_seen": str(window[0][0]),
                    "last_seen": str(window[-1][0]),
                })
                break
    return findings


def detect_credential_stuffing(fails, threshold, window_seconds):
    """One username attacked from MANY different IPs (distributed attack)."""
    by_user = defaultdict(list)
    for ts, user, ip in fails:
        by_user[user].append((ts, ip))

    findings = []
    for user, events in by_user.items():
        events.sort()
        for i, (ts0, _) in enumerate(events):
            window = [e for e in events if 0 <= (e[0] - ts0).total_seconds() <= window_seconds]
            unique_ips = {ip for _, ip in window}
            if len(unique_ips) >= threshold:
                findings.append({
                    "type": "credential_stuffing",
                    "severity": "high",
                    "username": user,
                    "unique_source_ips": sorted(unique_ips),
                    "window_seconds": window_seconds,
                })
                break
    return findings


def detect_compromise_after_attack(fails, oks, prior_fail_threshold):
    """A successful login from an IP that had several failed attempts just before it."""
    by_ip_fails = defaultdict(list)
    for ts, user, ip in fails:
        by_ip_fails[ip].append(ts)

    findings = []
    for ts_ok, user, ip in oks:
        prior = [t for t in by_ip_fails[ip] if t < ts_ok]
        if len(prior) >= prior_fail_threshold:
            findings.append({
                "type": "possible_compromise",
                "severity": "critical",
                "source_ip": ip,
                "username": user,
                "prior_failed_attempts": len(prior),
                "login_time": str(ts_ok),
            })
    return findings


def render_text(findings, ip_summary):
    lines = ["=" * 70, "SOC Log Analyzer — Report", "=" * 70]
    if not findings:
        lines.append("No suspicious activity detected.")
    else:
        icons = {"high": "⚠️ ", "critical": "🚨", "medium": "🔸"}
        for f in findings:
            icon = icons.get(f["severity"], "•")
            if f["type"] == "brute_force":
                lines.append(
                    f"{icon} BRUTE FORCE from {f['source_ip']}: "
                    f"{f['attempt_count']} attempts in {f['window_seconds']}s "
                    f"(users: {', '.join(f['usernames_tried'])})"
                )
            elif f["type"] == "credential_stuffing":
                lines.append(
                    f"{icon} CREDENTIAL STUFFING on user '{f['username']}': "
                    f"attacked from {len(f['unique_source_ips'])} different IPs"
                )
            elif f["type"] == "possible_compromise":
                lines.append(
                    f"{icon} POSSIBLE COMPROMISE: '{f['username']}' logged in successfully "
                    f"from {f['source_ip']} after {f['prior_failed_attempts']} failed attempts"
                )
    lines.append("")
    lines.append("Per-IP failed attempt summary:")
    for ip, count in sorted(ip_summary.items(), key=lambda x: -x[1]):
        lines.append(f"  {ip}: {count} failed attempt(s)")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="SOC-style log analyzer for SSH auth logs")
    parser.add_argument("log_file", help="Path to the auth log file")
    parser.add_argument("--fail-threshold", type=int, default=4,
                         help="Failed attempts from one IP to flag as brute-force (default: 4)")
    parser.add_argument("--stuffing-threshold", type=int, default=3,
                         help="Distinct IPs attacking one username to flag as credential stuffing (default: 3)")
    parser.add_argument("--window", type=int, default=60,
                         help="Time window in seconds for correlation (default: 60)")
    parser.add_argument("--year", type=int, default=datetime.now().year,
                         help="Year to assume for log timestamps (syslog format has no year)")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    args = parser.parse_args()

    fails, oks = parse_log(args.log_file, args.year)

    findings = []
    findings += detect_bruteforce(fails, args.fail_threshold, args.window)
    findings += detect_credential_stuffing(fails, args.stuffing_threshold, args.window)
    findings += detect_compromise_after_attack(fails, oks, prior_fail_threshold=2)

    ip_summary = defaultdict(int)
    for _, _, ip in fails:
        ip_summary[ip] += 1

    if args.format == "json":
        print(json.dumps({"findings": findings, "ip_summary": dict(ip_summary)}, indent=2))
    else:
        print(render_text(findings, ip_summary))

    sys.exit(1 if findings else 0)


if __name__ == "__main__":
    main()
