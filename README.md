# SOC Log Analyzer

A lightweight, dependency-free Python tool that analyzes SSH authentication logs
and detects suspicious activity using simple correlation rules — the same core
logic used by SIEM platforms like Splunk or the Elastic Stack.

## Why this project

As part of my transition into cybersecurity, I built this to practice the
fundamental skill of a SOC Analyst: taking raw logs and turning them into
actionable security alerts.

## What it detects

| Detection | Description |
|---|---|
| **Brute-force attack** | Many failed logins from a single IP within a short time window |
| **Credential stuffing** | One username attacked from many different IP addresses |
| **Possible compromise** | A successful login from an IP that had just failed repeatedly |

## Usage

```bash
# Basic run
python3 log_analyzer.py sample_logs/sample_auth.log

# Tune detection sensitivity
python3 log_analyzer.py sample_logs/sample_auth.log --fail-threshold 5 --window 120

# Machine-readable output (for piping into other tools / dashboards)
python3 log_analyzer.py sample_logs/sample_auth.log --format json
```

## Example output

```
======================================================================
SOC Log Analyzer — Report
======================================================================
⚠️  BRUTE FORCE from 45.33.12.9: 8 attempts in 60s (users: admin, oracle, root, test)
⚠️  CREDENTIAL STUFFING on user 'ceo_account': attacked from 3 different IPs

Per-IP failed attempt summary:
  45.33.12.9: 8 failed attempt(s)
  203.0.113.77: 2 failed attempt(s)
  ...
```

## How it works

1. Parses standard syslog-format SSH auth logs with regex.
2. Groups failed login attempts by source IP and by username.
3. Applies time-windowed correlation rules (the same concept SIEM tools use)
   to separate normal noise from real attack patterns.
4. Flags a successful login that follows a burst of failures as a likely
   compromise — the highest-severity finding.

## Roadmap / next steps

- [ ] Add geo-IP lookup to flag logins from unexpected countries
- [ ] Support live tailing of `/var/log/auth.log` instead of static files
- [ ] Export alerts to Slack/email
- [ ] Add a small Flask dashboard to visualize findings

## Tech

Pure Python 3 standard library — no dependencies required.
