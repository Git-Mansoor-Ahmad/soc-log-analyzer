# 🛡️ SOC Log Analyzer & Brute-Force Detector

[![CI](https://github.com/Git-Mansoor-Ahmad/soc-log-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/Git-Mansoor-Ahmad/soc-log-analyzer/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

Detect login attacks in authentication logs — the way a SOC analyst does.
Point it at a log file and it tells you **who is attacking, whom they are
targeting, and whether they got in.**

**Zero dependencies.** Plain Python 3.8+, nothing to install to try it.

## What it detects

| Alert | Severity | Meaning |
|---|---|---|
| `SUSPICIOUS_SUCCESS` | 🔴 CRITICAL | Successful login right after many failures — possible account compromise |
| `BRUTE_FORCE` | 🟠 HIGH / MEDIUM | Many failed logins, one user, one IP, short time window |
| `PASSWORD_SPRAYING` | 🟠 HIGH | One IP failing against many different usernames |
| `DISTRIBUTED_BRUTE_FORCE` | 🟠 HIGH | Many IPs attacking one user |
| `OFF_HOURS_SUCCESS` | 🔵 LOW | Successful login 00:00–05:00 (optional, `--off-hours`) |

Every run also reports the **top attacker IPs** and **most targeted users**,
and writes a Markdown incident report plus machine-readable `alerts.json`.

## Supported log formats (auto-detected)

- **Linux `auth.log` / `secure`** — real OpenSSH logs, no conversion needed
- **CSV** — `timestamp,ip,username,status` (common column-name aliases accepted)
- **JSON Lines** — one JSON object per line

## Quick start

```bash
git clone https://github.com/Git-Mansoor-Ahmad/soc-log-analyzer.git
cd soc-log-analyzer

# Try it on the included sample (contains a real attack pattern)
python analyzer.py sample_data/login_logs.csv

# Analyse a real Linux server log
python analyzer.py /var/log/auth.log

# Or install it as a command
pip install .
soc-analyzer /var/log/auth.log --threshold 5 --window 10
```

## Example output

```text
================================================================
 SOC LOG ANALYZER - Login Attack Detector
================================================================
 Format: csv  |  Events: 36  |  Failed: 29  |  Success: 7
----------------------------------------------------------------
 [CRITICAL] SUSPICIOUS_SUCCESS
   User 'admin' logged in successfully from 45.155.204.10 at
   2026-12-26 10:07:00 after 12 failed attempts.
   Possible account compromise - investigate first.
 [HIGH] BRUTE_FORCE
   12 failed logins for user 'admin' from 45.155.204.10 within
   10 minutes (total failures: 12)
 [HIGH] PASSWORD_SPRAYING
   185.220.101.5 tried 6 different usernames (12 failed logins):
   admin, guest, root, support, test, user
----------------------------------------------------------------
 Top attacker IPs: 45.155.204.10 (12), 185.220.101.5 (12)
 Most targeted users: admin (14), mansoor (4)
```

## Options

```text
--threshold N      failures in the window = brute force      (default 5)
--window N         brute-force window in minutes             (default 10)
--spray-users N    usernames from one IP = spraying          (default 4)
--allowlist IPs    comma-separated IPs to ignore (your office, VPN...)
--off-hours        also alert on 00:00-05:00 successful logins
--format FMT       auto | csv | json | authlog                (default auto)
--output FMT       text | json                                (default text)
--report PATH      Markdown report path                       (default report.md)
--alerts-json PATH alerts JSON path                           (default alerts.json)
--fail-on LEVEL    exit code 2 if alert >= LEVEL (none|low|medium|high|critical)
--year YYYY        year for syslog timestamps that have none
```

`--fail-on` makes it script/CI friendly:

```bash
soc-analyzer /var/log/auth.log --fail-on high || echo "Attack detected!"
```

## Log formats in detail

**CSV** — `status` is `success` or `failed` (aliases like `accepted`,
`denied`, `src_ip`, `user` also work):

```csv
timestamp,ip,username,status
2026-12-26 10:00:00,45.155.204.10,admin,failed
2026-12-26 10:07:00,45.155.204.10,admin,success
```

**JSON Lines:**

```json
{"timestamp": "2026-12-26 10:00:00", "ip": "45.155.204.10", "username": "admin", "status": "failed"}
```

**Linux auth.log** — used as-is, e.g. `examples/auth.log`:

```text
Dec 26 10:00:11 server sshd[1200]: Failed password for admin from 45.155.204.10 port 51230 ssh2
```

Malformed lines never crash the tool — they are counted and reported as
"skipped lines".

## Tests

12 tests cover every detection and all three parsers:

```bash
python tests/test_analyzer.py     # no pytest needed
python -m pytest tests/ -v        # or with pytest
```

CI runs the tests, a smoke test on all three sample formats, and a package
install check on Python 3.10–3.13 for every push.

## How it works

- **Sliding-window analysis** finds bursts of failures inside any
  `--window` minutes, not just fixed clock buckets.
- **Grouping by IP and by user** separates brute force (one-to-one),
  spraying (one-to-many) and distributed attacks (many-to-one).
- **Success-after-failures correlation** flags the one event that matters
  most: the attacker finally getting in.

## Roadmap

- [ ] Windows Event Log (4625/4624) export support
- [ ] GeoIP country lookup for attacker IPs
- [ ] Telegram / email alert on CRITICAL
- [ ] HTML dashboard report with charts

## Author

**Mansoor Ahmad** — BS Computer Science, Abdul Wali Khan University Mardan,
learning cybersecurity / SOC.
[GitHub](https://github.com/Git-Mansoor-Ahmad) ·
[LinkedIn](https://www.linkedin.com/in/mansoor-ahmad-507829284)

## License

[MIT](LICENSE) — free to use, modify and share.
