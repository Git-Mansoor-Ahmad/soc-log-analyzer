# Changelog

## 2.0.0 — 2026-12-26
- Auto-detects three log formats: CSV, JSON Lines, Linux `auth.log` (OpenSSH)
- New detections: distributed brute force, optional off-hours success
- IP allowlist, `--fail-on` exit codes for scripts/CI, JSON terminal output
- Flexible CSV column names and timestamp formats; bad lines are counted, not fatal
- Installable package (`pip install .` → `soc-analyzer` command), CI on GitHub Actions
- 12 tests covering detections and all three parsers

## 1.0.0 — 2026-12-26
- First release: CSV login logs, brute-force / password-spraying /
  suspicious-success detection, Markdown + JSON reports
