"""Tests for the SOC Log Analyzer.

Run with either:
    python -m pytest tests/ -v
    python tests/test_analyzer.py
"""
import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analyzer import detect, load_logs, parse_time  # noqa: E402

BASE = datetime(2026, 12, 26, 10, 0, 0)
ROOT = Path(__file__).resolve().parent.parent


def ev(minutes, ip, user, status):
    return {"time": BASE + timedelta(minutes=minutes), "ip": ip,
            "user": user, "status": status}


# --- detections -----------------------------------------------------------

def test_brute_force_detected():
    rows = [ev(i, "1.2.3.4", "admin", "failed") for i in range(6)]
    assert "BRUTE_FORCE" in [a["type"] for a in detect(rows)]


def test_slow_failures_no_brute_force():
    # 6 failures but spread over 3 hours -> outside the 10-minute window
    rows = [ev(i * 36, "1.2.3.4", "admin", "failed") for i in range(6)]
    assert "BRUTE_FORCE" not in [a["type"] for a in detect(rows)]


def test_normal_login_no_alert():
    rows = [ev(0, "192.168.1.5", "ali", "failed"),
            ev(1, "192.168.1.5", "ali", "success")]
    assert detect(rows) == []


def test_password_spraying_detected():
    rows = [ev(i, "5.6.7.8", u, "failed")
            for i, u in enumerate(["admin", "root", "test", "guest"])]
    assert "PASSWORD_SPRAYING" in [a["type"] for a in detect(rows)]


def test_distributed_brute_force_detected():
    rows = []
    for ip in ["1.1.1.1", "2.2.2.2", "3.3.3.3"]:
        rows += [ev(i, ip, "admin", "failed") for i in range(4)]
    assert "DISTRIBUTED_BRUTE_FORCE" in [a["type"] for a in detect(rows)]


def test_suspicious_success_is_critical_and_first():
    rows = [ev(i, "9.9.9.9", "admin", "failed") for i in range(4)]
    rows.append(ev(5, "9.9.9.9", "admin", "success"))
    alerts = detect(rows)
    assert alerts[0]["type"] == "SUSPICIOUS_SUCCESS"
    assert alerts[0]["severity"] == "CRITICAL"


def test_allowlist_ignores_ip():
    rows = [ev(i, "10.0.0.5", "admin", "failed") for i in range(10)]
    assert detect(rows, allowlist=["10.0.0.5"]) == []


def test_off_hours_only_when_enabled():
    night = {"time": datetime(2026, 12, 26, 3, 30), "ip": "1.2.3.4",
             "user": "ali", "status": "success"}
    assert detect([night]) == []
    assert detect([night], off_hours=True)[0]["type"] == "OFF_HOURS_SUCCESS"


# --- parsing --------------------------------------------------------------

def test_parse_time_formats():
    assert parse_time("2026-12-26 10:15:00").hour == 10
    assert parse_time("2026-12-26T10:15:00+05:00").hour == 10
    assert parse_time("Dec 26 10:15:01", default_year=2026).year == 2026


def test_sample_csv_end_to_end():
    rows, skipped, fmt = load_logs(ROOT / "sample_data" / "login_logs.csv")
    assert fmt == "csv" and len(rows) == 36 and skipped == 0
    types = [a["type"] for a in detect(rows)]
    assert types == ["SUSPICIOUS_SUCCESS", "BRUTE_FORCE", "PASSWORD_SPRAYING"]


def test_auth_log_end_to_end():
    rows, skipped, fmt = load_logs(ROOT / "examples" / "auth.log",
                                   default_year=2026)
    assert fmt == "authlog" and len(rows) == 14
    types = [a["type"] for a in detect(rows)]
    assert "SUSPICIOUS_SUCCESS" in types and "PASSWORD_SPRAYING" in types


def test_json_lines_end_to_end():
    rows, skipped, fmt = load_logs(ROOT / "examples" / "login_logs.jsonl")
    assert fmt == "json" and len(rows) == 36
    assert detect(rows)[0]["severity"] == "CRITICAL"


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"PASS {t.__name__}")
    print(f"\nAll {len(tests)} tests passed.")
