import json
import subprocess
import sys
from pathlib import Path

import pytest

from logsentry.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    out = tmp_path_factory.mktemp("demo")
    subprocess.run([sys.executable, str(ROOT / "scripts" / "generate_demo_logs.py"), str(out)],
                   check=True, capture_output=True)
    return out


def run(demo, tmp_path, *extra):
    return main(["--auth", str(demo / "auth.log"), "--access", str(demo / "access.log"),
                 "--out", str(tmp_path / "out"), "--year", "2026", "--quiet", *extra])


def test_demo_detects_every_planted_attack(demo, tmp_path):
    assert run(demo, tmp_path) == EXIT_OK
    data = json.loads((tmp_path / "out" / "report.json").read_text())
    got = {(f["rule_id"], f["ip"]) for f in data["findings"]}
    expected = {
        ("LS-SSH-002", "203.0.113.45"),   # brute force that succeeded
        ("LS-SSH-001", "203.0.113.45"),
        ("LS-SSH-003", "198.51.100.23"),  # username enumeration
        ("LS-SSH-004", None),             # spraying "admin"
        ("LS-SSH-005", None),             # root login
        ("LS-SSH-006", None),             # password login accepted
        ("LS-WEB-001", "192.0.2.77"),     # ffuf
        ("LS-WEB-007", "192.0.2.77"),
        ("LS-WEB-006", "192.0.2.77"),     # .env / backup found
        ("LS-WEB-001", "203.0.113.99"),   # sqlmap
        ("LS-WEB-002", "203.0.113.99"),
        ("LS-WEB-003", "198.51.100.200"),
        ("LS-WEB-004", "203.0.113.150"),
        ("LS-WEB-005", "203.0.113.150"),
        ("LS-WEB-009", "198.51.100.66"),
        ("LS-WEB-008", "203.0.113.200"),
    }
    assert expected <= got, expected - got


def test_demo_has_no_false_positives_on_normal_traffic(demo, tmp_path):
    run(demo, tmp_path)
    data = json.loads((tmp_path / "out" / "report.json").read_text())
    flagged = {f["ip"] for f in data["findings"] if f["ip"]}
    # deploy (192.0.2.10), alice's typo (192.0.2.11) and shoppers (192.0.2.20-60)
    normal = {"192.0.2.10", "192.0.2.11"} | {f"192.0.2.{i}" for i in range(20, 61)}
    assert not flagged & normal
    # the log-injection line must not be blamed on the deploy address
    assert "192.0.2.10" not in data["suggested_blocklist"]


def test_fail_on_returns_2(demo, tmp_path):
    assert run(demo, tmp_path, "--fail-on", "critical") == EXIT_FINDINGS


def test_fail_on_not_reached_returns_0(tmp_path):
    log = tmp_path / "access.log"
    log.write_text('203.0.113.5 - - [15/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "Mozilla"\n')
    assert main(["--access", str(log), "--out", str(tmp_path / "o"), "--fail-on", "low", "--quiet"]) == EXIT_OK


def test_missing_file(tmp_path, capsys):
    assert main(["--auth", str(tmp_path / "nope.log"), "--out", str(tmp_path / "o")]) == EXIT_ERROR
    assert "file not found" in capsys.readouterr().err


def test_no_inputs(tmp_path, capsys):
    assert main(["--out", str(tmp_path / "o")]) == EXIT_ERROR
    assert "at least one" in capsys.readouterr().err


def test_bad_ignore_value(demo, tmp_path, capsys):
    assert run(demo, tmp_path, "--ignore", "not-a-network") == EXIT_ERROR
    assert "bad --ignore" in capsys.readouterr().err


def test_ignore_removes_an_offender(demo, tmp_path):
    run(demo, tmp_path, "--ignore", "203.0.113.45")
    data = json.loads((tmp_path / "out" / "report.json").read_text())
    assert all(f["ip"] != "203.0.113.45" for f in data["findings"])


def test_module_entry_point(demo, tmp_path):
    r = subprocess.run([sys.executable, "-m", "logsentry", "--access", str(demo / "access.log"),
                        "--out", str(tmp_path / "m")], capture_output=True, text=True)
    assert r.returncode == 0 and "report.html" in r.stdout
