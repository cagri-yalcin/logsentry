import json

from helpers import access, sshd, write

from logsentry.analysis import analyse, blocklist, is_internal
from logsentry.report import remediation_text, render_html, to_json, write_all


def _analysis(tmp_path, auth_lines=(), access_lines=()):
    a = write(tmp_path, "auth.log", list(auth_lines)) if auth_lines else None
    w = write(tmp_path, "access.log", list(access_lines)) if access_lines else None
    return analyse([a] if a else [], [w] if w else [], year=2026)


def test_html_escapes_attacker_controlled_values(tmp_path):
    payload = '<script>alert("pwned")</script>'
    lines = [access(target="/.env", ua=f"sqlmap {payload}")]
    html = render_html(_analysis(tmp_path, access_lines=lines))
    assert payload not in html
    assert "&lt;script&gt;" in html


def test_html_has_script_blocking_csp(tmp_path):
    html = render_html(_analysis(tmp_path, access_lines=[access()]))
    assert "Content-Security-Policy" in html and "default-src 'none'" in html
    assert "<script" not in html.lower()


def test_html_escapes_usernames_from_auth_log(tmp_path):
    lines = [sshd(f"Invalid user <img/src/onerror=alert(1)>{i} from 203.0.113.5 port 1") for i in range(6)]
    html = render_html(_analysis(tmp_path, auth_lines=lines))
    assert "<img" not in html


def test_json_structure(tmp_path):
    lines = [sshd(f"Failed password for root from 203.0.113.5 port {i} ssh2") for i in range(12)]
    data = to_json(_analysis(tmp_path, auth_lines=lines))
    assert data["summary"]["findings"] == 1
    assert data["summary"]["by_severity"]["high"] == 1
    assert data["findings"][0]["rule_id"] == "LS-SSH-001"
    assert data["offenders"][0]["ip"] == "203.0.113.5"
    assert data["suggested_blocklist"] == ["203.0.113.5"]
    json.dumps(data)   # serialisable


def test_blocklist_never_includes_internal_addresses(tmp_path):
    lines = [sshd(f"Failed password for root from 10.0.0.5 port {i} ssh2") for i in range(12)]
    a = _analysis(tmp_path, auth_lines=lines)
    assert a.findings and blocklist(a) == []
    assert "ufw deny" not in remediation_text(a)


def test_is_internal():
    assert is_internal("10.1.2.3") and is_internal("192.168.1.1") and is_internal("100.101.1.1")
    assert is_internal("::1") and is_internal("fd00::1")
    assert not is_internal("203.0.113.5") and not is_internal("8.8.8.8")


def test_remediation_only_mentions_relevant_sections(tmp_path):
    lines = [access(target=f"/w{i}", status=404, ua="gobuster/3.6") for i in range(60)]
    text = remediation_text(_analysis(tmp_path, access_lines=lines))
    assert "nginx-botsearch" in text
    assert "[sshd]" not in text


def test_write_all_creates_three_files(tmp_path):
    out = tmp_path / "out"
    written = write_all(_analysis(tmp_path, access_lines=[access()]), out)
    assert sorted(p.name for p in written) == ["remediation.txt", "report.html", "report.json"]
    assert all(p.stat().st_size > 0 for p in written)


def test_empty_report_says_it_is_not_a_guarantee(tmp_path):
    html = render_html(_analysis(tmp_path, access_lines=[access()]))
    assert "not a guarantee" in html
