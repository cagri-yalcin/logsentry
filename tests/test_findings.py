from logsentry.findings import MAX_EVIDENCE, MAX_EVIDENCE_CHARS, Finding, Severity, redact


def test_redacts_secret_query_parameters():
    out = redact("GET /reset?token=abc123&user=bob&password=hunter2&api_key=XYZ")
    assert "abc123" not in out and "hunter2" not in out and "XYZ" not in out
    assert "user=bob" in out
    assert out.count("[REDACTED]") == 3


def test_redacts_jwt_bearer_and_email():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
    out = redact(f"Authorization: Bearer abcdefghijklmnop {jwt} mail alice@example.com")
    assert jwt not in out and "abcdefghijklmnop" not in out and "alice@example.com" not in out
    assert "[JWT]" in out and "[EMAIL]" in out


def test_does_not_touch_words_containing_param_names():
    assert redact("/oauth=1&monkey=2") == "/oauth=1&monkey=2"


def test_control_characters_and_length():
    out = redact("a\x1b[31mb" + "x" * 1000)
    assert "\x1b" not in out
    assert len(out) == MAX_EVIDENCE_CHARS


def test_finding_caps_and_redacts_evidence():
    f = Finding(rule_id="X", title="t", severity=Severity.LOW, ip=None, count=1, first_seen=None,
                last_seen=None, description="d", recommendation="r",
                evidence=[f"line {i} password=secret{i}" for i in range(10)])
    assert len(f.evidence) == MAX_EVIDENCE
    assert all("secret" not in e for e in f.evidence)


def test_severity_order_and_weights():
    order = sorted(Severity, key=lambda s: s.rank)
    assert order == [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    assert Severity.CRITICAL.weight > Severity.HIGH.weight > Severity.MEDIUM.weight
