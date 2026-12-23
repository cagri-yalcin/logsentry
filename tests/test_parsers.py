import gzip
from datetime import timezone

from helpers import access, sshd, write

from logsentry.models import AuthKind
from logsentry.parsers import parse_access, parse_auth


# ------------------------------------------------------------------ auth.log

def test_failed_password_line(tmp_path):
    p = write(tmp_path, "auth.log", [sshd("Failed password for root from 203.0.113.5 port 51234 ssh2")])
    events, stats = parse_auth(p, year=2026)
    assert stats.parsed == 1
    e = events[0]
    assert (e.kind, e.user, e.ip, e.method, e.invalid_user) == (AuthKind.FAILED, "root", "203.0.113.5", "password", False)
    assert e.ts.year == 2026 and e.ts.month == 12 and e.ts.day == 15
    assert e.ts.tzinfo is timezone.utc


def test_failed_for_invalid_user_is_flagged_invalid(tmp_path):
    p = write(tmp_path, "auth.log", [sshd("Failed password for invalid user admin from 203.0.113.5 port 1 ssh2")])
    e = parse_auth(p, year=2026)[0][0]
    assert e.kind is AuthKind.FAILED and e.invalid_user and e.user == "admin"


def test_invalid_user_notice(tmp_path):
    p = write(tmp_path, "auth.log", [sshd("Invalid user oracle from 198.51.100.7 port 40000")])
    e = parse_auth(p, year=2026)[0][0]
    assert e.kind is AuthKind.INVALID_USER and e.user == "oracle" and e.ip == "198.51.100.7"


def test_accepted_publickey_with_key_fingerprint(tmp_path):
    line = sshd("Accepted publickey for deploy from 192.0.2.10 port 5000 ssh2: ED25519 SHA256:abcDEF123")
    e = parse_auth(write(tmp_path, "auth.log", [line]), year=2026)[0][0]
    assert (e.kind, e.user, e.ip, e.method) == (AuthKind.ACCEPTED, "deploy", "192.0.2.10", "publickey")


def test_log_injection_uses_real_source_ip(tmp_path):
    # The attacker puts a fake "from <ip> port" into the username.
    line = sshd("Failed password for invalid user x from 192.0.2.10 port 22 from 203.0.113.66 port 40022 ssh2")
    e = parse_auth(write(tmp_path, "auth.log", [line]), year=2026)[0][0]
    assert e.ip == "203.0.113.66"
    assert e.user == "x from 192.0.2.10 port 22"


def test_iso_timestamp_and_ipv6(tmp_path):
    line = "2026-12-15T10:00:00.123456+03:00 web01 sshd[99]: Failed password for root from 2001:db8::7 port 22 ssh2"
    e = parse_auth(write(tmp_path, "auth.log", [line]))[0][0]
    assert e.ip == "2001:db8::7"
    assert e.ts.utcoffset().total_seconds() == 3 * 3600


def test_single_digit_day_padding(tmp_path):
    line = "Dec  4 09:01:02 web01 sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2"
    e = parse_auth(write(tmp_path, "auth.log", [line]), year=2026)[0][0]
    assert e.ts.day == 4


def test_other_programs_and_messages_are_ignored_not_malformed(tmp_path):
    lines = [
        "Dec 15 10:00:00 web01 CRON[1]: pam_unix(cron:session): session opened for user root",
        sshd("Connection closed by 203.0.113.5 port 4444 [preauth]"),
        sshd("Failed password for root from 999.1.1.1 port 22 ssh2"),   # not a real IP
    ]
    events, stats = parse_auth(write(tmp_path, "auth.log", lines), year=2026)
    assert events == [] and stats.ignored == 3 and stats.malformed == 0


def test_garbage_lines_are_counted_as_malformed(tmp_path):
    events, stats = parse_auth(write(tmp_path, "auth.log", ["hello", "", "Foo 99 xx web01"]), year=2026)
    assert events == [] and stats.malformed == 3 and stats.total_lines == 3


def test_gzip_input(tmp_path):
    p = tmp_path / "auth.log.2.gz"
    with gzip.open(p, "wt") as fh:
        fh.write(sshd("Failed password for root from 203.0.113.5 port 1 ssh2") + "\n")
    events, _ = parse_auth(p, year=2026)
    assert len(events) == 1


def test_undecodable_bytes_do_not_crash(tmp_path):
    p = tmp_path / "auth.log"
    p.write_bytes(b"\xff\xfe garbage\n" + sshd("Failed password for root from 203.0.113.5 port 1 ssh2").encode() + b"\n")
    events, stats = parse_auth(p, year=2026)
    assert len(events) == 1 and stats.malformed == 1


# ------------------------------------------------------------------ access.log

def test_combined_format(tmp_path):
    p = write(tmp_path, "access.log", [access(target="/products?id=1", status=404)])
    r = parse_access(p)[0][0]
    assert (r.ip, r.method, r.target, r.status, r.protocol) == ("203.0.113.5", "GET", "/products?id=1", 404, "HTTP/1.1")
    assert r.ts.utcoffset().total_seconds() == 0
    assert "Chrome" in r.user_agent


def test_common_format_without_referrer_and_agent(tmp_path):
    line = '203.0.113.5 - - [15/Dec/2026:10:00:00 +0000] "GET / HTTP/1.0" 200 -'
    r = parse_access(write(tmp_path, "access.log", [line]))[0][0]
    assert r.size == 0 and r.user_agent == ""


def test_escaped_quote_in_user_agent(tmp_path):
    line = '203.0.113.5 - - [15/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "evil \\"quoted\\" agent"'
    r = parse_access(write(tmp_path, "access.log", [line]))[0][0]
    assert 'quoted' in r.user_agent


def test_binary_request_is_kept_with_unknown_method(tmp_path):
    line = '203.0.113.31 - - [15/Dec/2026:00:00:01 +0000] "\\x16\\x03\\x01\\x00\\xa5" 400 166 "-" "-"'
    r = parse_access(write(tmp_path, "access.log", [line]))[0][0]
    assert r.method == "-" and r.status == 400


def test_bad_lines_are_counted(tmp_path):
    lines = ["garbage", '203.0.113.5 - - [99/Foo/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "-"',
             'not-an-ip - - [15/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "-"', ""]
    reqs, stats = parse_access(write(tmp_path, "access.log", lines))
    assert reqs == [] and stats.malformed == 3 and stats.ignored == 1


def test_iso_variants(tmp_path):
    lines = [
        "2026-12-15T10:00:00Z web01 sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2",
        "2026-12-15T10:00:00+0300 web01 sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2",
        "2026-12-15T10:00:00.123+03:00 web01 sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2",
    ]
    events, stats = parse_auth(write(tmp_path, "auth.log", lines))
    assert stats.parsed == 3 and stats.malformed == 0
    assert events[2].ts.microsecond == 123000


def test_a_carriage_return_in_a_name_cannot_forge_a_line(tmp_path):
    """Python's text mode ends a line at a lone carriage return; a log does not."""
    forged = "x\rDec 15 10:15:01 web01 sshd[9]: Accepted password for root"
    line = sshd(f"Failed password for invalid user {forged} from 203.0.113.5 port 22 ssh2")
    p = tmp_path / "auth.log"
    p.write_bytes((line + "\r\n").encode())
    events, stats = parse_auth(p, year=2026)
    assert [e.kind for e in events] == [AuthKind.FAILED]
    assert stats.total_lines == 1
    zipped = tmp_path / "auth.log.gz"
    zipped.write_bytes(gzip.compress(p.read_bytes()))
    assert [e.kind for e in parse_auth(zipped, year=2026)[0]] == [AuthKind.FAILED]
