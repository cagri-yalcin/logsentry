from helpers import accepted, failed, invalid_notice

from logsentry.config import Config
from logsentry.detectors.ssh import attempts, detect_ssh
from logsentry.findings import Severity


def rules(findings):
    return sorted(f.rule_id for f in findings)


def test_bruteforce_threshold_edge():
    cfg = Config(ssh_bruteforce=10)
    assert detect_ssh([failed(seconds=i) for i in range(9)], cfg) == []
    found = detect_ssh([failed(seconds=i) for i in range(10)], cfg)
    assert rules(found) == ["LS-SSH-001"]
    assert found[0].severity is Severity.HIGH and found[0].count == 10


def test_invalid_user_is_counted_once_not_twice():
    # sshd writes "Invalid user" + "Failed password for invalid user" for one guess
    evs = []
    for i in range(6):
        evs += [invalid_notice(user="admin", seconds=i), failed(user="admin", seconds=i, invalid=True)]
    assert len(attempts(evs)) == 6
    assert "LS-SSH-001" not in rules(detect_ssh(evs, Config(ssh_bruteforce=7)))
    assert "LS-SSH-001" in rules(detect_ssh(evs, Config(ssh_bruteforce=6)))


def test_key_only_server_counts_invalid_notices():
    evs = [invalid_notice(user=f"u{i}", seconds=i) for i in range(10)]
    assert len(attempts(evs)) == 10
    assert "LS-SSH-001" in rules(detect_ssh(evs, Config()))


def test_success_after_failures_is_critical():
    evs = [failed(user="ubuntu", seconds=i) for i in range(5)] + [accepted(user="ubuntu", seconds=10)]
    found = [f for f in detect_ssh(evs, Config()) if f.rule_id == "LS-SSH-002"]
    assert len(found) == 1
    assert found[0].severity is Severity.CRITICAL
    assert found[0].details["user"] == "ubuntu"


def test_admin_typo_is_not_flagged():
    evs = [failed(ip="192.0.2.11", user="alice"), accepted(ip="192.0.2.11", user="alice", seconds=5, method="publickey")]
    assert detect_ssh(evs, Config()) == []


def test_success_from_other_ip_is_not_linked():
    evs = [failed(ip="203.0.113.5", seconds=i) for i in range(6)] + \
          [accepted(ip="192.0.2.10", user="deploy", seconds=20, method="publickey")]
    assert "LS-SSH-002" not in rules(detect_ssh(evs, Config()))


def test_user_enumeration():
    evs = [invalid_notice(user=f"user{i}", seconds=i) for i in range(5)]
    found = detect_ssh(evs, Config(ssh_bruteforce=100))
    assert rules(found) == ["LS-SSH-003"]
    assert found[0].severity is Severity.MEDIUM
    four = [invalid_notice(user=f"user{i}", seconds=i) for i in range(4)]
    assert detect_ssh(four, Config(ssh_bruteforce=100)) == []


def test_distributed_attack_on_one_account():
    evs = [failed(ip=f"198.51.100.{i}", user="admin", seconds=i) for i in range(5)]
    found = detect_ssh(evs, Config())
    assert rules(found) == ["LS-SSH-004"]
    assert found[0].ip is None and len(found[0].details["source_ips"]) == 5


def test_root_and_password_logins():
    evs = [accepted(ip="192.0.2.12", user="root", method="publickey"),
           accepted(ip="192.0.2.13", user="bob", method="password")]
    found = detect_ssh(evs, Config())
    assert rules(found) == ["LS-SSH-005", "LS-SSH-006"]


def test_ignored_network_is_skipped():
    evs = [failed(ip="192.0.2.50", seconds=i) for i in range(20)]
    cfg = Config(ignore=Config.parse_networks(["192.0.2.0/24"]))
    assert detect_ssh(evs, cfg) == []
