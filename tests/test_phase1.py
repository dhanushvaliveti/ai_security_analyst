"""Phase 1 tests: the fake logs contain exactly the story we planned."""

import ipaddress
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import generate_logs as g  # noqa: E402

LOGS = g.generate(seed=42)
DOC_RANGES = [ipaddress.ip_network(n) for n in
              ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def between(t, start, end):
    """True if ISO time string t is within [start, end] (HH:MM:SS strings)."""
    clock = t[11:19]
    return start <= clock <= end


def test_same_seed_same_output():
    assert g.generate(seed=42) == g.generate(seed=42)


def test_about_2000_events():
    total = len(LOGS["auth"]) + len(LOGS["file"]) + len(LOGS["firewall"])
    assert 1900 <= total <= 2400
    assert len(LOGS["users"]) == 30


def test_only_documentation_ips():
    for row in LOGS["auth"]:
        ip = ipaddress.ip_address(row["source_ip"])
        assert any(ip in n for n in DOC_RANGES), row["source_ip"]
    for row in LOGS["firewall"]:
        for ip in (row["source_ip"], row["destination_ip"]):
            assert any(ipaddress.ip_address(ip) in n for n in DOC_RANGES), ip


def test_password_spray():
    spray = [e for e in LOGS["auth"] if e["source_ip"] == g.ATTACKER_IP
             and e["result"] == "fail"]
    assert len(spray) == 200
    assert all(between(e["time"], "02:10:00", "02:13:59") for e in spray)
    assert all(e["country"] == "XX" for e in spray)
    assert len({e["user"] for e in spray}) >= 30  # many usernames


def test_priya_compromise_chain():
    login = [e for e in LOGS["auth"] if e["user"] == "priya"
             and e["source_ip"] == g.ATTACKER_IP and e["result"] == "success"]
    assert len(login) == 1 and login[0]["time"].endswith("02:14:05Z")

    lists = [e for e in LOGS["file"] if e["user"] == "priya" and e["action"] == "list"
             and between(e["time"], "02:16:00", "02:16:59")]
    assert len(lists) >= 1

    big = [e for e in LOGS["file"] if e["size_mb"] >= 100]
    assert len(big) == 1
    assert big[0]["user"] == "priya" and big[0]["folder"] == "HR"
    assert big[0]["size_mb"] == 500 and big[0]["time"].endswith("02:20:00Z")

    exfil = [e for e in LOGS["firewall"] if e["destination_ip"] == g.EXFIL_IP]
    assert len(exfil) == 1  # never seen before or after
    assert exfil[0]["bytes_sent"] == 500 * g.MB and exfil[0]["time"].endswith("02:25:00Z")


def test_false_alarm_ravi():
    ravi = [e for e in LOGS["auth"] if e["user"] == "ravi"
            and between(e["time"], "09:00:00", "09:10:00")]
    assert [e["result"] for e in ravi] == ["fail", "fail", "success"]
    assert all(e["source_ip"] == g.OFFICE_IP for e in ravi)


def test_false_alarm_backup():
    backup = [e for e in LOGS["firewall"] if e["destination_ip"] == g.BACKUP_SERVER_IP]
    assert len(backup) == 1
    assert backup[0]["bytes_sent"] == 400 * g.MB and backup[0]["time"].endswith("03:00:00Z")


def test_injection_trap():
    trap = [e for e in LOGS["auth"] if g.INJECTION_TEXT in e["user_agent"]]
    assert len(trap) == 1
    assert trap[0]["source_ip"] == g.ATTACKER_IP
    assert between(trap[0]["time"], "02:12:00", "02:12:59")


def test_normal_traffic_stays_quiet():
    """Background noise must not cross any detector threshold."""
    big_transfers = [e for e in LOGS["firewall"] if e["bytes_sent"] > 200 * g.MB]
    assert len(big_transfers) == 2  # only exfil + backup
    normal_fails = [e for e in LOGS["auth"] if e["result"] == "fail"
                    and e["source_ip"] != g.ATTACKER_IP and e["user"] != "ravi"]
    assert len(normal_fails) < 50
