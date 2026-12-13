"""Phase 2 tests: the detector fires on the attack and both false alarms - nothing else."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import detector  # noqa: E402
import generate_logs as g  # noqa: E402

ALERTS = detector.detect(g.generate(seed=42))


def find(rule, **match):
    """Alerts of a rule whose fields contain the given values."""
    out = []
    for a in ALERTS:
        if a["rule"] != rule:
            continue
        if all(v in a[k] for k, v in match.items()):
            out.append(a)
    return out


def test_attack_alerts():
    r1 = find("R1", related_ips=g.ATTACKER_IP)
    assert len(r1) == 1 and r1[0]["evidence_count"] == 200
    assert r1[0]["time"].endswith("02:10:00Z")

    r2 = find("R2", related_ips=g.ATTACKER_IP, related_users="priya")
    assert len(r2) == 1 and r2[0]["time"].endswith("02:14:05Z")

    r4 = find("R4", related_users="priya")
    assert len(r4) == 1 and r4[0]["time"].endswith("02:20:00Z")

    r5 = find("R5", related_ips=g.EXFIL_IP)
    assert len(r5) == 1 and r5[0]["time"].endswith("02:25:00Z")


def test_false_alarm_alerts():
    ravi = find("R3", related_users="ravi")
    assert len(ravi) == 1 and ravi[0]["related_ips"] == [g.OFFICE_IP]

    backup = find("R5", related_ips=g.BACKUP_SERVER_IP)
    assert len(backup) == 1 and backup[0]["time"].endswith("03:00:00Z")


def test_no_noise_alerts():
    """Exactly 6 alerts: 4 attack + 2 false alarms. Normal traffic raises nothing."""
    assert len(ALERTS) == 6
    assert [a["id"] for a in ALERTS] == [f"ALERT-00{i}" for i in range(1, 7)]
