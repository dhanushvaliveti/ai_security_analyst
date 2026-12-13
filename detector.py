"""
detector.py - Phase 2: simple rule-based alert detector.

Reads the logs in data/logs/, applies 5 rules, and writes data/alerts.json.
The detector only RAISES alerts; deciding whether an alert is a real attack or a
false alarm is the AI agent's job (Phase 3).

Rules:
  R1  >= 50 failed logins from one IP within 10 minutes       (brute force / spray)
  R2  success from an IP that had >= 50 failures in the 30 min before
  R3  >= 2 failures then a success, same user + IP, within 10 minutes
  R4  a single file download over 100 MB
  R5  an outbound transfer (to outside our network) over 200 MB

Usage:
    python detector.py
"""

import ipaddress
import json
from datetime import datetime, timedelta
from pathlib import Path

LOG_DIR = Path("data/logs")
ALERTS_FILE = Path("data/alerts.json")

# Thresholds - tweak these to make the detector more or less sensitive.
SPRAY_MIN_FAILS = 50                       # R1 / R2
SPRAY_WINDOW = timedelta(minutes=10)       # R1
SPRAY_LOOKBACK = timedelta(minutes=30)     # R2
RETRY_MIN_FAILS = 2                        # R3
RETRY_WINDOW = timedelta(minutes=10)       # R3
BIG_DOWNLOAD_MB = 100                      # R4
BIG_TRANSFER_MB = 200                      # R5

MB = 1024 * 1024
INTERNAL_NETWORK = ipaddress.ip_network("192.0.2.0/24")  # Acme's own addresses
FILE_SERVER_IP = "192.0.2.20"
MAX_EVIDENCE_IDS = 20  # keep alerts small; the agent can search for more


def parse_time(s: str) -> datetime:
    """Turn '2026-03-14T02:10:00Z' into a datetime we can compare and subtract."""
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")


def make_alert(rule, title, time, severity_hint, ips, users, evidence):
    """Build one alert dictionary (the id is added later, after sorting)."""
    return {
        "rule": rule,
        "title": title,
        "time": time,
        "severity_hint": severity_hint,
        "related_ips": sorted(set(ips)),
        "related_users": sorted(set(users)),
        "evidence_count": len(evidence),
        "evidence_ids": [e["id"] for e in evidence[:MAX_EVIDENCE_IDS]],
    }


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------
def rule_r1_many_failures(auth):
    """R1: a burst of >= 50 failures from one IP inside any 10-minute window.

    We group each IP's failures into "bursts" (failures less than 10 min apart),
    then raise ONE alert per burst that crosses the threshold - not one per failure.
    """
    alerts = []
    fails_by_ip = {}
    for e in auth:
        if e["result"] == "fail":
            fails_by_ip.setdefault(e["source_ip"], []).append(e)

    for ip, fails in fails_by_ip.items():
        # Split this IP's failures into bursts.
        bursts, current = [], [fails[0]]
        for prev, e in zip(fails, fails[1:]):
            if parse_time(e["time"]) - parse_time(prev["time"]) <= SPRAY_WINDOW:
                current.append(e)
            else:
                bursts.append(current)
                current = [e]
        bursts.append(current)

        for burst in bursts:
            # Sliding window: biggest number of failures within any 10 minutes.
            times = [parse_time(e["time"]) for e in burst]
            best, left = 0, 0
            for right in range(len(times)):
                while times[right] - times[left] > SPRAY_WINDOW:
                    left += 1
                best = max(best, right - left + 1)
            if best >= SPRAY_MIN_FAILS:
                users = [e["user"] for e in burst]
                alerts.append(make_alert(
                    "R1",
                    f"{len(burst)} failed logins from {ip} across {len(set(users))} usernames",
                    burst[0]["time"], "high", [ip], users, burst))
    return alerts


def rule_r2_success_after_spray(auth):
    """R2: a successful login from an IP that failed >= 50 times in the last 30 min."""
    alerts = []
    for e in auth:
        if e["result"] != "success":
            continue
        t = parse_time(e["time"])
        recent_fails = [f for f in auth
                        if f["result"] == "fail" and f["source_ip"] == e["source_ip"]
                        and t - SPRAY_LOOKBACK <= parse_time(f["time"]) < t]
        if len(recent_fails) >= SPRAY_MIN_FAILS:
            alerts.append(make_alert(
                "R2",
                f"Successful login as '{e['user']}' from {e['source_ip']} "
                f"after {len(recent_fails)} failures",
                e["time"], "high", [e["source_ip"]], [e["user"]], [e] + recent_fails))
    return alerts


def rule_r3_retry_then_success(auth):
    """R3: the same user + IP fails >= 2 times, then succeeds, within 10 minutes.

    Often just a typo - but it could also be a guessed password, so we flag it (low).
    """
    alerts = []
    for e in auth:
        if e["result"] != "success":
            continue
        t = parse_time(e["time"])
        fails = [f for f in auth
                 if f["result"] == "fail" and f["user"] == e["user"]
                 and f["source_ip"] == e["source_ip"]
                 and t - RETRY_WINDOW <= parse_time(f["time"]) < t]
        if len(fails) >= RETRY_MIN_FAILS:
            alerts.append(make_alert(
                "R3",
                f"'{e['user']}' logged in after {len(fails)} failed attempts from {e['source_ip']}",
                e["time"], "low", [e["source_ip"]], [e["user"]], fails + [e]))
    return alerts


def rule_r4_big_download(files):
    """R4: one download larger than 100 MB."""
    return [
        make_alert("R4",
                   f"'{e['user']}' downloaded {e['size_mb']:.0f} MB from {e['folder']} folder",
                   e["time"], "medium", [FILE_SERVER_IP], [e["user"]], [e])
        for e in files
        if e["action"] == "download" and e["size_mb"] > BIG_DOWNLOAD_MB
    ]


def rule_r5_big_outbound(firewall):
    """R5: more than 200 MB sent to an address OUTSIDE our network."""
    alerts = []
    for e in firewall:
        outside = ipaddress.ip_address(e["destination_ip"]) not in INTERNAL_NETWORK
        mb = e["bytes_sent"] / MB
        if outside and mb > BIG_TRANSFER_MB:
            alerts.append(make_alert(
                "R5",
                f"{mb:.0f} MB sent from {e['source_ip']} to external {e['destination_ip']}",
                e["time"], "high", [e["source_ip"], e["destination_ip"]], [], [e]))
    return alerts


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def detect(logs: dict) -> list:
    """Run every rule and return alerts sorted by time, with ids ALERT-001, ..."""
    auth, files, firewall = logs["auth"], logs["file"], logs["firewall"]
    alerts = (rule_r1_many_failures(auth) + rule_r2_success_after_spray(auth)
              + rule_r3_retry_then_success(auth) + rule_r4_big_download(files)
              + rule_r5_big_outbound(firewall))
    alerts.sort(key=lambda a: (a["time"], a["rule"]))
    return [{"id": f"ALERT-{i:03d}", **a} for i, a in enumerate(alerts, start=1)]


def load_logs(log_dir: Path = LOG_DIR) -> dict:
    """Read auth/file/firewall JSON files from disk."""
    return {name: json.loads((log_dir / f"{name}.json").read_text())
            for name in ("auth", "file", "firewall")}


def main():
    if not (LOG_DIR / "auth.json").exists():
        raise SystemExit("No logs found - run `python generate_logs.py` first.")
    alerts = detect(load_logs())
    ALERTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    ALERTS_FILE.write_text(json.dumps(alerts, indent=2))

    print(f"{len(alerts)} alerts written to {ALERTS_FILE}\n")
    print(f"{'ID':<10}{'RULE':<5}{'TIME':<11}{'SEV':<8}TITLE")
    for a in alerts:
        print(f"{a['id']:<10}{a['rule']:<5}{a['time'][11:19]:<11}{a['severity_hint']:<8}{a['title']}")


if __name__ == "__main__":
    main()
