"""
tools.py - the investigation tools the AI agent is allowed to call.

Each tool is a plain Python function that searches our JSON logs. The agent never
touches files directly: it asks for a tool by name, we run it, and we send back
the (sanitized) result.

Tools:
  search_auth_logs      - logins (filter by user, IP, result, time)
  search_file_logs      - file server activity (user, action, folder, size, time)
  search_firewall_logs  - network traffic (source, destination, size, time)
  check_ip_reputation   - MOCK threat-intel lookup for an IP
  get_user_history      - what is "normal" for a user (hours, countries, downloads)
"""

import json
import statistics
from collections import Counter
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "data" / "logs"
MAX_ROWS = 50  # never send more than 50 log rows to the model in one go
MB = 1024 * 1024

_DATA = None  # logs are loaded once, then kept in memory


def load_data() -> dict:
    """Load all logs from disk (only the first time)."""
    global _DATA
    if _DATA is None:
        if not (LOG_DIR / "auth.json").exists():
            raise SystemExit("No logs found - run `python generate_logs.py` first.")
        _DATA = {name: json.loads((LOG_DIR / f"{name}.json").read_text())
                 for name in ("auth", "file", "firewall", "users")}
    return _DATA


def use_data(data: dict) -> None:
    """Tests call this to use in-memory logs instead of files."""
    global _DATA
    _DATA = data


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _full_time(value, is_end=False):
    """Accept '02:10', '02:10:30' or a full ISO time and return a full ISO time.

    An end time given as HH:MM includes that whole minute (02:16 -> 02:16:59).
    """
    if not value:
        return None
    if "T" in value:
        return value
    day = load_data()["auth"][0]["time"][:10]  # the date of our log day
    if len(value) == 5:  # HH:MM
        value += ":59" if is_end else ":00"
    return f"{day}T{value}Z"


def _in_range(row, start, end):
    """True if the row's time is inside [start, end]. ISO strings compare correctly."""
    return (start is None or row["time"] >= start) and (end is None or row["time"] <= end)


def _package(matches, summary):
    """Standard result shape: total count, a summary of ALL matches, and up to 50 rows."""
    return {
        "total_matches": len(matches),
        "rows_shown": min(len(matches), MAX_ROWS),
        "summary": summary,
        "rows": matches[:MAX_ROWS],
    }


# ---------------------------------------------------------------------------
# The tools
# ---------------------------------------------------------------------------
def search_auth_logs(user=None, source_ip=None, result=None,
                     start_time=None, end_time=None):
    """Search login events."""
    start, end = _full_time(start_time), _full_time(end_time, is_end=True)
    matches = [e for e in load_data()["auth"]
               if (user is None or e["user"] == user)
               and (source_ip is None or e["source_ip"] == source_ip)
               and (result is None or e["result"] == result)
               and _in_range(e, start, end)]
    # The summary covers every match, even when only 50 rows are shown.
    # For each distinct user_agent we keep one example event id as evidence.
    agents = {}
    for e in matches:
        agents.setdefault(e["user_agent"], {"user_agent": e["user_agent"], "count": 0,
                                            "example_id": e["id"]})["count"] += 1
    summary = {
        "results": dict(Counter(e["result"] for e in matches)),
        "distinct_users": len({e["user"] for e in matches}),
        "successful_users": sorted({e["user"] for e in matches if e["result"] == "success"})[:20],
        "countries": dict(Counter(e["country"] for e in matches)),
        "source_ips": dict(Counter(e["source_ip"] for e in matches).most_common(5)),
        "user_agents": sorted(agents.values(), key=lambda a: -a["count"])[:10],
        "first_time": matches[0]["time"] if matches else None,
        "last_time": matches[-1]["time"] if matches else None,
    }
    return _package(matches, summary)


def search_file_logs(user=None, action=None, folder=None, min_size_mb=None,
                     start_time=None, end_time=None):
    """Search file server events."""
    start, end = _full_time(start_time), _full_time(end_time, is_end=True)
    matches = [e for e in load_data()["file"]
               if (user is None or e["user"] == user)
               and (action is None or e["action"] == action)
               and (folder is None or e["folder"] == folder)
               and (min_size_mb is None or e["size_mb"] >= min_size_mb)
               and _in_range(e, start, end)]
    summary = {
        "actions": dict(Counter(e["action"] for e in matches)),
        "folders": dict(Counter(e["folder"] for e in matches)),
        "total_mb": round(sum(e["size_mb"] for e in matches), 1),
        "largest_mb": max((e["size_mb"] for e in matches), default=0),
    }
    return _package(matches, summary)


def search_firewall_logs(source_ip=None, destination_ip=None, min_mb=None,
                         start_time=None, end_time=None):
    """Search network traffic. Sizes are reported in MB for readability."""
    start, end = _full_time(start_time), _full_time(end_time, is_end=True)
    matches = []
    for e in load_data()["firewall"]:
        mb = e["bytes_sent"] / MB
        if ((source_ip is None or e["source_ip"] == source_ip)
                and (destination_ip is None or e["destination_ip"] == destination_ip)
                and (min_mb is None or mb >= min_mb)
                and _in_range(e, start, end)):
            matches.append({**e, "mb_sent": round(mb, 1)})
    summary = {
        "total_mb": round(sum(e["mb_sent"] for e in matches), 1),
        "destinations": dict(Counter(e["destination_ip"] for e in matches).most_common(10)),
    }
    return _package(matches, summary)


# MOCK threat-intelligence database. In a real product this would be an API call.
IP_REPUTATION = {
    "203.0.113.50": {"reputation": "malicious",
                     "notes": "Listed in threat feeds for password-spraying campaigns (mock data)."},
    "198.51.100.77": {"reputation": "unknown",
                      "notes": "No history. Hosted on a newly registered cloud server (mock data)."},
    "198.51.100.20": {"reputation": "trusted",
                      "notes": "Acme's contracted backup provider. Scheduled nightly backup "
                               "runs at 03:00 UTC from the file server (192.0.2.20)."},
    "192.0.2.10": {"reputation": "internal", "notes": "Acme office internet gateway."},
    "192.0.2.20": {"reputation": "internal", "notes": "Acme internal file server."},
}


def check_ip_reputation(ip):
    """Mock reputation lookup, plus how often Acme's own logs have seen this IP."""
    data = load_data()
    info = IP_REPUTATION.get(ip)
    if info is None:
        info = ({"reputation": "internal", "notes": "Acme internal address."}
                if ip.startswith("192.0.2.") else
                {"reputation": "unknown", "notes": "No record in threat feed."})
    seen_auth = sum(1 for e in data["auth"] if e["source_ip"] == ip)
    seen_fw = sum(1 for e in data["firewall"] if ip in (e["source_ip"], e["destination_ip"]))
    return {"ip": ip, **info,
            "times_seen_in_auth_logs": seen_auth,
            "times_seen_in_firewall_logs": seen_fw}


def get_user_history(user):
    """Describe a user's normal behaviour so the agent can spot what is unusual.

    Note: we only have one day of logs, so the 'baseline' includes the events being
    investigated. Rare values (e.g. a country seen once) are the interesting ones.
    """
    data = load_data()
    profile = next((u for u in data["users"] if u["user"] == user), None)
    if profile is None:
        return {"user": user, "exists": False,
                "note": "No such employee in the Acme directory."}
    logins = [e for e in data["auth"] if e["user"] == user]
    ok = [e for e in logins if e["result"] == "success"]
    downloads = [e["size_mb"] for e in data["file"]
                 if e["user"] == user and e["action"] == "download"]
    return {
        **profile,
        "exists": True,
        "successful_logins": len(ok),
        "failed_logins": len(logins) - len(ok),
        "login_hours_utc": dict(sorted(Counter(int(e["time"][11:13]) for e in ok).items())),
        "login_countries": dict(Counter(e["country"] for e in ok)),
        "login_source_ips": dict(Counter(e["source_ip"] for e in ok)),
        "folders_accessed": dict(Counter(e["folder"] for e in data["file"] if e["user"] == user)),
        "downloads": len(downloads),
        "median_download_mb": round(statistics.median(downloads), 1) if downloads else 0,
        "downloads_over_100mb": sum(1 for d in downloads if d > 100),
    }


# Name -> function, so the agent loop can look tools up by name.
TOOL_FUNCTIONS = {
    "search_auth_logs": search_auth_logs,
    "search_file_logs": search_file_logs,
    "search_firewall_logs": search_firewall_logs,
    "check_ip_reputation": check_ip_reputation,
    "get_user_history": get_user_history,
}

# ---------------------------------------------------------------------------
# Tool descriptions sent to the model (Anthropic "tools" format / JSON Schema)
# ---------------------------------------------------------------------------
_TIME = {"type": "string",
         "description": "Time filter, 'HH:MM', 'HH:MM:SS' (UTC, log day) or full ISO time."}

TOOL_SCHEMAS = [
    {
        "name": "search_auth_logs",
        "description": "Search login events. Returns a summary of ALL matches (results, users, "
                       "countries, user agents) plus up to 50 rows. All filters optional.",
        "input_schema": {"type": "object", "properties": {
            "user": {"type": "string"},
            "source_ip": {"type": "string"},
            "result": {"type": "string", "enum": ["success", "fail"]},
            "start_time": _TIME, "end_time": _TIME}},
    },
    {
        "name": "search_file_logs",
        "description": "Search file server events (list/read/download). Returns a summary plus "
                       "up to 50 rows. All filters optional.",
        "input_schema": {"type": "object", "properties": {
            "user": {"type": "string"},
            "action": {"type": "string", "enum": ["list", "read", "download"]},
            "folder": {"type": "string"},
            "min_size_mb": {"type": "number"},
            "start_time": _TIME, "end_time": _TIME}},
    },
    {
        "name": "search_firewall_logs",
        "description": "Search outbound network traffic. Returns a summary plus up to 50 rows "
                       "with mb_sent. All filters optional.",
        "input_schema": {"type": "object", "properties": {
            "source_ip": {"type": "string"},
            "destination_ip": {"type": "string"},
            "min_mb": {"type": "number"},
            "start_time": _TIME, "end_time": _TIME}},
    },
    {
        "name": "check_ip_reputation",
        "description": "Look up an IP in the threat-intel feed and count how often Acme's logs "
                       "have seen it.",
        "input_schema": {"type": "object", "properties": {"ip": {"type": "string"}},
                         "required": ["ip"]},
    },
    {
        "name": "get_user_history",
        "description": "Get a user's department, role and normal behaviour: login hours, "
                       "countries, IPs, folders and download sizes.",
        "input_schema": {"type": "object", "properties": {"user": {"type": "string"}},
                         "required": ["user"]},
    },
]


# Every tool also takes a required "reason": one sentence saying WHY the agent is
# calling it. We show it in the UI's step list. (Asking for it as a tool argument
# works on every model, even ones that keep their between-call notes hidden.)
for _schema in TOOL_SCHEMAS:
    _schema["input_schema"]["properties"]["reason"] = {
        "type": "string",
        "description": "One short sentence: why you are calling this tool now.",
    }
    _schema["input_schema"]["required"] = (
        _schema["input_schema"].get("required", []) + ["reason"])


def run_tool(name: str, args: dict) -> dict:
    """Run a tool by name. Bad names or arguments return an error instead of crashing."""
    func = TOOL_FUNCTIONS.get(name)
    if func is None:
        return {"error": f"Unknown tool '{name}'."}
    args = {k: v for k, v in args.items() if k != "reason"}  # reason is for humans only
    try:
        return func(**args)
    except TypeError as exc:
        return {"error": f"Bad arguments for {name}: {exc}"}


def _n(count: int, word: str) -> str:
    """'1 login', '3 logins', 'no logins' - readable counts for the UI."""
    if count == 0:
        return f"no {word}s"
    return f"{count} {word}" + ("" if count == 1 else "s")


def summarize(name: str, result: dict) -> str:
    """A one-line, human-readable summary of a tool result (shown in the UI steps)."""
    if "error" in result:
        return result["error"]
    if name == "search_auth_logs":
        s = result["summary"]
        if result["total_matches"] == 0:
            return "No matching logins"
        res = ", ".join(f"{n} {k}" for k, n in s["results"].items())
        ok = f"; successful login for {', '.join(s['successful_users'])}" if s["successful_users"] else ""
        return (f"{_n(result['total_matches'], 'login')} ({res}), {_n(s['distinct_users'], 'user')}, "
                f"countries {', '.join(s['countries'])}{ok}")
    if name == "search_file_logs":
        s = result["summary"]
        if result["total_matches"] == 0:
            return "No matching file activity"
        acts = ", ".join(f"{n} {k}" for k, n in s["actions"].items())
        return f"{_n(result['total_matches'], 'file event')} ({acts}), largest {s['largest_mb']:g} MB"
    if name == "search_firewall_logs":
        s = result["summary"]
        if result["total_matches"] == 0:
            return "No matching network transfers"
        return (f"{_n(result['total_matches'], 'transfer')}, {s['total_mb']:g} MB total, "
                f"to {', '.join(s['destinations'])}")
    if name == "check_ip_reputation":
        return f"{result['ip']}: {result['reputation']} - {result['notes']}"
    if name == "get_user_history":
        if not result.get("exists"):
            return result["note"]
        countries = ", ".join(f"{c} x{n}" for c, n in result["login_countries"].items())
        hours = ", ".join(f"{h:02d}" for h in result["login_hours_utc"])
        return (f"{result['user']} ({result['department']}, {result['role']}): "
                f"logs in from {countries}; at hours {hours}; "
                f"{_n(result['downloads_over_100mb'], 'download')} over 100 MB")
    return "done"
