"""
app.py - Phase 4: the web API + dashboard.

Endpoints:
  GET  /                              the dashboard (static/index.html)
  GET  /health                        which mode we run in (mock / live / live+cache)
  GET  /alerts                        all alerts, with the verdict if already investigated
  POST /alerts/{id}/investigate       run the AI agent (?refresh=true to re-run)
  POST /actions/block-ip              MOCK: a human approves blocking an IP; we only record it
  GET  /actions                       every approved action so far
  POST /tools/check-injection         run the REAL sanitizer on any text (live demo)
  POST /demo/reset                    forget all investigations and approvals (rehearsals)

Run:
  MOCK_MODE=1 uvicorn app:app --reload
  then open http://127.0.0.1:8000
"""

import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import agent
import detector
import generate_logs
import llm
import sanitizer

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
ALERTS_FILE = DATA_DIR / "alerts.json"
RESULTS_DIR = DATA_DIR / "results"
ACTIONS_FILE = DATA_DIR / "actions.json"
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(title="AI Security Analyst")
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def ensure_data():
    """First run: create the fake logs and alerts automatically."""
    if not (DATA_DIR / "logs" / "auth.json").exists():
        generate_logs.save(generate_logs.generate(42), DATA_DIR / "logs")
    if not ALERTS_FILE.exists():
        ALERTS_FILE.write_text(json.dumps(detector.detect(detector.load_logs(DATA_DIR / "logs")),
                                          indent=2))


def load_alerts() -> list:
    ensure_data()
    return json.loads(ALERTS_FILE.read_text())


def load_result(alert_id: str):
    """A saved investigation result, or None."""
    path = RESULTS_DIR / f"{alert_id}.json"
    return json.loads(path.read_text()) if path.exists() else None


def load_actions() -> list:
    return json.loads(ACTIONS_FILE.read_text()) if ACTIONS_FILE.exists() else []


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.get("/")
def dashboard():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
def health():
    return {"status": "ok", "mode": llm.mode_name()}


@app.get("/alerts")
def get_alerts():
    """All alerts. If an alert was already investigated, include its verdict."""
    out = []
    for alert in load_alerts():
        result = load_result(alert["id"])
        out.append({**alert, "verdict": result["report"]["verdict"] if result else None,
                    "severity": result["report"]["severity"] if result else None})
    return out


@app.post("/alerts/{alert_id}/investigate")
def investigate(alert_id: str, refresh: bool = False):
    """Run the agent on one alert. Saved results are reused unless refresh=true.

    This is a plain `def` (not async), so FastAPI runs it in a worker thread and the
    server stays responsive while the model is thinking.
    """
    alert = next((a for a in load_alerts() if a["id"] == alert_id), None)
    if alert is None:
        raise HTTPException(404, f"No alert with id {alert_id}")

    if not refresh:
        saved = load_result(alert_id)
        if saved and saved.get("mode") == llm.mode_name():
            return saved

    try:
        result = agent.investigate(alert)
    except RuntimeError as exc:  # e.g. missing MODEL_NAME or API key
        raise HTTPException(500, str(exc))
    agent.save_result(result)
    return result


class BlockRequest(BaseModel):
    ip: str
    alert_id: str
    approved_by: str


@app.post("/actions/block-ip")
def block_ip(req: BlockRequest):
    """MOCK firewall block. Nothing is really blocked - we just record the approval.

    Safety checks: a human name is required, the IP must be valid and external,
    and the AI must have recommended blocking it for this alert.
    """
    if not req.approved_by.strip():
        raise HTTPException(400, "approved_by is required: a human must approve.")
    try:
        ip = ipaddress.ip_address(req.ip)
    except ValueError:
        raise HTTPException(400, f"'{req.ip}' is not a valid IP address.")
    if ip in detector.INTERNAL_NETWORK:
        raise HTTPException(400, "Refusing to block an internal Acme address.")

    result = load_result(req.alert_id)
    if result is None:
        raise HTTPException(400, "Investigate the alert before approving actions.")
    recommended = {a["target"] for a in result["report"]["recommended_actions"]}
    if req.ip not in recommended:
        raise HTTPException(400, "The investigation did not recommend blocking this IP.")

    record = {
        "action": "block_ip",
        "ip": req.ip,
        "alert_id": req.alert_id,
        "approved_by": req.approved_by.strip()[:50],
        "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": "blocked (mock - no real firewall was changed)",
    }
    actions = load_actions()
    actions.append(record)
    ACTIONS_FILE.parent.mkdir(parents=True, exist_ok=True)
    ACTIONS_FILE.write_text(json.dumps(actions, indent=2))
    return record


@app.get("/actions")
def get_actions():
    return load_actions()


class InjectionCheck(BaseModel):
    text: str


@app.post("/tools/check-injection")
def check_injection(req: InjectionCheck):
    """Run the real sanitizer on text typed into the dashboard.

    This is NOT mocked, even in MOCK_MODE: judges can try their own attack phrases.
    The text is treated like a user_agent field from a log.
    """
    text = req.text[:2000]  # keep it small
    findings = sanitizer.find_injections({"user_agent": text})
    return {
        "detected": bool(findings),
        "matched": [f["matched"] for f in findings],
        "wrapped_for_ai": sanitizer.wrap_untrusted("user_test", {"user_agent": text}, findings),
    }


@app.post("/demo/reset")
def reset_demo():
    """Delete saved investigations and approvals, so a rehearsal starts fresh.

    Logs and alerts are kept. Only files this app wrote itself are removed.
    """
    removed = 0
    if RESULTS_DIR.exists():
        for path in RESULTS_DIR.glob("ALERT-*.json"):
            path.unlink()
            removed += 1
    if ACTIONS_FILE.exists():
        ACTIONS_FILE.unlink()
    return {"ok": True, "results_removed": removed}
