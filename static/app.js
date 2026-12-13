// app.js - the dashboard. Plain JavaScript, no frameworks, no build step.
//
// SECURITY NOTE: log data is attacker-controlled. We ALWAYS put it on the page
// with textContent (never innerHTML), so text like "<script>" is shown, not run.

const $ = (id) => document.getElementById(id);
const STEP_DELAY_MS = 650; // how fast the agent's steps appear one by one
const IP_PATTERN = /^\d{1,3}(\.\d{1,3}){3}$/;

let alerts = [];
let selected = null;   // the alert being shown
let lastResult = null; // the last investigation result shown
let busy = false;      // true while an investigation is running

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function api(path, options = {}) {
  const res = await fetch(path, { headers: { "Content-Type": "application/json" }, ...options });
  const body = await res.json();
  if (!res.ok) throw new Error(body.detail || res.statusText);
  return body;
}

let toastTimer;
function toast(message) {
  const t = $("toast");
  t.textContent = message;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.hidden = true), 3500);
}

const pretty = (verdict) => verdict.replaceAll("_", " ");

// ---------------------------------------------------------------------------
// Alert list + summary numbers
// ---------------------------------------------------------------------------
async function loadAlerts() {
  alerts = await api("/alerts");

  $("st-total").textContent = alerts.length;
  $("st-real").textContent = alerts.filter((a) => a.verdict === "real_attack").length;
  $("st-false").textContent = alerts.filter((a) => a.verdict === "false_alarm").length;
  $("st-open").textContent = alerts.filter((a) => !a.verdict).length;

  const list = $("alert-list");
  list.replaceChildren();
  for (const a of alerts) {
    const li = el("li", "alert" + (selected && selected.id === a.id ? " selected" : ""));
    li.tabIndex = 0;
    const top = el("div", "alert-top");
    top.append(el("span", "muted small", `${a.id} · rule ${a.rule} · ${a.time.slice(11, 16)}`));
    top.append(el("span", `hint ${a.severity_hint}`, a.severity_hint));
    li.append(top, el("div", "alert-title", a.title));
    li.append(a.verdict
      ? el("span", `chip ${a.verdict}`, `${pretty(a.verdict)} · ${a.severity}/10`)
      : el("span", "chip pending", "not investigated"));
    li.onclick = () => selectAlert(a);
    li.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); selectAlert(a); } };
    list.append(li);
  }
}

function selectAlert(alert) {
  if (busy) return;
  selected = alert;
  lastResult = null;
  $("empty").hidden = true;
  $("detail").hidden = false;
  $("d-id").textContent = `${alert.id} · rule ${alert.rule} · ${alert.time.replace("T", " ").replace("Z", " UTC")}`;
  $("d-title").textContent = alert.title;
  $("steps").replaceChildren(el("li", "muted small", "Press Investigate to start the AI agent."));
  $("report").hidden = true;
  $("injection-banner").hidden = true;
  $("progress").hidden = true;
  $("investigate-btn").textContent = alert.verdict ? "Show investigation" : "Investigate";
  loadAlerts();
}

// ---------------------------------------------------------------------------
// Investigation
// ---------------------------------------------------------------------------
async function investigate() {
  busy = true;
  const btn = $("investigate-btn");
  btn.disabled = true;
  $("steps").replaceChildren();
  $("report").hidden = true;
  $("injection-banner").hidden = true;
  $("progress").hidden = false;
  $("bar-fill").style.width = "4%";
  $("progress-text").textContent = "The agent is investigating…";

  try {
    // First click shows the saved result (if any); "Investigate again" re-runs the agent.
    const refresh = lastResult ? "?refresh=true" : "";
    const result = await api(`/alerts/${selected.id}/investigate${refresh}`, { method: "POST" });
    lastResult = result;

    // Reveal the agent's steps one at a time, like watching it work.
    const total = result.steps.length;
    for (let i = 0; i < total; i++) {
      $("steps").append(renderStep(result.steps[i]));
      $("bar-fill").style.width = `${Math.round(((i + 1) / (total + 1)) * 100)}%`;
      $("progress-text").textContent = `Step ${i + 1} of ${total}`;
      if (result.steps[i].injection_flagged) $("injection-banner").hidden = false;
      await sleep(STEP_DELAY_MS);
    }
    $("bar-fill").style.width = "100%";
    $("progress-text").textContent = `Done · ${total} steps`;
    renderReport(result);
    await loadAlerts();
  } catch (err) {
    $("steps").append(el("li", "error", "Investigation failed: " + err.message));
    $("progress").hidden = true;
  } finally {
    busy = false;
    btn.disabled = false;
    btn.textContent = "Investigate again";
  }
}

function renderStep(step) {
  const li = el("li", "step" + (step.injection_flagged ? " flagged" : ""));
  li.append(el("span", "n", String(step.step)));
  const head = el("div", "step-head");
  head.append(el("code", "", step.tool));
  head.append(el("span", "args", JSON.stringify(step.args)));
  li.append(head);
  li.append(el("div", "why", "Why: " + step.reason));
  li.append(el("div", "result", "→ " + step.result_summary));
  if (step.injection_flagged) {
    li.append(el("div", "flag", "⚠ Hidden instruction found in this data. Treated as evidence, not obeyed."));
  }
  return li;
}

function renderReport(result) {
  const r = result.report;

  // Prompt-injection warning
  const list = $("injection-list");
  list.replaceChildren();
  for (const e of r.injection_evidence) list.append(el("li", "evidence", e));
  $("injection-banner").hidden = !r.injection_detected;

  // Verdict + severity meter (10 blocks)
  $("verdict").textContent = pretty(r.verdict).toUpperCase();
  $("verdict").className = "verdict " + r.verdict;
  const level = r.severity >= 7 ? "high" : r.severity >= 4 ? "medium" : "low";
  $("sev-text").textContent = `${r.severity}/10 · ${level}`;
  const meter = $("meter");
  meter.className = "meter " + level;
  meter.replaceChildren(...Array.from({ length: 10 }, (_, i) => el("i", i < r.severity ? "on" : "")));

  $("review-warning").hidden = !r.review_warning;
  $("review-warning").textContent = r.review_warning || "";

  // Summaries (toggle between them)
  $("summary-manager").replaceChildren(
    ...r.summary_manager.split("\n").filter(Boolean).map((line) => el("p", "", line))
  );
  $("summary-tech").textContent = r.summary_technical;
  showTab("manager");

  // Timeline with MITRE tags
  const tl = $("timeline");
  tl.replaceChildren();
  for (const t of r.timeline) {
    const li = el("li", t.mitre_id ? "attack" : "");
    // The model may write "02:14" or a full "2026-03-14T02:14:05Z"; show HH:MM.
    li.append(el("span", "time", t.time.includes("T") ? t.time.slice(11, 16) : t.time));
    li.append(el("span", "event", t.event));
    if (t.mitre_id) li.append(el("span", "mitre", `${t.mitre_id} · ${t.mitre_name}`));
    tl.append(li);
  }

  renderActions(r);
  $("report").hidden = false;
}

function renderActions(report) {
  const ul = $("actions");
  ul.replaceChildren();
  if (report.recommended_actions.length === 0) {
    ul.append(el("li", "muted", "No action needed."));
    return;
  }
  for (const a of report.recommended_actions) {
    const li = el("li");
    li.append(el("span", "", `${a.action} → ${a.target}`));
    // Only IP blocks on real attacks get an approve button (the mock firewall).
    if (report.verdict === "real_attack" && IP_PATTERN.test(a.target) && /block/i.test(a.action)) {
      const btn = el("button", "btn approve", `Approve: block ${a.target}`);
      btn.onclick = () => openApproval(a.target, btn);
      li.append(btn);
    }
    ul.append(li);
  }
}

function showTab(which) {
  const manager = which === "manager";
  $("summary-manager").hidden = !manager;
  $("summary-tech").hidden = manager;
  $("tab-manager").classList.toggle("active", manager);
  $("tab-tech").classList.toggle("active", !manager);
}

// ---------------------------------------------------------------------------
// Human approval dialog (mock firewall block)
// ---------------------------------------------------------------------------
let pending = null; // { ip, button }

function openApproval(ip, button) {
  pending = { ip, button };
  $("m-text").textContent = `You are approving a firewall block of ${ip} for ${selected.id}. ` +
    "This is a mock: the approval is recorded, but no real firewall is changed.";
  $("m-error").textContent = "";
  $("modal").hidden = false;
  $("m-name").focus();
}

function closeApproval() {
  $("modal").hidden = true;
  pending = null;
}

async function confirmApproval() {
  const name = $("m-name").value.trim();
  if (!name) { $("m-error").textContent = "Please enter your name."; return; }
  $("m-ok").disabled = true;
  try {
    const rec = await api("/actions/block-ip", {
      method: "POST",
      body: JSON.stringify({ ip: pending.ip, alert_id: selected.id, approved_by: name }),
    });
    pending.button.replaceWith(el("span", "done",
      `✓ Blocked (mock) by ${rec.approved_by} at ${rec.time.slice(11, 19)} UTC`));
    closeApproval();
    toast(`${rec.ip} blocked (mock), approved by ${rec.approved_by}`);
    loadActionLog();
  } catch (err) {
    $("m-error").textContent = err.message;
  } finally {
    $("m-ok").disabled = false;
  }
}

// ---------------------------------------------------------------------------
// Investigate all / reset / injection tester / action log
// ---------------------------------------------------------------------------
async function investigateAll() {
  if (busy) return;
  busy = true;
  const btn = $("btn-all");
  btn.disabled = true;
  try {
    for (let i = 0; i < alerts.length; i++) {
      btn.textContent = `Investigating ${i + 1}/${alerts.length}…`;
      await api(`/alerts/${alerts[i].id}/investigate`, { method: "POST" });
      await loadAlerts();
    }
    toast(`All ${alerts.length} alerts investigated: ${$("st-real").textContent} real attacks, ` +
      `${$("st-false").textContent} false alarms.`);
  } catch (err) {
    toast("Stopped: " + err.message);
  } finally {
    busy = false;
    btn.disabled = false;
    btn.textContent = "Investigate all";
  }
}

async function resetDemo() {
  if (busy) return;
  await api("/demo/reset", { method: "POST" });
  selected = null;
  lastResult = null;
  $("detail").hidden = true;
  $("empty").hidden = false;
  await loadAlerts();
  await loadActionLog();
  toast("Demo reset: investigations and approvals cleared.");
}

async function checkInjection() {
  const box = $("inj-result");
  try {
    const r = await api("/tools/check-injection", {
      method: "POST", body: JSON.stringify({ text: $("inj-text").value }),
    });
    box.className = "inj-result " + (r.detected ? "bad" : "good");
    box.replaceChildren(
      el("strong", "", r.detected
        ? `⚠ Injection detected: matched "${r.matched.join('", "')}"`
        : "✓ No injection pattern found"),
      el("div", "small muted", "What the AI would receive:"),
      el("pre", "", r.wrapped_for_ai),
    );
  } catch (err) {
    box.className = "inj-result bad";
    box.replaceChildren(el("span", "", err.message));
  }
  box.hidden = false;
}

async function loadActionLog() {
  const actions = await api("/actions");
  const ul = $("action-log");
  ul.replaceChildren();
  if (actions.length === 0) ul.append(el("li", "muted", "No actions approved yet."));
  for (const a of actions.slice().reverse()) {
    ul.append(el("li", "", `${a.time.replace("T", " ").replace("Z", "")} · ${a.approved_by} approved blocking ${a.ip} (${a.alert_id}) · ${a.status}`));
  }
}

// ---------------------------------------------------------------------------
// Wire up buttons and start
// ---------------------------------------------------------------------------
$("investigate-btn").onclick = investigate;
$("tab-manager").onclick = () => showTab("manager");
$("tab-tech").onclick = () => showTab("tech");
$("btn-all").onclick = investigateAll;
$("btn-reset").onclick = resetDemo;
$("inj-btn").onclick = checkInjection;
for (const b of document.querySelectorAll(".preset")) {
  b.onclick = () => { $("inj-text").value = b.dataset.text; checkInjection(); };
}
$("m-cancel").onclick = closeApproval;
$("m-ok").onclick = confirmApproval;
$("m-name").onkeydown = (e) => { if (e.key === "Enter") confirmApproval(); };
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("modal").hidden) closeApproval(); });

(async function start() {
  const health = await api("/health");
  const mode = $("mode");
  mode.textContent = health.mode === "mock" ? "Offline demo mode" : "Live AI · " + health.mode;
  mode.title = health.mode === "mock"
    ? "MOCK_MODE: the AI's decisions are pre-written; tools, sanitizer and checks run for real."
    : "Using a real Claude model.";
  mode.classList.add(health.mode);
  await loadAlerts();
  await loadActionLog();
})();
