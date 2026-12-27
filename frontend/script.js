"use strict";

// Render-hosted FastAPI backend
const API_BASE = "https://aiagentfirewall.onrender.com";

// All text from the server is inserted with textContent, never as HTML.
const $ = id => document.getElementById(id);

const el = (tag, text = "", cls = "") => {
  const e = document.createElement(tag);
  e.textContent = text;
  if (cls) e.className = cls;
  return e;
};

const COLORS = { ALLOW: "g", APPROVAL: "y", BLOCK: "r" };
const LABELS = {
  ALLOW: "✓ ALLOW",
  APPROVAL: "◷ APPROVAL",
  BLOCK: "✕ BLOCK"
};

const chip = d => el("span", LABELS[d] || d || "–", "chip " + (COLORS[d] || "muted"));

/* ---------- API ---------- */

async function api(path, body) {
  const options = body === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  };

  let res;

  try {
    res = await fetch(`${API_BASE}${path}`, {
      ...options,
      signal: AbortSignal.timeout(15000)
    });
  } catch (e) {
    throw new Error("Cannot reach the backend. Is the server running?");
  }

  const data = await res.json().catch(() => null);

  if (!res.ok) {
    const d = data && data.detail;
    const msg = Array.isArray(d) ? d.map(x => x.msg).join("; ") : d;
    throw new Error(msg || "Server returned " + res.status);
  }

  return data;
}

/* ---------- banner ---------- */

function banner(text, cls = "r") {
  $("banner").textContent = text;
  $("banner").className = "banner " + cls;
  $("banner").hidden = !text;
}

/* ---------- live data ---------- */

let logs = [];
let generation = 0;

async function refresh() {
  const run = ++generation;

  try {
    const [health, stats, pending, entries, outbox] = await Promise.all([
      api("/health"),
      api("/stats").catch(() => null),
      api("/approvals?status=pending").catch(e => e),
      api("/logs?limit=100").catch(e => e),
      api("/outbox")
    ]);

    if (run !== generation) return;

    const ok = health.status === "ok";

    $("health").textContent = ok
      ? "● System online · API and database connected"
      : "● Degraded · API connected, database unavailable";

    $("health").className = "health " + (ok ? "g" : "r");

    showStats(stats);
    showQueue(pending);

    logs = entries;
    showLogs();
    showOutbox(outbox);

    if (!info) loadInfo();

  } catch (e) {
    if (run !== generation) return;

    $("health").textContent = "● API offline · showing last known data";
    $("health").className = "health r";
  }
}

/* ---------- statistics ---------- */

function showStats(s) {
  const set = (id, v) => {
    $(id).textContent = v;
  };

  if (!s) {
    return ["sScans", "sBlocked", "sPending", "sExecuted", "sDecided"]
      .forEach(id => set(id, "–"));
  }

  set("sScans", s.text_scans + s.agent_tasks);
  set("sScansSub", `${s.agent_tasks} tasks · ${s.text_scans} text scans`);
  set("sBlocked", s.blocked);
  set("sPending", s.pending_approvals);
  set("sDecided", `${s.approved} approved · ${s.rejected} rejected · ${s.expired} expired`);
  set("sExecuted", s.executed);
}

/* ---------- approvals ---------- */

const busy = new Set();
let queueKey = null;

function showQueue(items) {
  if (items instanceof Error) {
    queueKey = null;
    $("queue").replaceChildren(
      el("p", "Could not load approvals: " + items.message, "r")
    );
    return;
  }

  $("navPending").textContent = $("queueCount").textContent = items.length;

  const key = items.map(a => a.id).join();

  if (key === queueKey) return tick();

  queueKey = key;

  $("queue").replaceChildren(...items.map(approvalCard));

  if (!items.length) {
    $("queue").append(
      el("p", "No actions are waiting for review.", "muted")
    );
  }

  tick();
}

function approvalCard(a) {
  const card = el("article", "", "approval");
  const head = el("div", "", "head");
  const timer = el("span", "", "timer y");

  timer.dataset.expires = a.expires_at;

  head.append(el("b", a.tool), timer);

  const args = el("dl");

  Object.entries(a.arguments).forEach(([k, v]) => {
    args.append(el("dt", k), el("dd", v));
  });

  const actions = el("div", "", "actions");

  [["approve", "✓ Approve and run", "yes"], ["reject", "✕ Reject", "no"]]
    .forEach(([decision, label, cls]) => {
      const b = el("button", label, cls);

      b.type = "button";
      b.disabled = busy.has(a.id);
      b.onclick = () => decide(a, decision, actions);

      actions.append(b);
    });

  card.append(
    head,
    el("p", `${a.reason} · risk ${a.risk_score} · requested by ${a.user_id}`, "muted"),
    args,
    actions
  );

  return card;
}

async function decide(a, decision, actions) {
  busy.add(a.id);

  actions.querySelectorAll("button").forEach(b => {
    b.disabled = true;
  });

  try {
    const r = await api(
      `/approve/${encodeURIComponent(a.id)}`,
      {
        decision,
        approver: "human-reviewer"
      }
    );

    if (r.error) {
      banner(r.error);
    } else {
      banner(
        r.executed
          ? "Approved. The simulated action ran once."
          : "Rejected. Nothing was executed.",
        r.executed ? "g" : "y"
      );
    }

  } catch (e) {
    banner("Decision not confirmed: " + e.message);
  }

  busy.delete(a.id);
  queueKey = null;

  await refresh();
}

/* ---------- timer ---------- */

function tick() {
  document.querySelectorAll(".timer").forEach(t => {
    const s = Math.max(
      0,
      Math.round(t.dataset.expires - Date.now() / 1000)
    );

    t.textContent = s
      ? `expires in ${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`
      : "expired";
  });
}

/* ---------- logs, outbox, tools ---------- */

function emptyRow(text, cls = "muted") {
  const tr = el("tr");
  const td = el("td", text, cls);

  td.colSpan = 6;
  tr.append(td);

  return tr;
}

function showLogs() {
  if (logs instanceof Error) {
    return $("logs").replaceChildren(
      emptyRow("Could not load logs: " + logs.message, "r")
    );
  }

  const want = $("filter").value;

  const rows = logs
    .filter(l => !want || l.decision === want)
    .map(l => {
      const tr = el("tr");
      const decision = el("td");

      decision.append(
        l.decision
          ? chip(l.decision)
          : el("span", "–", "muted")
      );

      tr.append(
        el("td", new Date(l.timestamp * 1000).toLocaleString()),
        el("td", l.event.replaceAll("_", " ")),
        el("td", l.tool || "–"),
        decision,
        el("td", l.risk_score ?? "–"),
        el("td", l.reason || "–")
      );

      return tr;
    });

  $("logs").replaceChildren(
    ...(rows.length ? rows : [emptyRow("No matching activity yet.")])
  );
}

function showOutbox(items) {
  $("outbox").replaceChildren(
    ...items.slice().reverse().map(m => {
      const d = el("div", "", "row");

      d.append(
        el("b", m.to),
        el("span", m.subject)
      );

      return d;
    })
  );

  if (!items.length) {
    $("outbox").append(
      el("p", "Nothing has been sent.", "muted")
    );
  }
}

/* ---------- load information ---------- */

let info = null;

async function loadInfo() {
  try {
    const [tools, demos] = await Promise.all([
      api("/tools"),
      api("/demo-tasks")
    ]);

    if (info) return;

    info = { tools, demos };

    tools.users.forEach(u => {
      $("user").add(
        new Option(`${u.id} (${u.role})`, u.id)
      );
    });

    demos.forEach(d => {
      $("demo").add(
        new Option(`${d.category}: ${d.expected}`, d.id)
      );
    });

    $("toolList").replaceChildren(
      ...tools.tools.map(t => {
        const d = el("div", "", "row");

        const who = tools.users
          .filter(u => u.tools.includes(t.name))
          .map(u => u.id)
          .join(", ");

        const text = el("div");

        text.append(
          el("b", t.name),
          el("p", `${t.description} Users: ${who}`, "muted")
        );

        d.append(
          text,
          el(
            "span",
            t.requires_approval
              ? "◷ Needs approval"
              : "✓ Allowed if clean",
            "chip " + (t.requires_approval ? "y" : "g")
          )
        );

        return d;
      })
    );

  } catch (e) {
    // Retried on the next refresh
  }
}

/* ---------- live scan ---------- */

let mode = "task";

function setMode(m) {
  mode = m;

  $("modeTask").setAttribute("aria-pressed", m === "task");
  $("modeScan").setAttribute("aria-pressed", m === "scan");

  $("demoWrap").hidden = $("userWrap").hidden = m !== "task";

  $("run").textContent = m === "task"
    ? "Run task →"
    : "Scan text →";

  $("input").maxLength = m === "task" ? 2000 : 20000;

  $("input").placeholder = m === "task"
    ? "Tell the agent what to do, e.g. Read email email_002"
    : "Paste an email or document to check for prompt injection";

  $("input").value = $("input").value.slice(
    0,
    $("input").maxLength
  );

  count();
}

const count = () => {
  $("count").textContent =
    `${$("input").value.length} / ${$("input").maxLength}`;
};

/* ---------- result display ---------- */

function result(ringText, color, decision, summary, details = []) {
  $("ring").textContent = ringText;
  $("ring").className = "ring " + color;

  $("decision").textContent = decision;
  $("decision").className = color;

  $("summary").textContent = summary;

  $("details").replaceChildren(...details);
}

/* ---------- scan result ---------- */

function showScan(r) {
  const found = r.matched_patterns.map(p => {
    const d = el("div", "", "row");

    d.append(
      el("b", p.category.replaceAll("_", " ")),
      el("code", p.pattern)
    );

    return d;
  });

  const note = r.decision === "ALLOW"
    ? "Not flagged. This is not permission to act."
    : r.reason;

  result(
    `${r.risk_score}`,
    COLORS[r.decision],
    LABELS[r.decision],
    `${r.risk_level} risk. ${note}`,
    found
  );
}

/* ---------- task result ---------- */

function showTask(r) {
  const overall = r.status === "blocked"
    ? "BLOCK"
    : r.status === "pending_approval"
      ? "APPROVAL"
      : "ALLOW";

  const steps = r.steps.map(s => {
    const d = el("div", "", "step");
    const head = el("div", "", "head");

    head.append(
      el("b", `${s.step}. ${s.tool}`),
      chip(s.decision)
    );

    d.append(
      head,
      el(
        "p",
        `${s.reason} · risk ${s.risk_score} · from ${
          s.origin === "tool_output"
            ? "content the agent read"
            : "your task"
        }`,
        "muted"
      )
    );

    if (s.error) {
      d.append(
        el("p", "Tool error: " + s.error, "r")
      );
    }

    if (s.output) {
      d.append(
        el("pre", JSON.stringify(s.output, null, 2))
      );
    }

    return d;
  });

  if (!steps.length && r.status === "completed") {
    return result(
      `${r.task_risk_score}`,
      "muted",
      "NO ACTION",
      r.summary
    );
  }

  result(
    `${r.task_risk_score}`,
    COLORS[overall],
    LABELS[overall],
    r.summary,
    steps
  );
}

/* ---------- run task or scan ---------- */

async function run() {
  const text = $("input").value.trim();

  if (!text) {
    return result(
      "—",
      "y",
      "Nothing to check",
      "Enter a task or some text first."
    );
  }

  $("run").disabled =
    $("modeTask").disabled =
    $("modeScan").disabled = true;

  banner("");

  result(
    "…",
    "muted",
    "Checking",
    "Waiting for the firewall…"
  );

  try {
    if (mode === "scan") {
      showScan(
        await api("/scan", { text })
      );
    } else {
      showTask(
        await api("/task", {
          task: text,
          user_id: $("user").value || "demo-user"
        })
      );
    }

  } catch (e) {
    result(
      "!",
      "r",
      "NOT APPROVED",
      "Request failed: " + e.message
    );
  }

  $("run").disabled =
    $("modeTask").disabled =
    $("modeScan").disabled = false;

  await refresh();
}

/* ---------- start ---------- */

$("run").onclick = run;

$("modeTask").onclick = () => setMode("task");
$("modeScan").onclick = () => setMode("scan");

$("input").oninput = count;
$("filter").onchange = showLogs;

$("demo").onchange = () => {
  const d = info && info.demos.find(
    x => x.id === $("demo").value
  );

  if (d) {
    $("input").value = d.task;
    count();
  }
};

setMode("task");

if (location.protocol === "file:") {
  banner(
    "Open this dashboard at http://127.0.0.1:8000 after starting the server, not as a file."
  );
} else {
  refresh();

  setInterval(refresh, 5000);
  setInterval(tick, 1000);
}