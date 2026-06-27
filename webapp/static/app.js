// ============================================================================
// Zero-Knowledge Proof Lab — front-end logic
// Plain fetch() calls to the Flask JSON API. No build step, no framework.
// ============================================================================

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

async function postJSON(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  return res.json();
}

async function getJSON(url) {
  const res = await fetch(url);
  return res.json();
}

function shortHash(h, n = 18) {
  if (!h) return "—";
  return h.length > n ? h.slice(0, n) + "…" : h;
}

function logLine(containerSel, text, cls = "info") {
  const el = document.createElement("div");
  el.className = "log-line " + cls;
  el.textContent = text;
  const container = $(containerSel);
  container.prepend(el);
  while (container.children.length > 60) container.removeChild(container.lastChild);
}

// ---------------------------------------------------------------------------
// Tabs
// ---------------------------------------------------------------------------

$$(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    $$(".tab").forEach((t) => t.classList.remove("active"));
    $$(".panel").forEach((p) => p.classList.remove("active"));
    tab.classList.add("active");
    $("#panel-" + tab.dataset.tab).classList.add("active");
  });
});

// ============================================================================
// QUESTION 1: TORNADO POOL
// ============================================================================

async function refreshQ1State() {
  const state = await getJSON("/api/q1/state");
  $("#q1-root-badge").textContent = "root: " + shortHash(state.root, 20);
  $("#q1-spent-count").textContent = state.spent_count;
  $("#q1-deposit-count").textContent = state.deposits.length;

  const tbody = $("#q1-deposits-table tbody");
  tbody.innerHTML = "";
  state.deposits.forEach((d, i) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `<td>${i}</td><td>${d.user_label}</td><td>${shortHash(d.commitment)}</td>`;
    tbody.appendChild(tr);
  });
}

$("#q1-btn-deposit").addEventListener("click", async () => {
  const label = $("#q1-dep-label").value.trim() || "user";
  const secret = $("#q1-dep-secret").value.trim();
  const result = await postJSON("/api/q1/deposit", { user_label: label, secret });
  logLine("#q1-log", result.log, "ok");
  logLine("#q1-log", `Your secret (save it!): ${result.secret_for_display}`, "info");
  $("#q1-wd-secret").value = result.secret_for_display;
  $("#q1-wd-index").value = result.index;
  $("#q1-wd-label").value = label;
  $("#q1-cr-secret").value = result.secret_for_display;
  $("#q1-dep-secret").value = "";
  refreshQ1State();
});

$("#q1-btn-withdraw").addEventListener("click", async () => {
  const label = $("#q1-wd-label").value.trim() || "withdrawer";
  const secret = $("#q1-wd-secret").value.trim();
  const leaf_index = parseInt($("#q1-wd-index").value, 10);
  if (!secret || isNaN(leaf_index)) {
    logLine("#q1-log", "Enter a secret and a leaf index first.", "fail");
    return;
  }
  const result = await postJSON("/api/q1/withdraw", { user_label: label, secret, leaf_index });
  logLine("#q1-log", result.log, result.success ? "ok" : "fail");
  refreshQ1State();
});

$("#q1-btn-cr").addEventListener("click", async () => {
  const secret = $("#q1-cr-secret").value.trim();
  const rounds = parseInt($("#q1-cr-rounds").value, 10) || 20;
  if (!secret) {
    logLine("#q1-log", "Enter a secret to run challenge-response rounds.", "fail");
    return;
  }
  const result = await postJSON("/api/q1/challenge_response", { secret, rounds });
  logLine("#q1-log", `[CHALLENGE-RESPONSE] passed ${result.passed}/${result.rounds} rounds`, "ok");
});

$("#q1-atk-guess").addEventListener("click", async () => {
  const idx = parseInt($("#q1-wd-index").value, 10) || 0;
  const result = await postJSON("/api/q1/attack/guess", { leaf_index: idx });
  logLine("#q1-log", result.log || result.reason, result.success ? "ok" : "fail");
  refreshQ1State();
});

$("#q1-atk-replay").addEventListener("click", async () => {
  const secret = $("#q1-wd-secret").value.trim();
  const idx = parseInt($("#q1-wd-index").value, 10) || 0;
  if (!secret) {
    logLine("#q1-log", "Need a secret in the withdraw box to replay.", "fail");
    return;
  }
  const result = await postJSON("/api/q1/attack/replay", { secret, leaf_index: idx });
  logLine("#q1-log", result.log || result.reason, result.success ? "ok" : "fail");
  refreshQ1State();
});

$("#q1-atk-mismatch").addEventListener("click", async () => {
  const secret = $("#q1-wd-secret").value.trim();
  const idx = parseInt($("#q1-wd-index").value, 10) || 0;
  const wrongIndex = idx + 1;
  if (!secret) {
    logLine("#q1-log", "Need a secret in the withdraw box to test mismatch.", "fail");
    return;
  }
  const result = await postJSON("/api/q1/attack/mismatch", { secret, wrong_index: wrongIndex });
  logLine("#q1-log", result.log || result.reason, result.success ? "ok" : "fail");
  refreshQ1State();
});

$("#q1-btn-reset").addEventListener("click", async () => {
  await postJSON("/api/q1/reset", {});
  $("#q1-log").innerHTML = "";
  logLine("#q1-log", "Pool reset.", "info");
  refreshQ1State();
});

// ============================================================================
// QUESTION 2 PART 1: PIN PROOF
// ============================================================================

async function refreshQ2P1State() {
  const state = await getJSON("/api/q2p1/state");
  $("#q2p1-commitment").textContent = state.pin_commitment;
}

$("#q2p1-btn-set").addEventListener("click", async () => {
  const pin = $("#q2p1-pin").value.trim();
  const result = await postJSON("/api/q2p1/new_pin", { pin });
  if (result.error) {
    alert(result.error);
    return;
  }
  $("#q2p1-commitment").textContent = result.pin_commitment;
  $("#q2p1-reveal").style.display = "none";
  $("#q2p1-pin").value = "";
});

$("#q2p1-btn-reveal").addEventListener("click", async () => {
  const result = await getJSON("/api/q2p1/reveal_pin");
  const box = $("#q2p1-reveal");
  box.textContent = `Actual PIN (debug only — a real verifier never sees this): ${result.pin}`;
  box.style.display = "block";
});

$("#q2p1-btn-run").addEventListener("click", async () => {
  const rounds = parseInt($("#q2p1-rounds").value, 10) || 100;
  const result = await postJSON("/api/q2p1/run", { rounds });

  $("#q2p1-honest-rate").textContent = `${result.honest_pass}/${result.rounds}`;
  $("#q2p1-cheat-rate").textContent = `${result.cheat_pass}/${result.rounds}`;
  $("#q2p1-theory").textContent =
    `Theoretical odds of a cheater passing all ${result.rounds} rounds: (1/2)^${result.rounds} ≈ ${result.theoretical_all_rounds.toExponential(2)}`;

  const tbody = $("#q2p1-table tbody");
  tbody.innerHTML = "";
  result.sample_log.forEach((r) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${r.round}</td>
      <td>${r.honest_challenge}</td>
      <td class="${r.honest_ok ? "ok-cell" : "fail-cell"}">${r.honest_ok ? "✓" : "✗"}</td>
      <td>${r.cheat_challenge}</td>
      <td>${r.cheat_guessed}</td>
      <td class="${r.cheat_ok ? "fail-cell" : "ok-cell"}">${r.cheat_ok ? "passed" : "caught"}</td>
    `;
    tbody.appendChild(tr);
  });
});

// ============================================================================
// QUESTION 2 PART 2: MERKLE ANONYMITY
// ============================================================================

async function refreshQ2P2State() {
  const state = await getJSON("/api/q2p2/state");
  $("#q2p2-root").textContent = state.root;
  const tbody = $("#q2p2-leaves-table tbody");
  tbody.innerHTML = "";
  state.coins.forEach((c, i) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `<td>${i}</td><td>${c}</td>`;
    tbody.appendChild(tr);
  });
}

$("#q2p2-btn-rebuild").addEventListener("click", async () => {
  await postJSON("/api/q2p2/rebuild", {});
  $("#q2p2-log").innerHTML = "";
  logLine("#q2p2-log", "Tree rebuilt with new random deposits.", "info");
  refreshQ2P2State();
});

$("#q2p2-btn-verify").addEventListener("click", async () => {
  const leaf_index = parseInt($("#q2p2-leaf-index").value, 10);
  if (isNaN(leaf_index) || leaf_index < 0 || leaf_index > 9) {
    logLine("#q2p2-log", "Enter an index between 0 and 9.", "fail");
    return;
  }
  const result = await postJSON("/api/q2p2/verify", { leaf_index });
  logLine(
    "#q2p2-log",
    `Verifying leaf ${result.leaf_index} (${shortHash(result.leaf, 24)}) against root ${shortHash(result.root, 16)} -> ${result.valid ? "VALID" : "INVALID"}`,
    result.valid ? "ok" : "fail"
  );
});

$("#q2p2-btn-forge").addEventListener("click", async () => {
  const leaf = $("#q2p2-fake-leaf").value.trim() || "not-a-real-deposit";
  const result = await postJSON("/api/q2p2/verify_forged", { leaf, copied_proof_index: 0 });
  logLine(
    "#q2p2-log",
    `Forged leaf "${leaf}" with proof copied from index 0 -> ${result.valid ? "VALID (bug!)" : "INVALID — correctly rejected"}`,
    result.valid ? "fail" : "ok"
  );
});

// ============================================================================
// Initial load
// ============================================================================

refreshQ1State();
refreshQ2P1State();
refreshQ2P2State();
