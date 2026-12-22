// Nexum homepage interactions: TurnLoop lease authority demo, release review graph,
// SHA-256 evidence inspector, quick start chapters, and deep-link hash routing.
(() => {
  "use strict";
  const one = (s) => document.querySelector(s);
  const all = (s) => Array.from(document.querySelectorAll(s));

  const nodes = all("[data-node]");
  const records = all("[data-record]");
  const steps = records.map((r) => r.dataset.record);
  const chapters = all("[data-chapter]");
  const pages = chapters.map((r) => r.dataset.chapter);

  function setCurrent(el, active, type = "step") {
    if (active) el.setAttribute("aria-current", type);
    else el.removeAttribute("aria-current");
  }

  // ---------- 1. Thinking Loop: Lease Authority & Fence Demo ----------
  // Exact rule from Nectere v2.0.0:
  //   internal/turnloop/contract/policy.fari (decision action_authority)
  //   internal/turnloop/commons/lifecycle.go (owner epoch / fence check)
  //   internal/turnloop/runtime/dispatch.go (authorizeActionLocked & isActionRewritingActiveLease)
  const VALID_ACTIONS = new Set([
    "expand", "contract", "consolidate", "yield",
    "split_task", "merge_tasks", "reorder_tasks",
    "assign_member", "wake_member", "retire_member",
    "taper_model", "escalate_model", "invoke_helper",
    "start_verification", "request_reproduction", "route_discrepancy",
    "propose_settlement", "emit_proposal"
  ]);

  // Each answer names the line in policy.fari (or the lifecycle check) that gives it.
  function evaluateLoop(action, role, rewriteLease, epochCurrent, inScope, inBudget) {
    const say = (verdict, stamp, file, line, hit, text) => ({ verdict, stamp, file, line, hit, text });
    const POLICY = "contract/policy.fari", LIFE = "commons/lifecycle.go";
    if (!epochCurrent) {
      return say("refuse", "No", LIFE, 58, "epoch",
        "Something changed after the move was picked, so it’s out of date. The loop has to look again.");
    }
    if (rewriteLease) {
      return say("refuse", "No", POLICY, 105, "lease",
        "Someone is working on that job right now. The move has to wait until they finish, hand it over or run out of time.");
    }
    if (!VALID_ACTIONS.has(action)) {
      return say("refuse", "No", POLICY, 112, "action",
        "That isn’t one of the 18 moves the loop is allowed to make.");
    }
    if (action === "propose_settlement") {
      if (role === "coordinator" && inScope) {
        return say("propose_only", "Ask first", POLICY, 106, "action",
          "The loop can suggest closing the goal. It can’t close it.");
      }
      return say("refuse", "No", POLICY, 107, role === "coordinator" ? "scope" : "role",
        role === "coordinator"
          ? "You can’t propose closing a goal that isn’t yours."
          : "Only the coordinator can propose closing the goal.");
    }
    if (action === "emit_proposal") {
      return say("propose_only", "Ask first", POLICY, 108, "action",
        "Asking for approval is always fine. Nothing changes until someone with the authority says yes.");
    }
    if (role !== "coordinator") {
      return say("propose_only", "Ask first", POLICY, 111, "role",
        "Advice can’t approve itself. This becomes a suggestion for the coordinator.");
    }
    if (!inScope || !inBudget) {
      return say("propose_only", "Ask first", POLICY, 110, inScope ? "budget" : "scope",
        inScope
          ? "The budget is used up, so this turns into a request."
          : "This is outside the group’s goal, so it turns into a request.");
    }
    return say("apply", "Go ahead", POLICY, 109, "",
      "The coordinator may do this on its own: it’s in scope, there’s budget, and nobody’s job is disturbed.");
  }

  function initLoopDemo() {
    const actionEl = one("#loop-action");
    const roleEl = one("#loop-role");
    const rewriteEl = one("#loop-rewrite");
    const epochEl = one("#loop-epoch");
    const scopeEl = one("#loop-scope");
    const budgetEl = one("#loop-budget");
    const verdictBox = one("#loop-verdict");
    if (!actionEl || !verdictBox) return;

    function update() {
      const action = actionEl.value;
      const role = roleEl.value;
      const rewrite = rewriteEl.checked;
      const epoch = epochEl.checked;
      const scope = scopeEl.checked;
      const budget = budgetEl.checked;
      const res = evaluateLoop(action, role, rewrite, epoch, scope, budget);

      verdictBox.dataset.verdict = res.verdict;
      one("#loop-stamp").textContent = res.stamp;
      one("#loop-why").textContent = res.text;
      const src = one("#loop-meta");
      src.textContent = res.file.split("/").pop() + ", line " + res.line;
      src.href = "https://github.com/WillBeebe/nectere/blob/v2.0.0/internal/turnloop/" + res.file + "#L" + res.line;

      const gates = {
        epoch: epoch ? "Yes" : "No",
        lease: rewrite ? "No" : "Yes",
        action: VALID_ACTIONS.has(action) ? "Yes" : "No",
        role: role === "coordinator" ? "Yes" : "No",
        scope: scope ? "Yes" : "No",
        budget: budget ? "Yes" : "No"
      };
      all("#loop-gates li").forEach((li) => {
        const key = li.dataset.gate;
        const g = gates[key];
        if (!g) return;
        const no = g === "No";
        li.className = (no ? "g-fail" : "g-pass") + (res.hit === key ? " g-hit" : "");
        const b = li.querySelector("b");
        if (b) b.textContent = res.hit === key ? g + ", and that decides it" : g;
      });
    }

    [actionEl, roleEl, rewriteEl, epochEl, scopeEl, budgetEl].forEach((el) => {
      el.addEventListener("change", update);
    });
    update();
  }

  // ---------- 2. Pure-JS SHA-256 fallback ----------
  function sha256Fallback(bytes) {
    const K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];
    const H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const len = bytes.length, bitLen = len * 8;
    const total = ((len + 9 + 63) >> 6) << 6;
    const buf = new Uint8Array(total);
    buf.set(bytes);
    buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(total - 4, bitLen >>> 0, false);
    dv.setUint32(total - 8, Math.floor(bitLen / 0x100000000), false);
    const w = new Uint32Array(64);
    for (let i = 0; i < total; i += 64) {
      for (let t = 0; t < 16; t++) w[t] = dv.getUint32(i + t * 4, false);
      for (let t = 16; t < 64; t++) {
        const s0 = ((w[t - 15] >>> 7) | (w[t - 15] << 25)) ^ ((w[t - 15] >>> 18) | (w[t - 15] << 14)) ^ (w[t - 15] >>> 3);
        const s1 = ((w[t - 2] >>> 17) | (w[t - 2] << 15)) ^ ((w[t - 2] >>> 19) | (w[t - 2] << 13)) ^ (w[t - 2] >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let j = 0; j < 64; j++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[j] + w[j]) >>> 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    return H.map((v) => v.toString(16).padStart(8, "0")).join("");
  }

  async function digestHex(bytes) {
    if (window.crypto?.subtle?.digest) {
      const hash = await crypto.subtle.digest("SHA-256", bytes);
      return Array.from(new Uint8Array(hash), (v) => v.toString(16).padStart(2, "0")).join("");
    }
    return sha256Fallback(bytes);
  }

  // ---------- 3. Agreement Graph, Evidence Inspector & Quick Start Guide ----------
  function selectAgreement(step) {
    const s = steps.includes(step) ? step : "decision";
    nodes.forEach((el) => setCurrent(el, el.dataset.node === s));
    all("[data-caption]").forEach((p) => (p.hidden = p.dataset.caption !== s));
    const map = one(".map");
    if (map) map.dataset.active = s;
    const il = one("#inspect-link");
    if (il) il.href = "#inspector/" + s;
  }

  function selectInspector(step) {
    const s = steps.includes(step) ? step : "patch";
    all("[data-step]").forEach((el) => setCurrent(el, el.dataset.step === s));
    records.forEach((el) => (el.hidden = el.dataset.record !== s));
    const help = one("#byte-help");
    if (help) help.hidden = s === "plan";
    const see = one("#see-node");
    if (see) see.href = "#agreement/" + s;
    const next = steps[steps.indexOf(s) + 1];
    const nextBtn = one("#next");
    if (nextBtn) {
      nextBtn.textContent = next ? "Next record" : "Run it yourself";
      nextBtn.href = next ? "#inspector/" + next : "#guide";
    }
  }

  function selectGuide(chapter) {
    const ch = pages.includes(chapter) ? chapter : "start";
    chapters.forEach((el) => (el.hidden = el.dataset.chapter !== ch));
    all(".chapters a").forEach((a) => setCurrent(a, a.hash === "#guide/" + ch));
    const folio = one("#folio");
    if (folio) folio.textContent = "Step " + (pages.indexOf(ch) + 1) + " of 3";
  }

  function syncFromHash(scroll) {
    const raw = location.hash.slice(1);
    if (!raw) {
      selectAgreement("decision");
      selectInspector("patch");
      selectGuide("start");
      return;
    }
    const [section, key] = raw.split("/");
    if (section === "agreement") {
      selectAgreement(key || "decision");
      if (scroll && one("#agreement")) one("#agreement").scrollIntoView({ block: "start" });
    } else if (section === "inspector") {
      selectInspector(key || "patch");
      if (scroll && one("#inspector")) one("#inspector").scrollIntoView({ block: "start" });
    } else if (section === "guide") {
      selectGuide(key || "start");
      if (scroll && one("#guide")) one("#guide").scrollIntoView({ block: "start" });
    } else {
      const target = document.getElementById(section);
      if (target && target.matches("details")) {
        target.open = true;
        if (scroll) target.scrollIntoView({ block: "start" });
      }
    }
  }

  // Click handlers on interactive links so switching tabs/steps updates in place without jarring jumps
  nodes.forEach((a) => a.addEventListener("click", (e) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    const s = a.dataset.node;
    selectAgreement(s);
    history.replaceState(null, "", "#agreement/" + s);
  }));
  all("[data-step]").forEach((a) => a.addEventListener("click", (e) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    const s = a.dataset.step;
    selectInspector(s);
    history.replaceState(null, "", "#inspector/" + s);
  }));
  all(".chapters a").forEach((a) => a.addEventListener("click", (e) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    const ch = a.hash.split("/")[1] || "start";
    selectGuide(ch);
    history.replaceState(null, "", "#guide/" + ch);
  }));
  all(".chapters-body a.more[href^='#guide/']").forEach((a) => a.addEventListener("click", (e) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    const ch = a.hash.split("/")[1] || "start";
    selectGuide(ch);
    history.replaceState(null, "", "#guide/" + ch);
  }));
  const nextBtn = one("#next");
  if (nextBtn) {
    nextBtn.addEventListener("click", (e) => {
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
      const href = nextBtn.getAttribute("href") || "";
      if (href.startsWith("#inspector/")) {
        e.preventDefault();
        const s = href.split("/")[1];
        selectInspector(s);
        history.replaceState(null, "", "#inspector/" + s);
      }
    });
  }
  const inspectLink = one("#inspect-link");
  if (inspectLink) {
    inspectLink.addEventListener("click", () => {
      const s = (inspectLink.getAttribute("href") || "").split("/")[1] || "decision";
      selectInspector(s);
    });
  }
  const seeNode = one("#see-node");
  if (seeNode) {
    seeNode.addEventListener("click", () => {
      const s = (seeNode.getAttribute("href") || "").split("/")[1] || "patch";
      selectAgreement(s);
    });
  }

  window.addEventListener("hashchange", () => syncFromHash(true));

  // ---------- 4. Artifact Byte Verifiers ----------
  all(".artifact").forEach((box) => {
    const input = box.querySelector("textarea");
    const result = box.querySelector('[role="status"]');
    if (!input || !result) return;
    let check = 0;
    function clearResult() {
      check++;
      result.textContent = "";
      delete box.dataset.result;
    }
    input.addEventListener("input", clearResult);
    box.querySelector("[data-reset]").addEventListener("click", () => {
      clearResult();
      input.value = input.defaultValue;
      input.focus();
    });
    box.querySelector("[data-check]").addEventListener("click", async () => {
      const id = ++check;
      try {
        const bytes = new TextEncoder().encode(input.value);
        const hex = await digestHex(bytes);
        if (check !== id) return;
        const sizeOk = bytes.length === Number(box.dataset.size);
        const exact = sizeOk && hex === box.dataset.digest;
        box.dataset.result = exact ? "match" : "changed";
        result.textContent = exact
          ? "It matches. Nothing has changed."
          : sizeOk
            ? "It doesn’t match. The text has changed."
            : "It doesn’t match. The text is now " + bytes.length + " bytes long.";
      } catch {
        if (check === id) result.textContent = "This browser can’t work out the fingerprint.";
      }
    });
  });

  // ---------- 5. Copy Brief & Command Copy Fallback ----------
  const statusEl = one("#copy-status");
  let timer;
  all("[data-brief]").forEach((btn) => btn.addEventListener("click", async (e) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    const field = one("#agent-instructions");
    if (!field) return;
    clearTimeout(timer);
    try {
      await navigator.clipboard.writeText(field.defaultValue);
      if (statusEl) {
        statusEl.textContent = "Copied. Paste it into your agent.";
        timer = setTimeout(() => { statusEl.textContent = ""; }, 3500);
      }
    } catch {
      field.focus();
      field.select();
      if (statusEl) statusEl.textContent = "The brief is selected. Copy it into your agent.";
    }
  }));

  initLoopDemo();
  selectAgreement("decision");
  selectInspector("patch");
  selectGuide("start");
  syncFromHash(false);
  document.body.classList.add("ready");
})();
