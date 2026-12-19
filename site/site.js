// The example is local. Only the published Go program verifies the signed handoffs.
(() => {
  "use strict";
  const SITE_THEME_KEY = "catena.siteTheme.v1";
  const one = (selector) => document.querySelector(selector);
  const all = (selector) => Array.from(document.querySelectorAll(selector));
  const views = all(".view");
  const nodes = all("[data-node]");
  const records = all("[data-record]");
  const steps = records.map((r) => r.dataset.record);
  const chapters = all("[data-chapter]");
  const pages = chapters.map((r) => r.dataset.chapter);
  const defaults = { agreement: "decision", inspector: "patch", guide: "start" };
  const titles = {
    agreement: "Verifiable agreements for agents",
    inspector: "Evidence inspector",
    guide: "First agreement",
  };
  const legacy = {
    "what-is-nexum": "agreement",
    examples: "guide",
    "scale-proof": "inspector",
    architecture: "inspector",
    "v2-protocol": "inspector",
    deployments: "inspector",
  };
  const field = one("#agent-instructions"),
    status = one("#copy-status"),
    themeToggle = one("#theme-toggle");
  let previous, timer, returnFocus;

  function applyTheme(theme) {
    const next = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try {
      window.localStorage.setItem(SITE_THEME_KEY, next);
    } catch {
      /* Ignore storage blocks under private browsing or file:// */
    }
    if (themeToggle) {
      themeToggle.setAttribute("aria-pressed", String(next === "light"));
      themeToggle.textContent = next === "light" ? "Dark mode" : "Light mode";
    }
  }

  function initTheme() {
    let saved = document.documentElement.getAttribute("data-theme") || "dark";
    try {
      const stored = window.localStorage.getItem(SITE_THEME_KEY);
      if (stored === "light" || stored === "dark") saved = stored;
    } catch {
      /* Fail open to default dark editorial theme */
    }
    applyTheme(saved);
    if (themeToggle) {
      themeToggle.addEventListener("click", () => {
        const cur = document.documentElement.getAttribute("data-theme") || "dark";
        applyTheme(cur === "light" ? "dark" : "light");
      });
    }
  }

  function select(link, active, type = "step") {
    if (active) link.setAttribute("aria-current", type);
    else link.removeAttribute("aria-current");
  }

  function clearFeedback() {
    clearTimeout(timer);
    status.textContent = "";
    field.hidden = true;
  }

  function sha256Fallback(bytes) {
    const K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    const H = [
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    const len = bytes.length;
    const bitLen = len * 8;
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
        h = g;
        g = f;
        f = e;
        e = (d + t1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0;
      H[1] = (H[1] + b) >>> 0;
      H[2] = (H[2] + c) >>> 0;
      H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0;
      H[5] = (H[5] + f) >>> 0;
      H[6] = (H[6] + g) >>> 0;
      H[7] = (H[7] + h) >>> 0;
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

  function render(initial = false) {
    const [hash, key] = location.hash.slice(1).split("/");
    const view =
      views.find((v) => v.id === hash) || views.find((v) => v.id === legacy[hash]) || one("#agreement");
    const name = view.id;
    const changed = previous !== name;
    views.forEach((v) => (v.hidden = v !== view));
    document.body.dataset.page = name;
    document.title = "Nexum — " + titles[name];
    all('.primary a[href^="#"]').forEach((a) => select(a, a.hash === "#" + name, "page"));
    if (name === "guide") {
      const chapter = pages.includes(key) ? key : defaults.guide;
      chapters.forEach((el) => (el.hidden = el.dataset.chapter !== chapter));
      all(".chapters a").forEach((a) => select(a, a.hash === "#guide/" + chapter));
      one("#folio").textContent = "Step 0" + (pages.indexOf(chapter) + 1) + " of 03";
    } else {
      const step = steps.includes(key) ? key : defaults[name];
      nodes.forEach((el) => select(el, el.dataset.node === step));
      all("[data-caption]").forEach((p) => (p.hidden = p.dataset.caption !== step));
      one(".map").dataset.active = step;
      one("#inspect-link").href = "#inspector/" + step;
      one("#see-node").href = "#agreement/" + step;
      all("[data-step]").forEach((el) => select(el, el.dataset.step === step));
      records.forEach((el) => (el.hidden = el.dataset.record !== step));
      one("#byte-help").hidden = step === "plan";
      const next = steps[steps.indexOf(step) + 1];
      one("#next").textContent = next ? "Next record →" : "Run it locally →";
      one("#next").href = next ? "#inspector/" + next : "#guide";
    }
    clearFeedback();
    const section = document.getElementById(hash);
    if (section?.matches("details")) {
      section.open = true;
      section.scrollIntoView({ block: "start" });
      if (!initial) section.querySelector("summary").focus({ preventScroll: true });
    } else if (changed) {
      if (!initial) view.querySelector("h1").focus({ preventScroll: true });
      window.scrollTo(0, 0);
    } else if (name === "inspector" && document.activeElement === one("#next")) {
      const record = one("[data-record]:not([hidden])");
      record.tabIndex = -1;
      record.focus({ preventScroll: true });
      one("#inspector .panel").scrollIntoView({ block: "start" });
    } else if (name === "guide" && document.activeElement === document.body && !initial) {
      one(".chapters [aria-current]").focus({ preventScroll: true });
    }
    previous = name;
  }

  // Anchors preserve deep links, back/forward and native open-in-new-tab.
  all('a[href^="#"]').forEach((a) =>
    a.addEventListener("click", (e) => {
      if (e.ctrlKey || e.shiftKey || e.metaKey || e.altKey) return;
      if (a.classList.contains("skip")) {
        e.preventDefault();
        one("main").focus();
      } else if (a.hash === location.hash && a.closest("header")) {
        window.scrollTo(0, 0);
      }
    }),
  );
  window.addEventListener("hashchange", () => render());

  all(".artifact").forEach((box) => {
    const input = box.querySelector("textarea"),
      result = box.querySelector('[role="status"]');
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
        const size = bytes.length === Number(box.dataset.size);
        const exact = size && hex === box.dataset.digest;
        box.dataset.result = exact ? "match" : "changed";
        result.textContent = exact
          ? "Size and digest match"
          : size
            ? "Digest mismatch"
            : "Size mismatch · " + bytes.length + " bytes";
      } catch {
        if (check === id) result.textContent = "Digest check unavailable in this browser.";
      }
    });
  });

  all("[data-brief],[data-copy]").forEach((button) =>
    button.addEventListener("click", async (e) => {
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
      e.preventDefault();
      clearFeedback();
      const isBrief = button.hasAttribute("data-brief");
      const text = isBrief
        ? field.defaultValue
        : button.closest(".commands").querySelector("code").textContent;
      try {
        await navigator.clipboard.writeText(text);
        status.textContent = isBrief
          ? "Setup brief copied. Paste it into your agent."
          : "Copied to clipboard.";
        timer = setTimeout(clearFeedback, 3500);
      } catch {
        returnFocus = button;
        field.value = text;
        field.setAttribute("aria-label", isBrief ? "Setup brief" : "Commands");
        field.hidden = false;
        field.focus();
        field.select();
        field.scrollIntoView({ block: "center" });
        status.textContent = "Text selected. Use Copy, then press Escape to return.";
      }
    }),
  );
  field.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      clearFeedback();
      returnFocus?.focus();
    }
  });
  initTheme();
  render(true);
  document.body.classList.add("ready");
})();
