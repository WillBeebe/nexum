// The example is local. Only the published Go program verifies the signed handoffs.
(() => {
  "use strict";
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
    status = one("#copy-status");
  let previous, timer, returnFocus;

  function select(link, active, type = "step") {
    if (active) link.setAttribute("aria-current", type);
    else link.removeAttribute("aria-current");
  }
  function clearFeedback() {
    clearTimeout(timer);
    status.textContent = "";
    field.hidden = true;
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
    all(".primary a").forEach((a) => select(a, a.hash === "#" + name, "page"));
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
        const hash = await crypto.subtle.digest("SHA-256", bytes);
        if (check !== id) return;
        const hex = Array.from(new Uint8Array(hash), (v) => v.toString(16).padStart(2, "0")).join("");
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
  render(true);
  document.body.classList.add("ready");
})();
