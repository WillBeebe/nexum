/* Catena 1.0 interactive identity gesture — 02 Nexum (The witness seal) */
/* Strict CSP compatible: zero eval, zero inline event handlers, cid-nexum- prefixed IDs. */
(function () {
  "use strict";

  var SLUG = "nexum";
  var NAME = "Nexum";
  var WORLD_TITLE = "The witness seal";
  var DESCRIPTION = "Two numbered seats on an engraved certificate.";
  var DISCLOSURE = "This picture shows the idea. No signatures are made or checked here.";
  var INITIAL = 0;
  var OPPOSITE = 2;
  var DEVICE_D = "M8 27L29 6 50 27 29 48Z M46 27L67 6 88 27 67 48Z M24 27H72M29 21V33M67 21V33";

  var TAU = Math.PI * 2;
  var sin = Math.sin, cos = Math.cos;
  var display = "d";

  function rep(n, fn) { var s = ""; for (var j = 0; j < n; j++) s += fn(j); return s; }
  function f(n) { return Math.round(n * 100) / 100; }
  function pt(x, y) { return f(x) + "," + f(y); }
  function polar(x, y, r, a) { return pt(x + r * cos(a), y + r * sin(a)); }
  function R(x, y, b, h, c, rx, e) {
    rx = rx === undefined ? 0 : rx; e = e || "";
    return '<rect x="' + f(x) + '" y="' + f(y) + '" width="' + f(b) + '" height="' + f(h) + '" rx="' + rx + '" fill="' + c + '" ' + e + '/>';
  }
  function C(x, y, r, c, s, a, e) {
    c = c === undefined ? "none" : c; s = s === undefined ? "none" : s; a = a === undefined ? 1 : a; e = e || "";
    return '<circle cx="' + f(x) + '" cy="' + f(y) + '" r="' + f(r) + '" fill="' + c + '" stroke="' + s + '" stroke-width="' + a + '" ' + e + '/>';
  }
  function P(d, c, s, a, e) {
    c = c === undefined ? "none" : c; s = s === undefined ? "none" : s; a = a === undefined ? 1 : a; e = e || "";
    return '<path d="' + d + '" fill="' + c + '" stroke="' + s + '" stroke-width="' + a + '" ' + e + '/>';
  }
  function G(b, t, e) { return '<g transform="' + (t || "") + '" ' + (e || "") + '>' + b + '</g>'; }
  function op(b, x) { return G(b, "", 'opacity="' + x + '"'); }
  function path(n, fn) { return "M" + rep(n, function (j) { return (j ? "L" : "") + fn(j); }); }
  function star(x, y, r, r2, n, a) {
    a = a || 0;
    return P(path(n * 2, function (j) { return polar(x, y, j % 2 ? r2 : r, a + j * Math.PI / n); }) + "Z", "currentColor");
  }
  function T(s, x, y, size, clr, font, wt, anc, ls) {
    wt = wt === undefined ? 500 : wt; anc = anc || "middle"; ls = ls === undefined ? 0 : ls;
    return '<text x="' + x + '" y="' + y + '" text-anchor="' + anc + '" fill="' + clr + '" class="d" font-size="' + size + '" font-weight="' + wt + '" letter-spacing="' + ls + '">' + s + '</text>';
  }
  function ring(x, y, r, n, c) {
    return rep(n, function (j) {
      var a = j * TAU / n;
      return P("M" + polar(x, y, r, a) + "L" + polar(x, y, r + (j % 5 ? 6 : 14), a), "none", c, j % 5 ? 1.2 : 2);
    });
  }

  function renderArt(v) {
    var ink = "#00694a", paper = "#f4fdf4", mint = "#d3f3dc", red = "#d42a14", muted = "#7fc3a2";
    var d = R(0, 0, 800, 480, mint);
    d += R(18, 18, 764, 444, paper, 2, 'stroke="' + ink + '" stroke-width="3"');
    d += R(28, 28, 744, 424, "none", 1, 'stroke="' + ink + '" stroke-width="1"');
    d += op(rep(24, function (j) {
      return P(path(90, function (t) { return pt(42 + t * 8, 232 + (j - 12) * 12 + 14 * sin(t * 0.2 + j * 0.28)); }), "none", ink, 0.75);
    }), 0.16);

    function seal(x, y, r, clr, phase, dashed) {
      var dashAttr = dashed ? ' stroke-dasharray="5 5"' : "";
      var out = rep(12, function (j) {
        return P(path(240, function (l) {
          var t = l * TAU / 240;
          return polar(x, y, r * (0.78 + 0.11 * sin(14 * t + phase + j * 0.2) + 0.007 * j), t);
        }), "none", clr, 1.2, dashAttr);
      });
      out += C(x, y, r * 0.61, paper, clr, 2, dashAttr);
      out += C(x, y, r * 0.54, "none", clr, 1.4, dashAttr);
      out += ring(x, y, r * 0.46, 40, clr);
      return out;
    }

    d += seal(258, 256, 138, ink, 0, false);
    d += seal(542, 256, 138, v === 1 ? muted : v === 2 ? red : red, 1, v === 1);
    d += T("I", 258, 279, 68, ink, display, 600);
    d += T(v === 1 ? "-" : v === 2 ? "III" : "II", 542, 279, 64, v === 1 ? muted : red, display, 600);
    d += P("M346 256l26-26 56 56 26-26M346 256l26 26 56-56 26 26", "none", ink, 4.5);
    d += T("NEXUM", 400, 100, 50, ink, display, 600, "middle", 8);
    d += T(v === 1 ? "Seat II is empty" : v === 2 ? "Witness III is seated" : "Two witnesses", 400, 430, 27, v === 2 ? red : ink, display, 600, "middle", 1);
    d += rep(4, function (j) { return G(star(j % 2 ? 732 : 68, j < 2 ? 68 : 412, 20, 9, 8), "", 'color="' + ink + '"'); });
    return '<svg xmlns="http://www.w3.org/2000/svg" class="cid-art" role="img" aria-label="' + NAME + ': ' + WORLD_TITLE + '" viewBox="0 0 800 480" width="800" height="480"><title>' + NAME + ' / ' + WORLD_TITLE + '</title><desc>' + DESCRIPTION + '</desc>' + d + '</svg>';
  }

  function renderDevice(ink) {
    var stroke = ink || "#00694a";
    return '<svg xmlns="http://www.w3.org/2000/svg" role="img" aria-label="' + NAME + ' secondary device" viewBox="0 0 96 56" width="68" height="40"><title>' + NAME + ' / secondary device</title><path d="' + DEVICE_D + '" fill="none" stroke="' + stroke + '" stroke-width="3.1" stroke-linejoin="round" stroke-linecap="round"/></svg>';
  }

  function mount(hostEl) {
    if (!hostEl || hostEl.dataset.cidMounted === "true") return null;
    hostEl.dataset.cidMounted = "true";
    var state = INITIAL;

    hostEl.textContent = "";
    var stageEl = document.createElement("div");
    stageEl.className = "cid-stage";
    stageEl.setAttribute("data-cid-stage", SLUG);
    var controlsEl = document.createElement("div");
    controlsEl.className = "cid-controls";
    controlsEl.setAttribute("data-cid-controls", SLUG);
    var replyEl = document.createElement("p");
    replyEl.className = "cid-reply";
    replyEl.setAttribute("data-cid-reply", SLUG);
    replyEl.setAttribute("aria-live", "polite");
    var discEl = document.createElement("p");
    discEl.className = "cid-disclosure";
    discEl.textContent = DISCLOSURE;

    hostEl.appendChild(stageEl);
    hostEl.appendChild(controlsEl);
    hostEl.appendChild(replyEl);
    hostEl.appendChild(discEl);

    var labels = ["Empty seat II", "Seat witness III"];
    var replies = [
      "Two seats have to sign. Witness I has. Witness II has gone quiet.",
      "Witness I’s signature still stands. Seat II is empty, so nothing is approved yet.",
      "Witness III takes the seat. They still have to do a review of their own."
    ];

    function render() {
      stageEl.innerHTML = renderArt(state);
      replyEl.textContent = replies[state];
      controlsEl.textContent = "";

      if (state < 2) {
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "cid-btn cid-btn-strong";
        btn.textContent = labels[state];
        btn.addEventListener("click", function () { set(state + 1); });
        controlsEl.appendChild(btn);
      }
      if (state > 0) {
        var rst = document.createElement("button");
        rst.type = "button";
        rst.className = "cid-btn";
        rst.setAttribute("data-cid-reset", "true");
        rst.textContent = "Start over";
        rst.addEventListener("click", function () { set(INITIAL); });
        controlsEl.appendChild(rst);
      }

      hostEl.dispatchEvent(new CustomEvent("catena:identity-state", {
        bubbles: true,
        detail: { slug: SLUG, state: state, reply: replies[state] }
      }));
    }

    function set(nextV) {
      state = nextV;
      render();
    }

    stageEl.addEventListener("click", function () { set((state + 1) % 3); });
    render();
    return {
      getState: function () { return state; },
      setState: set,
      reset: function () { set(INITIAL); }
    };
  }

  function boot() {
    var hosts = document.querySelectorAll('[data-cid-mount="' + SLUG + '"], #cid-' + SLUG + '-mount');
    for (var j = 0; j < hosts.length; j++) mount(hosts[j]);
    var nodes = document.querySelectorAll('[data-cid-device="' + SLUG + '"]');
    for (var k = 0; k < nodes.length; k++) nodes[k].innerHTML = renderDevice("#00694a");
  }

  window.CatenaIdentity = window.CatenaIdentity || {};
  window.CatenaIdentity[SLUG] = {
    slug: SLUG,
    name: NAME,
    initial: INITIAL,
    opposite: OPPOSITE,
    mount: mount,
    renderArt: renderArt,
    renderDevice: renderDevice
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
