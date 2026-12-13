"use strict";
/* Honeycomb Protocol — RESEARCH TOY. Deterministic seeded simulation.
   No cryptography, no network, no external resources. */
(function () {
  var CELL_SIZE = 4;
  var SCENARIOS = {
    small_group:  { members: 8,  script: ["join", "join", "leave"] },
    large_group:  { members: 24, script: ["join", "leave", "join", "compromise", "heal"] },
    high_churn:   { members: 16, script: ["join","leave","join","leave","join","leave","join","leave"] },
    compromise:   { members: 24, script: ["compromise", "heal", "compromise", "heal"] },
    join_leave:   { members: 12, script: ["join", "join", "leave", "leave", "join"] }
  };
  var POLICY_NOTES = {
    honeycomb: "Honeycomb: a join/leave rekeys only the leaf→cell→cluster→root path " +
      "(about log₂ n messages). A compromised cell exposes only its own members; " +
      "neighbouring cells keep their keys. Cost: cell/tree bookkeeping complexity.",
    pairwise: "Pairwise: every membership change talks to everyone else — O(n) now, " +
      "O(n²) to set up. Simple, and it honestly wins on tiny groups. A compromised " +
      "member exposes every pairwise channel they hold, i.e. traffic with the whole group.",
    sender_key: "Sender key: joining is cheap, but a leave forces every remaining member " +
      "to redistribute a fresh sender key — O(n). Each member holds everyone's sender " +
      "keys, so one compromise exposes the whole group's traffic until rekeyed."
  };

  /* deterministic PRNG (mulberry32) so traces are identical across policies */
  function rng(seed) {
    var a = seed >>> 0;
    return function () {
      a |= 0; a = (a + 0x6D2B79F5) | 0;
      var t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  var ONES = ["zero","one","two","three","four","five","six","seven","eight","nine","ten",
    "eleven","twelve","thirteen","fourteen","fifteen","sixteen","seventeen","eighteen","nineteen"];
  var TENS = ["","","twenty","thirty","forty","fifty","sixty","seventy","eighty","ninety"];
  function words(n) {
    n = Math.round(n);
    if (n < 0) return "minus " + words(-n);
    if (n < 20) return ONES[n];
    if (n < 100) return TENS[Math.floor(n / 10)] + (n % 10 ? "-" + ONES[n % 10] : "");
    if (n < 1000) return ONES[Math.floor(n / 100)] + " hundred" +
      (n % 100 ? " and " + words(n % 100) : "");
    if (n < 1000000) return words(Math.floor(n / 1000)) + " thousand" +
      (n % 1000 ? " " + words(n % 1000) : "");
    return String(n);
  }
  function pctWords(frac) {
    var p = Math.round(frac * 100);
    return words(p) + " percent (" + p + "%)";
  }

  var state = null;
  var playing = false;
  var $ = function (id) { return document.getElementById(id); };

  function policy() {
    var el = document.querySelector('input[name="policy"]:checked');
    return el ? el.value : "honeycomb";
  }
  function reducedMotion() {
    return $("motion").checked ||
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  }
  function delay(ms) {
    return new Promise(function (res) {
      setTimeout(res, reducedMotion() ? 0 : ms);
    });
  }

  function reset(scenarioName) {
    var sc = SCENARIOS[scenarioName] || SCENARIOS.large_group;
    state = {
      scenario: scenarioName, rand: rng(20261213),
      members: [], nextId: 1, epoch: 1,
      rekeyTotal: 0, lastCost: null, lastAction: "setup",
      compromisedCell: null, log: []
    };
    for (var i = 0; i < sc.members; i++) addMember(false);
    /* setup cost differs by policy — that is part of the honest comparison */
    var n = state.members.length;
    state.rekeyTotal = policy() === "pairwise" ? n * (n - 1) / 2
      : policy() === "sender_key" ? n * (n - 1) : n;
    state.lastCost = state.rekeyTotal;
    log("↺ Reset: " + words(n) + " members in " + words(cellCount()) +
        " cells under the " + policy().replace("_", " ") + " policy. Setup cost " +
        words(state.rekeyTotal) + " rekey messages.");
    render();
  }
  function cellCount() { return Math.max(1, Math.ceil(state.members.length / CELL_SIZE)); }
  function cellOf(member) { return Math.floor(state.members.indexOf(member) / CELL_SIZE); }
  function addMember(announce) {
    var m = { id: state.nextId++, exposed: false };
    state.members.push(m);
    return m;
  }

  /* --- cost model, mirroring CONTRACT slice A policies --- */
  function changeCost(kind) {
    var n = Math.max(1, state.members.length), p = policy();
    if (p === "honeycomb") return Math.ceil(Math.log2(Math.max(2, n))) + 2; /* path + cell */
    if (p === "pairwise") return Math.max(0, n - 1);
    return kind === "join" ? 1 : Math.max(0, n - 1); /* sender_key */
  }
  function blastRadius() {
    var n = Math.max(1, state.members.length), p = policy();
    if (p === "honeycomb") return Math.min(CELL_SIZE, n) / n;      /* one cell only */
    if (p === "pairwise") return Math.min(1, 2 / n + (n - 1) / (n * n)); /* channels held */
    return 1;                                                        /* all sender keys */
  }

  function log(msg) {
    state.log.push(msg);
    var li = document.createElement("li");
    li.textContent = msg;
    $("log").appendChild(li);
    li.scrollIntoView({ block: "nearest" });
  }

  async function pulsePath(cellIdx) {
    var nodes = ["leaf", "cell", "cluster", "root"];
    for (var i = 0; i < nodes.length; i++) {
      var el = document.querySelector('[data-node="' + nodes[i] + '"]');
      if (el) el.classList.add("pulse");
      render(cellIdx, "rekeying");
      await delay(220);
      if (el) el.classList.remove("pulse");
    }
    $("path-note").textContent = policy() === "honeycomb"
      ? "↻ Pulse travelled leaf → cell → cluster → root. Every other cell kept its key."
      : "↻ " + policy().replace("_", " ") + " has no tree path — the change fans out to the whole group instead.";
  }

  async function join() {
    var m = addMember(true);
    state.epoch++;
    var cost = changeCost("join");
    state.rekeyTotal += cost; state.lastCost = cost; state.lastAction = "join";
    log("+ Member " + m.id + " joined cell " + (cellOf(m) + 1) + ". Rekey cost " +
        words(cost) + " messages. Epoch " + words(state.epoch) +
        ". The joiner gets only the new epoch key — past messages stay sealed (✕ no past access).");
    await pulsePath(cellOf(m)); render();
  }
  async function leave() {
    if (state.members.length <= 2) { log("− Refused: a group of two is the floor in this toy."); return; }
    var idx = Math.floor(state.rand() * state.members.length);
    var m = state.members.splice(idx, 1)[0];
    state.epoch++;
    var cost = changeCost("leave");
    state.rekeyTotal += cost; state.lastCost = cost; state.lastAction = "leave";
    if (state.compromisedCell !== null && state.compromisedCell >= cellCount())
      state.compromisedCell = null;
    log("− Member " + m.id + " left. Rekey cost " + words(cost) + " messages. Epoch " +
        words(state.epoch) + ". The removed member holds only old keys — future messages " +
        "stay sealed (✕ no future access).");
    await pulsePath(Math.min(idx, state.members.length - 1) / CELL_SIZE | 0); render();
  }
  async function compromise(cellIdx) {
    var cells = cellCount();
    if (cellIdx === undefined || cellIdx === null)
      cellIdx = Math.floor(state.rand() * cells);
    state.compromisedCell = cellIdx;
    var exposed = 0;
    state.members.forEach(function (m, i) {
      var inCell = Math.floor(i / CELL_SIZE) === cellIdx;
      m.exposed = policy() === "honeycomb" ? inCell : true;
      if (m.exposed) exposed++;
    });
    var frac = exposed / state.members.length;
    log("⚠ Cell " + (cellIdx + 1) + " compromised. " +
      (policy() === "honeycomb"
        ? "▣ Contained: only its " + words(exposed) + " members are exposed — " +
          pctWords(frac) + " of the group. Neighbouring cells are untouched (✓)."
        : "Not contained under " + policy().replace("_", " ") + ": " + words(exposed) +
          " of " + words(state.members.length) + " members exposed — " + pctWords(frac) + "."));
    render();
  }
  async function heal() {
    if (state.compromisedCell === null) { log("✓ Nothing to heal — no cell is compromised."); return; }
    var cell = state.compromisedCell;
    state.compromisedCell = null;
    state.members.forEach(function (m) { m.exposed = false; });
    state.epoch++;
    var cost = changeCost("leave");
    state.rekeyTotal += cost; state.lastCost = cost; state.lastAction = "heal";
    log("✓ Cell " + (cell + 1) + " healed by rekeying (" + words(cost) +
        " messages, epoch " + words(state.epoch) + "). Exposed members hold fresh keys.");
    await pulsePath(cell); render();
  }

  /* --- rendering: SVG hexagons, status by symbol + text + hatch, not colour alone --- */
  function hexPoints(cx, cy, r) {
    var pts = [];
    for (var i = 0; i < 6; i++) {
      var a = Math.PI / 3 * i - Math.PI / 2;
      pts.push((cx + r * Math.cos(a)).toFixed(1) + "," + (cy + r * Math.sin(a)).toFixed(1));
    }
    return pts.join(" ");
  }
  function render(rekeyCell, rekeyStatus) {
    var svg = $("honeycomb");
    var cells = cellCount(), cols = Math.ceil(Math.sqrt(cells * 1.4));
    var r = 62, w = Math.sqrt(3) * r, rows = Math.ceil(cells / cols);
    svg.setAttribute("viewBox", "0 0 " + (cols * w + w / 2 + 16) + " " + (rows * r * 1.55 + 24));
    var html = '<defs><pattern id="hatch" width="8" height="8" patternUnits="userSpaceOnUse" ' +
      'patternTransform="rotate(45)"><rect width="8" height="8" fill="#fee2e2"/>' +
      '<line x1="0" y1="0" x2="0" y2="8" stroke="#991b1b" stroke-width="3"/></pattern></defs>';
    for (var c = 0; c < cells; c++) {
      var col = c % cols, row = Math.floor(c / cols);
      var cx = 8 + w / 2 + col * w + (row % 2 ? w / 2 : 0);
      var cy = 8 + r + row * r * 1.52;
      var status = state.compromisedCell === c ? "compromised"
        : (rekeyCell === c && rekeyStatus) ? "rekeying" : "healthy";
      var symbol = status === "compromised" ? "⚠ COMPROMISED"
        : status === "rekeying" ? "↻ REKEYING" : "✓ healthy";
      var members = state.members.slice(c * CELL_SIZE, (c + 1) * CELL_SIZE);
      html += '<g class="cell ' + status + '" tabindex="0" role="button" data-cell="' + c +
        '" aria-label="Cell ' + (c + 1) + ', ' + status + ', ' + members.length +
        ' members. Press Enter to compromise this cell.">';
      html += '<polygon class="hex" points="' + hexPoints(cx, cy, r - 3) + '"/>';
      html += '<text x="' + cx + '" y="' + (cy - 26) + '">Cell ' + (c + 1) + "</text>";
      html += '<text class="status" x="' + cx + '" y="' + (cy - 10) + '">' + symbol + "</text>";
      members.forEach(function (m, i) {
        var mx = cx + (i % 2 ? 16 : -16), my = cy + 8 + Math.floor(i / 2) * 20;
        html += '<circle class="member' + (m.exposed ? " exposed" : "") + '" cx="' + mx +
          '" cy="' + my + '" r="7"><title>Member ' + m.id +
          (m.exposed ? " — exposed ✕" : " — safe ✓") + "</title></circle>";
        if (m.exposed)
          html += '<text x="' + mx + '" y="' + (my + 4) + '" fill="#fff" font-size="10">✕</text>';
      });
      html += "</g>";
    }
    svg.innerHTML = html;
    Array.prototype.forEach.call(svg.querySelectorAll(".cell"), function (g) {
      g.addEventListener("click", function () { compromise(+g.dataset.cell); });
      g.addEventListener("keydown", function (e) { cellKey(e, +g.dataset.cell, cols); });
    });
    counters();
  }
  function cellKey(e, idx, cols) {
    var cells = cellCount(), target = null;
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); compromise(idx); return; }
    if (e.key === "ArrowRight") target = idx + 1;
    if (e.key === "ArrowLeft") target = idx - 1;
    if (e.key === "ArrowDown") target = idx + cols;
    if (e.key === "ArrowUp") target = idx - cols;
    if (target !== null && target >= 0 && target < cells) {
      e.preventDefault();
      var el = document.querySelector('[data-cell="' + target + '"]');
      if (el) el.focus();
    }
  }
  function counters() {
    var n = state.members.length;
    $("c-members").textContent = words(n) + " (" + n + ") in " + words(cellCount()) + " cells";
    $("c-epoch").textContent = words(state.epoch) + " (" + state.epoch + ")";
    $("c-rekey").textContent = words(state.rekeyTotal) + " (" + state.rekeyTotal + ")";
    $("c-last").textContent = state.lastCost === null ? "—"
      : words(state.lastCost) + " messages for the last " + state.lastAction;
    $("c-blast").textContent = pctWords(blastRadius()) + " of the group" +
      (policy() === "honeycomb" ? " — one cell of " + words(Math.min(CELL_SIZE, n)) + ", contained ▣"
        : policy() === "sender_key" ? " — everyone, until rekeyed ⚠"
        : " — every channel that member holds ⚠");
    $("c-past").textContent = "✕ No — joiners start at the current epoch";
    $("c-future").textContent = "✕ No — removal rekeys the path / group";
    $("policy-note").textContent = POLICY_NOTES[policy()];
  }

  async function play() {
    if (playing) return;
    playing = true; $("play").disabled = true;
    reset($("scenario").value);
    var script = SCENARIOS[state.scenario].script;
    for (var i = 0; i < script.length; i++) {
      await delay(650);
      if (script[i] === "join") await join();
      else if (script[i] === "leave") await leave();
      else if (script[i] === "compromise") await compromise();
      else if (script[i] === "heal") await heal();
    }
    log("▶ Scenario finished: " + words(state.rekeyTotal) + " rekey messages total, " +
        words(state.members.length) + " members, blast radius " + pctWords(blastRadius()) + ".");
    playing = false; $("play").disabled = false;
  }

  function init() {
    $("join").addEventListener("click", join);
    $("leave").addEventListener("click", leave);
    $("compromise").addEventListener("click", function () { compromise(); });
    $("heal").addEventListener("click", heal);
    $("play").addEventListener("click", play);
    $("reset").addEventListener("click", function () { reset($("scenario").value); });
    $("scenario").addEventListener("change", function () { reset($("scenario").value); });
    Array.prototype.forEach.call(document.querySelectorAll('input[name="policy"]'),
      function (r) { r.addEventListener("change", function () { reset($("scenario").value); }); });
    $("motion").addEventListener("change", function () {
      document.body.classList.toggle("reduced-motion", $("motion").checked);
    });
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      $("motion").checked = true;
      document.body.classList.add("reduced-motion");
    }
    document.addEventListener("keydown", function (e) {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      var tag = (e.target.tagName || "").toLowerCase();
      if (tag === "input" || tag === "select" || tag === "textarea") return;
      var k = e.key.toLowerCase();
      if (k === "j") join(); else if (k === "l") leave();
      else if (k === "c") compromise(); else if (k === "h") heal();
    });
    reset($("scenario").value);
    $("app").hidden = false;
    $("loading").hidden = true;
  }
  if (document.readyState === "loading")
    document.addEventListener("DOMContentLoaded", init);
  else init();
})();
