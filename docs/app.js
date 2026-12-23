/* Remediation Queue dashboard. Plain JS, no build step.
 * Reads data/queue.json (written by `python -m remediation_queue build`).
 * Each visitor's changes live in their own browser (localStorage), so the
 * public demo is a private sandbox per visitor. Gate logic mirrors
 * remediation_queue/gate.py. */
(function () {
  "use strict";

  var KEY = "rq.sandbox.v1";
  var SEV = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
  var memoryStore = null;

  function freshState() { return { loaded: false, day: 0, statuses: {} }; }

  function readState() {
    try {
      var raw = window.localStorage.getItem(KEY);
      if (raw) return Object.assign(freshState(), JSON.parse(raw));
    } catch (e) { if (memoryStore) return memoryStore; }
    return freshState();
  }
  function saveState() {
    try { window.localStorage.setItem(KEY, JSON.stringify(state)); }
    catch (e) { memoryStore = state; }
  }

  var data = null;
  var state = readState();
  var ui = { selected: null, service: "all", show: "open", accept: false, acceptError: null,
             loading: false, error: null, flash: null, menu: false };

  // ---------- helpers ----------
  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function shortPath(p) { return String(p).replace(/^targets\/larkspur\/[^/]+\//, ""); }
  function days(n) { return n + (n === 1 ? " day" : " days"); }
  function pct(x) { return Math.round(x * 100) + "%"; }
  function fmt(n) { return (Math.round(n * 100) / 100).toString(); }
  function route() { var h = location.hash.replace(/^#\//, ""); return h.split("?")[0] || "queue"; }
  function go(r) { if (route() === r) render(); else location.hash = "#/" + r; }

  function toast(msg, ms) {
    var t = $("toast");
    t.textContent = msg; t.hidden = false;
    clearTimeout(toast._t);
    toast._t = setTimeout(function () { t.hidden = true; }, ms || 4200);
  }

  function rec(f) { return state.statuses[f.id] || null; }
  function statusOf(f) {
    var r = rec(f);
    if (!r) return "open";
    if (r.status === "accepted" && state.day > r.at_day + r.days) return "open"; // exception expired
    return r.status;
  }
  function isOpen(f) { return statusOf(f) === "open"; }
  function daysLeft(f) { return f.sla_days - (f.age_days + state.day); }
  function findings() { return data ? data.findings : []; }
  function byId(id) { return findings().filter(function (f) { return f.id === id; })[0]; }
  function rankOf(f) { return findings().indexOf(f) + 1; }

  function totalRisk() { return findings().reduce(function (a, f) { return a + f.score; }, 0); }
  function riskRemoved() {
    var t = totalRisk();
    if (!t) return 0;
    return findings().reduce(function (a, f) { return a + (statusOf(f) === "fixed" ? f.score : 0); }, 0) / t;
  }
  function severityRank() {
    return findings().slice().sort(function (a, b) {
      var d = SEV.indexOf(b.scanner_severity) - SEV.indexOf(a.scanner_severity);
      if (d) return d;
      if (a.file !== b.file) return a.file < b.file ? -1 : 1;
      return (a.line || 0) - (b.line || 0);
    });
  }
  function topShare(list, n) {
    var t = totalRisk();
    return list.slice(0, n).reduce(function (a, f) { return a + f.score; }, 0) / t;
  }

  function gate() {
    var rules = data.policy.gate, out = {};
    Object.keys(data.services).forEach(function (name) {
      var reasons = [];
      findings().forEach(function (f) {
        if (f.service !== name || !isOpen(f)) return;
        if (rules.block_on_open_tiers.indexOf(f.priority) >= 0) reasons.push({ f: f, why: f.priority + " open" });
        else if (rules.block_on_kev && f.kev && f.kev.length) reasons.push({ f: f, why: "Known exploited" });
        else if (rules.block_on_sla_breach && daysLeft(f) < 0) reasons.push({ f: f, why: "Past SLA" });
      });
      out[name] = { decision: reasons.length ? "BLOCK" : "PASS", reasons: reasons };
    });
    return out;
  }

  function kpis() {
    var open = findings().filter(isOpen);
    var g = gate();
    var blocked = Object.keys(g).filter(function (k) { return g[k].decision === "BLOCK"; }).length;
    return {
      p1: open.filter(function (f) { return f.priority === "P1"; }).length,
      late: open.filter(function (f) { return daysLeft(f) < 0; }).length,
      blocked: blocked, services: Object.keys(g).length,
      removed: riskRemoved()
    };
  }

  // ---------- data loading ----------
  function dataUrl() {
    var m = location.search.match(/[?&]data=([A-Za-z0-9_.\-]+)/);
    return "data/" + (m ? m[1] : "queue.json");
  }

  function loadData() {
    ui.loading = true; ui.error = null; render();
    var started = Date.now();
    fetch(dataUrl(), { cache: "no-cache" })
      .then(function (r) {
        if (!r.ok) throw new Error("The server answered HTTP " + r.status + ".");
        return r.json();
      })
      .then(function (json) {
        if (!json || !Array.isArray(json.findings)) throw new Error("The file is not a scan result.");
        var wait = Math.max(0, 450 - (Date.now() - started)); // keep the loading state readable
        setTimeout(function () { data = json; ui.loading = false; render(); }, wait);
      })
      .catch(function (err) {
        ui.loading = false;
        ui.error = navigator.onLine === false
          ? "You're offline and the scan hasn't been downloaded yet. Reconnect, then retry."
          : (err && err.message && err.message.indexOf("HTTP") >= 0 ? err.message : "The response could not be read.");
        render();
      });
  }

  // ---------- views ----------
  function viewEmpty() {
    return '<h1>Fix queue</h1>' +
      '<p class="lede">Rank every security finding in a fund company\'s code by real business risk, and see which releases are allowed to ship.</p>' +
      '<div class="state"><div class="state-title">No scan loaded</div>' +
      '<p>The sample is a scan of Larkspur Funds, a fictional fund company with four services: a client portal, money movement, an AI advisor tool and a reporting job. Findings come from Bandit, detect-secrets, pip-audit and one human code review.</p>' +
      '<button class="btn primary" data-act="load">Load sample scan</button></div>';
  }

  function viewLoading() {
    var rows = "";
    for (var i = 0; i < 8; i++) rows += '<tr><td colspan="6"><div class="skeleton" style="width:' + (55 + (i * 7) % 40) + '%"></div></td></tr>';
    return '<h1>Fix queue</h1><p class="lede">Loading scan results…</p>' +
      '<div class="kpis" aria-hidden="true">' + [1, 2, 3, 4].map(function () {
        return '<div class="kpi"><div class="skeleton" style="width:40%;height:24px"></div><div class="skeleton" style="width:70%;margin-top:8px"></div></div>';
      }).join("") + '</div><table aria-busy="true"><tbody>' + rows + '</tbody></table>';
  }

  function viewError() {
    return '<h1>Fix queue</h1>' +
      '<div class="state" role="alert"><div class="state-title">Couldn\'t load the scan results</div>' +
      '<p>' + esc(ui.error) + ' Nothing in your sandbox was lost.</p>' +
      '<button class="btn primary" data-act="retry">Retry</button> ' +
      (location.search ? '<a class="link-btn" href="' + location.pathname + '#/queue" style="margin-left:12px">Load the default scan</a>' : '') +
      '</div>';
  }

  function dueCell(f) {
    var st = statusOf(f);
    if (st === "fixed") return '<span class="status">Fixed</span>';
    if (st === "accepted") return '<span class="status">Accepted</span>';
    var d = daysLeft(f);
    return d < 0 ? '<span class="late">' + (-d) + 'd late</span>' : d + 'd left';
  }

  function viewQueue() {
    var k = kpis();
    var ours = topShare(findings(), 5), sev = topShare(severityRank(), 5);
    var services = Object.keys(data.services);
    var list = findings().filter(function (f) {
      if (ui.service !== "all" && f.service !== ui.service) return false;
      var st = statusOf(f);
      if (ui.show === "open") return st === "open";
      if (ui.show === "closed") return st !== "open";
      return true;
    });
    var rows = list.map(function (f) {
      var st = statusOf(f);
      var cls = "click" + (st !== "open" ? " done" : "") + (ui.selected === f.id ? " selected" : "") + (ui.flash === f.id ? " flash" : "");
      var tags = (f.kev && f.kev.length ? '<span class="tag kev" title="On CISA\'s Known Exploited Vulnerabilities list">KEV</span>' : "") +
                 (f.kind === "review" ? '<span class="tag">review</span>' : "");
      var loc = shortPath(f.file) + (f.line ? ":" + f.line : "");
      return '<tr class="' + cls + '" data-id="' + f.id + '" tabindex="0">' +
        '<td class="rank">' + rankOf(f) + '</td>' +
        '<td><span class="pri ' + f.priority + '">' + f.priority + '</span></td>' +
        '<td><div class="title">' + esc(f.title) + tags + '</div><div class="path">' + esc(loc) + '</div></td>' +
        '<td>' + esc(f.service) + '</td>' +
        '<td class="hide-sm">' + esc(f.source) + '</td>' +
        '<td class="num-col">' + fmt(f.score) + '</td>' +
        '<td class="num-col">' + dueCell(f) + '</td></tr>';
    }).join("");
    if (!rows) {
      rows = '<tr><td colspan="7"><div class="state" style="margin:16px 0">' +
        (ui.show === "open" ? '<div class="state-title">Nothing open here</div><p>Every finding in this view is fixed or accepted. Switch "Show" to All to review them.</p>'
                            : '<div class="state-title">Nothing to show yet</div><p>Fixed and accepted findings appear here.</p>') +
        '</div></td></tr>';
    }
    return '<h1>Fix queue</h1>' +
      '<p class="lede">Open a finding to see why it ranks where it does, then mark it fixed. The top five fixes remove <strong>' + pct(ours) +
      '</strong> of the risk in this scan, versus <strong>' + pct(sev) + '</strong> if the team sorted by scanner severity.</p>' +
      '<div class="kpis">' +
      kpi(k.p1, "Open P1 findings", k.p1 > 0) +
      kpi(k.late, "Past their SLA", k.late > 0) +
      kpi(k.blocked + " of " + k.services, "Services blocked from release", k.blocked > 0) +
      kpi(pct(k.removed), "Risk removed so far", false) + '</div>' +
      '<div class="toolbar"><label>Service <select id="f-service"><option value="all">All services</option>' +
      services.map(function (s) { return '<option' + (ui.service === s ? " selected" : "") + ' value="' + s + '">' + s + '</option>'; }).join("") +
      '</select></label><label>Show <select id="f-show">' +
      [["open", "Open"], ["all", "All"], ["closed", "Fixed or accepted"]].map(function (o) {
        return '<option value="' + o[0] + '"' + (ui.show === o[0] ? " selected" : "") + '>' + o[1] + '</option>';
      }).join("") + '</select></label><span class="spacer"></span><span class="muted">' + list.length + ' of ' + findings().length + ' findings</span></div>' +
      '<div class="table-wrap"><table><thead><tr><th>#</th><th>Pri</th><th>Finding</th><th>Service</th><th class="hide-sm">Source</th><th class="num-col">Risk</th><th class="num-col">SLA</th></tr></thead><tbody>' +
      rows + '</tbody></table></div>';
  }

  function kpi(num, label, hot) {
    return '<div class="kpi"><div class="num' + (hot ? " hot" : "") + '">' + esc(num) + '</div><div class="lbl">' + esc(label) + '</div></div>';
  }

  function viewGate() {
    var g = gate();
    var rows = Object.keys(g).map(function (name) {
      var s = data.services[name], r = g[name];
      var why = r.reasons.length
        ? '<ul class="reasons">' + r.reasons.map(function (x) {
            return '<li>' + esc(x.why) + ': <button class="link-btn" data-open="' + x.f.id + '">' + esc(x.f.title) + '</button></li>';
          }).join("") + '</ul>'
        : '<span class="muted">Nothing blocking. This service can ship.</span>';
      return '<tr><td><span class="decision ' + r.decision + '">' + r.decision + '</span></td>' +
        '<td><div class="title">' + esc(name) + '</div><div class="path">' + esc(s.owner) + '</div></td>' +
        '<td class="hide-sm">' + (s.internet_facing ? "Internet-facing" : "Internal") + '<div class="path">' + esc(s.data) + '</div></td>' +
        '<td class="num-col hide-sm">' + s.criticality + ' / 5</td><td>' + why + '</td></tr>';
    }).join("");
    return '<h1>Release gate</h1>' +
      '<p class="lede">A service can\'t ship while it has an open P1, a known-exploited dependency, or a finding past its SLA. Fix findings on the queue and watch these decisions change. The same rule runs in CI as <code>python -m remediation_queue gate</code>.</p>' +
      '<div class="table-wrap"><table><thead><tr><th>Decision</th><th>Service</th><th class="hide-sm">Exposure</th><th class="num-col hide-sm">Criticality</th><th>Why</th></tr></thead><tbody>' + rows + '</tbody></table></div>';
  }

  function viewExceptions() {
    var acc = findings().filter(function (f) { var r = rec(f); return r && r.status === "accepted"; });
    var p = data.policy;
    var head = '<h1>Risk exceptions</h1><p class="lede">Accepted risks with a reason, an approver and an expiry. Only ' +
      p.acceptable_tiers.join(" and ") + ' findings can be accepted, for at most ' + p.max_acceptance_days +
      ' days. When an exception expires, the finding reopens and counts against the release gate again.</p>';
    if (!acc.length) {
      return head + '<div class="state"><div class="state-title">No accepted risks</div><p>Open a P3 or P4 finding on the Fix queue and choose Accept risk from its menu.</p>' +
        '<button class="btn" data-go="queue">Go to the Fix queue</button></div>';
    }
    var rows = acc.map(function (f) {
      var r = rec(f), left = r.at_day + r.days - state.day;
      return '<tr class="click" data-id="' + f.id + '" tabindex="0"><td><div class="title">' + esc(f.title) + '</div><div class="path">' + esc(f.service) + '</div></td>' +
        '<td><span class="pri ' + f.priority + '">' + f.priority + '</span></td><td>' + esc(r.reason) + '</td><td>' + esc(r.approver) + '</td>' +
        '<td class="num-col">' + (left < 0 ? '<span class="late">Expired</span>' : left + 'd') + '</td></tr>';
    }).join("");
    return head + '<table><thead><tr><th>Finding</th><th>Pri</th><th>Reason</th><th>Approver</th><th class="num-col">Expires</th></tr></thead><tbody>' + rows + '</tbody></table>';
  }

  var SCENARIOS = [
    { id: "kev", title: "An AI prototype pulls in a known-exploited package",
      body: "The advisor team added Langflow 1.2.0. Watch it jump to the top of the queue as a P1 and block advisor-tools from shipping, even though the service is internal." },
    { id: "top5", title: "Fix the top five",
      body: "Marks the first five findings fixed. Compare the risk removed with what five fixes would remove if the team had sorted the same scan by scanner severity." },
    { id: "accept", title: "Try to accept risk on a P1",
      body: "A developer asks to accept the SQL injection in sign-in because \"it's behind the WAF.\" Submit the request and see what policy allows." },
    { id: "month", title: "A month passes",
      body: "Moves the clock 30 days. reporting-batch has no P1s, but two of its findings miss their SLA and the gate blocks it." }
  ];

  function viewScenarios() {
    return '<h1>Scenarios</h1><p class="lede">Each one starts from a fresh sandbox and shows one outcome the queue is built for.</p>' +
      '<ol class="scenarios">' + SCENARIOS.map(function (s) {
        return '<li><div class="s-title">' + esc(s.title) + '</div><div class="s-body">' + esc(s.body) + '</div>' +
          '<button class="btn primary" data-scenario="' + s.id + '">Run</button></li>';
      }).join("") + '</ol>';
  }

  function viewMethod() {
    var m = data.generated_from, p = data.policy;
    var tools = Object.keys(m.tools).map(function (k) { return esc(m.tools[k]); }).join(", ");
    return '<h1>Method</h1><p class="lede">How a raw scanner finding becomes a rank. Every number lives in <code>config/policy.yml</code> so a reviewer can challenge it without reading code.</p>' +
      '<dl class="method">' +
      '<dt>Risk score</dt><dd>Severity points (Critical 10, High 7, Medium 4, Low 1) × scanner confidence × exposure (internet-facing 1.5) × service criticality (0.6 to 1.4) × 2 when the CVE is on CISA\'s Known Exploited Vulnerabilities list.</dd>' +
      '<dt>Severity floor</dt><dd>Scanners rate SQL injection, command injection, unsafe deserialization, broken access control, hard-coded credentials and disabled TLS checks as low as Medium. For a fund company these are never below High.</dd>' +
      '<dt>Always P1</dt><dd>Known-exploited vulnerabilities, and any credential committed in a service that holds client money or identity.</dd>' +
      '<dt>Tiers and SLA</dt><dd>' + ["P1", "P2", "P3", "P4"].map(function (t) { return t + ": " + p.sla_days[t] + " days"; }).join(" · ") + '</dd>' +
      '<dt>Release gate</dt><dd>Blocks a service with any open P1, any known-exploited dependency, or any open finding past its SLA.</dd>' +
      '<dt>One finding per upgrade</dt><dd>pip-audit reports one row per advisory. The queue groups them per package and names the single version that fixes all of them, because that is how a developer fixes it.</dd>' +
      '<dt>Scanners</dt><dd>' + tools + '. Scan of ' + esc(m.scanned_on) + '.</dd>' +
      '<dt>Data</dt><dd>Larkspur Funds and its code are fictional and insecure on purpose. The advisories, the CISA KEV catalog and the GitHub Advisory Database severities are real snapshots.</dd>' +
      '</dl>';
  }

  function factorLine(f) {
    var x = f.factors, s = data.services[f.service];
    var parts = [
      "<b>" + x.severity + "</b> " + f.severity.toLowerCase(),
      "<b>" + x.confidence + "</b> confidence",
      "<b>" + x.exposure + "</b> " + (s.internet_facing ? "internet-facing" : "internal"),
      "<b>" + x.criticality + "</b> criticality " + s.criticality
    ];
    if (x.kev !== 1) parts.push("<b>" + x.kev + "</b> known exploited");
    return parts.join(" × ") + " = <b>" + fmt(f.score) + "</b>";
  }

  function viewDrawer() {
    var f = byId(ui.selected);
    if (!f) return "";
    var st = statusOf(f), s = data.services[f.service], d = daysLeft(f), r = rec(f);
    var notes = [];
    if (f.severity_raised_by_cwe) notes.push(esc(f.source) + " rated this " + f.scanner_severity.toLowerCase() + "; " + esc(f.cwe) + " is never below high at a brokerage.");
    if (f.forced_p1) notes.push("P1 regardless of score: " + esc(f.forced_p1) + ".");
    var facts = '<dt>Service</dt><dd>' + esc(f.service) + ' · ' + esc(s.owner) + '</dd>' +
      '<dt>Found by</dt><dd>' + esc(f.source) + (f.kind === "review" ? " (scanners can't see this)" : "") + '</dd>' +
      (f.cwe ? '<dt>Weakness</dt><dd>' + esc(f.cwe) + (f.kind === "code" ? " · rule " + esc(f.rule) : "") + '</dd>' : "") +
      (f.package ? '<dt>Package</dt><dd>' + esc(f.package) + ' ' + esc(f.version) + (f.fixed_in ? ' → ' + esc(f.fixed_in) : ' (no fix yet)') + '</dd>' +
        '<dt>Advisories</dt><dd>' + f.advisory_count + (f.unrated_advisories ? ' (' + f.unrated_advisories + ' without a GitHub severity)' : '') + '</dd>' : "") +
      (f.kev && f.kev.length ? '<dt>Known exploited</dt><dd>' + f.kev.map(function (k) { return '<span style="white-space:nowrap">' + esc(k.cve) + ' · listed ' + esc(k.date_added) + '</span>'; }).join("<br>") + '</dd>' : "") +
      '<dt>First seen</dt><dd>' + days(f.age_days + state.day) + ' ago</dd>' +
      '<dt>SLA</dt><dd>' + f.priority + ': fix within ' + f.sla_days + ' days · ' + (st === "open" ? (d < 0 ? '<span class="late">' + days(-d) + ' late</span>' : days(d) + ' left') : esc(st)) + '</dd>' +
      (r && r.status === "accepted" ? '<dt>Accepted</dt><dd>' + esc(r.reason) + ' · ' + esc(r.approver) + '</dd>' : "");

    var acceptable = data.policy.acceptable_tiers.indexOf(f.priority) >= 0;
    var actions = st === "open"
      ? '<button class="btn primary" data-act="fix">Mark fixed</button>'
      : '<button class="btn" data-act="reopen">Reopen</button>';
    var menu = '<div class="menu"><button class="btn" id="drawer-menu-btn" aria-haspopup="true" aria-expanded="' + ui.menu + '" aria-label="More actions for this finding">···</button>' +
      '<div class="menu-list" role="menu"' + (ui.menu ? "" : " hidden") + ' style="left:0;right:auto">' +
      (st === "open" ? '<button role="menuitem" data-act="accept-open">Accept risk…</button>' : "") +
      '<button role="menuitem" data-act="copy">Copy as Jira ticket</button></div></div>';

    var form = "";
    if (ui.accept && st === "open") {
      form = '<form class="form" id="accept-form" novalidate>' +
        (ui.acceptError ? '<div class="form-error" role="alert">' + esc(ui.acceptError) + '</div>' : "") +
        '<label>Reason for accepting<textarea id="a-reason" rows="3" required>' + esc(ui.acceptDraft && ui.acceptDraft.reason || "") + '</textarea></label>' +
        '<label>Approver<input type="text" id="a-approver" required value="' + esc(ui.acceptDraft && ui.acceptDraft.approver || "") + '"></label>' +
        '<label>Expires in (days, max ' + data.policy.max_acceptance_days + ')<input type="number" id="a-days" min="1" max="' + data.policy.max_acceptance_days + '" value="' + esc(ui.acceptDraft && ui.acceptDraft.days || data.policy.max_acceptance_days) + '"></label>' +
        '<div class="drawer-actions"><button class="btn primary" type="submit">Submit</button><button class="btn" type="button" data-act="accept-cancel">Cancel</button>' +
        (acceptable ? "" : '<span class="muted" style="font-size:12px">Policy allows ' + data.policy.acceptable_tiers.join("/") + ' only</span>') + '</div></form>';
    }

    return '<div class="drawer-head"><div><span class="pri ' + f.priority + '">' + f.priority + '</span> <span class="muted">· rank ' + rankOf(f) + ' of ' + findings().length + '</span>' +
      (f.kev && f.kev.length ? '<span class="tag kev">KEV</span>' : "") + '</div>' +
      '<button class="close" data-act="close" aria-label="Close details">×</button></div>' +
      '<h2>' + esc(f.title) + '</h2><div class="path">' + esc(f.file + (f.line ? ":" + f.line : "")) + '</div>' +
      '<div class="formula" aria-label="Why it ranks here">' + factorLine(f) + (notes.length ? '<div style="margin-top:6px;color:var(--ink-2)">' + notes.join("<br>") + '</div>' : "") + '</div>' +
      '<div class="fix">' + esc(f.fix) + '</div>' +
      '<dl class="facts">' + facts + '</dl>' +
      '<div class="drawer-actions">' + actions + menu + '</div>' + form;
  }

  function navCounts() {
    if (!data) { ["nav-queue", "nav-gate", "nav-exc"].forEach(function (id) { $(id).textContent = ""; }); return; }
    var k = kpis();
    $("nav-queue").textContent = k.p1 ? k.p1 + " P1" : "";
    $("nav-gate").textContent = k.blocked + "/" + k.services;
    var acc = findings().filter(function (f) { var r = rec(f); return r && r.status === "accepted"; }).length;
    $("nav-exc").textContent = acc ? String(acc) : "";
  }

  function render() {
    var r = route(), html;
    document.querySelectorAll(".sidenav a").forEach(function (a) {
      a.classList.toggle("active", a.getAttribute("data-route") === r);
      if (a.getAttribute("data-route") === r) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    });
    $("clock").textContent = "Day " + state.day;
    $("clock").classList.toggle("moved", state.day > 0);

    if (ui.loading) html = viewLoading();
    else if (ui.error) html = viewError();
    else if (!state.loaded || !data) html = viewEmpty();
    else html = ({ queue: viewQueue, gate: viewGate, exceptions: viewExceptions, scenarios: viewScenarios, method: viewMethod }[r] || viewQueue)();
    $("main").innerHTML = html;

    var drawer = $("drawer");
    var showDrawer = data && ui.selected && r === "queue" && !ui.loading && !ui.error;
    drawer.hidden = !showDrawer;
    drawer.innerHTML = showDrawer ? viewDrawer() : "";
    document.querySelector(".shell").classList.toggle("with-drawer", !!showDrawer);
    navCounts();
    if (ui.flash) { clearTimeout(render._f); render._f = setTimeout(function () { ui.flash = null; }, 1700); }
  }

  // ---------- actions ----------
  function select(id, opts) {
    ui.selected = id; ui.accept = false; ui.acceptError = null; ui.menu = false; ui.acceptDraft = null;
    if (opts && opts.flash) ui.flash = id;
    if (route() !== "queue") { location.hash = "#/queue"; return; }
    render();
    var row = document.querySelector('tr[data-id="' + id + '"]');
    if (row && opts && opts.scroll) row.scrollIntoView({ block: "center", behavior: "smooth" });
  }

  function setStatus(f, status, extra) {
    if (status === "open") delete state.statuses[f.id];
    else state.statuses[f.id] = Object.assign({ status: status }, extra || {});
    saveState();
  }

  function resetSandbox(keepLoaded) {
    state = freshState();
    state.loaded = !!keepLoaded;
    ui.selected = null; ui.accept = false; ui.acceptError = null; ui.menu = false; ui.service = "all"; ui.show = "open"; ui.flash = null; ui.acceptDraft = null;
    saveState();
  }

  function ticketText(f) {
    var s = data.services[f.service];
    return "[" + f.priority + "] " + f.title + "\n\n" +
      "Service: " + f.service + " (" + s.owner + ")\n" +
      "Location: " + f.file + (f.line ? ":" + f.line : "") + "\n" +
      "Found by: " + f.source + (f.cwe ? " · " + f.cwe : "") + "\n" +
      "Risk score: " + fmt(f.score) + " · fix within " + f.sla_days + " days\n\n" +
      "Fix: " + f.fix + "\n";
  }

  function runScenario(id) {
    resetSandbox(true);
    if (id === "kev") {
      var lf = findings().filter(function (f) { return f.kev && f.kev.length; })[0];
      toast("Langflow is on CISA's known-exploited list, so it's P1 and advisor-tools can't ship.");
      select(lf.id, { flash: true, scroll: true });
    } else if (id === "top5") {
      findings().slice(0, 5).forEach(function (f) { setStatus(f, "fixed", { at_day: 0 }); });
      ui.show = "all";
      toast("Top five fixed: " + pct(riskRemoved()) + " of risk removed. The severity sort's top five would have removed " + pct(topShare(severityRank(), 5)) + ".", 6500);
      go("queue");
    } else if (id === "accept") {
      var sqli = findings().filter(function (f) { return f.rule === "B608"; })[0];
      select(sqli.id, { scroll: true });
      ui.accept = true;
      ui.acceptDraft = { reason: "Sign-in sits behind the WAF, which blocks SQL injection patterns.", approver: "J. Rivera, Engineering Manager", days: 90 };
      render();
      var form = $("accept-form"); if (form) form.scrollIntoView({ block: "nearest" });
      toast("The request is filled in. Press Submit to see what policy says.");
    } else if (id === "month") {
      state.day = 30; saveState();
      toast("30 days later: reporting-batch is blocked by findings past their SLA.");
      go("gate");
    }
  }

  function submitAccept(ev) {
    ev.preventDefault();
    var f = byId(ui.selected), p = data.policy;
    var reason = $("a-reason").value.trim(), approver = $("a-approver").value.trim();
    var days = parseInt($("a-days").value, 10);
    ui.acceptDraft = { reason: reason, approver: approver, days: $("a-days").value };
    if (p.acceptable_tiers.indexOf(f.priority) < 0) {
      ui.acceptError = "Policy: " + f.priority + " findings can't be risk-accepted. Fix it, or escalate to the CISO for a formal exception. A WAF reduces exposure but doesn't remove the flaw.";
    } else if (reason.length < 10) {
      ui.acceptError = "Write a reason of at least a short sentence so an auditor can follow it.";
    } else if (!approver) {
      ui.acceptError = "Name the person who approved this risk.";
    } else if (!(days >= 1 && days <= p.max_acceptance_days)) {
      ui.acceptError = "Expiry must be between 1 and " + p.max_acceptance_days + " days.";
    } else {
      setStatus(f, "accepted", { reason: reason, approver: approver, days: days, at_day: state.day });
      ui.accept = false; ui.acceptError = null; ui.acceptDraft = null;
      toast("Risk accepted for " + days + " days. It's listed under Risk exceptions.");
    }
    render();
    if (ui.acceptError) { var e = document.querySelector(".form-error"); if (e) e.focus && e.scrollIntoView({ block: "nearest" }); }
  }

  function closeMenus() {
    var gm = $("global-menu");
    gm.hidden = true; $("global-menu-btn").setAttribute("aria-expanded", "false");
    if (ui.menu) { ui.menu = false; render(); }
  }

  document.addEventListener("click", function (ev) {
    var t = ev.target;
    var gbtn = t.closest("#global-menu-btn");
    if (gbtn) {
      var gm = $("global-menu"); gm.hidden = !gm.hidden;
      gbtn.setAttribute("aria-expanded", String(!gm.hidden));
      return;
    }
    var gitem = t.closest("#global-menu [data-action]");
    if (gitem) {
      var a = gitem.getAttribute("data-action");
      $("global-menu").hidden = true;
      if (a === "reset") { resetSandbox(state.loaded); toast("Your sandbox is back to the original scan."); render(); }
      if (a === "advance") { state.day += 30; saveState(); toast("Moved forward 30 days. Day " + state.day + "."); render(); }
      if (a === "rewind") { state.day = 0; saveState(); toast("Back to day 0."); render(); }
      return;
    }
    if (!t.closest(".menu")) closeMenus();

    if (t.closest("#drawer-menu-btn")) { ui.menu = !ui.menu; render(); return; }
    var act = t.closest("[data-act]");
    if (act) {
      var name = act.getAttribute("data-act"), f = byId(ui.selected);
      if (name === "load") { state.loaded = true; saveState(); loadData(); }
      else if (name === "retry") loadData();
      else if (name === "close") { ui.selected = null; render(); }
      else if (name === "fix" && f) { setStatus(f, "fixed", { at_day: state.day }); toast("Marked fixed. Risk removed is now " + pct(riskRemoved()) + "."); render(); }
      else if (name === "reopen" && f) { setStatus(f, "open"); toast("Reopened."); render(); }
      else if (name === "accept-open") { ui.menu = false; ui.accept = true; ui.acceptError = null; render(); var r = $("a-reason"); if (r) r.focus(); }
      else if (name === "accept-cancel") { ui.accept = false; ui.acceptError = null; ui.acceptDraft = null; render(); }
      else if (name === "copy" && f) {
        ui.menu = false; render();
        var text = ticketText(f);
        if (navigator.clipboard && window.isSecureContext) {
          navigator.clipboard.writeText(text).then(function () { toast("Ticket text copied. Paste it into Jira."); },
            function () { toast("Your browser blocked the clipboard. Nothing was copied."); });
        } else toast("Clipboard isn't available on this page. Nothing was copied.");
      }
      return;
    }
    var sc = t.closest("[data-scenario]");
    if (sc) { runScenario(sc.getAttribute("data-scenario")); return; }
    var op = t.closest("[data-open]");
    if (op) { select(op.getAttribute("data-open"), { flash: true, scroll: true }); return; }
    var g = t.closest("[data-go]");
    if (g) { go(g.getAttribute("data-go")); return; }
    var row = t.closest("tr[data-id]");
    if (row) { select(row.getAttribute("data-id")); }
  });

  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") {
      if (!$("global-menu").hidden || ui.menu) { closeMenus(); return; }
      if (ui.selected) { ui.selected = null; render(); }
    }
    if ((ev.key === "Enter" || ev.key === " ") && ev.target.matches && ev.target.matches("tr[data-id]")) {
      ev.preventDefault(); select(ev.target.getAttribute("data-id"));
    }
  });

  document.addEventListener("change", function (ev) {
    if (ev.target.id === "f-service") { ui.service = ev.target.value; render(); }
    if (ev.target.id === "f-show") { ui.show = ev.target.value; render(); }
  });

  document.addEventListener("submit", function (ev) {
    if (ev.target.id === "accept-form") submitAccept(ev);
  });

  function onlineState() { $("offline").hidden = navigator.onLine !== false; }
  window.addEventListener("online", onlineState);
  window.addEventListener("offline", onlineState);
  window.addEventListener("hashchange", function () { if (route() !== "queue") ui.menu = false; render(); window.scrollTo(0, 0); });

  onlineState();
  // First visit opens on the sample scan. Add ?empty=1 to see the empty state.
  if (!/[?&]empty=1/.test(location.search)) state.loaded = true;
  if (state.loaded) loadData(); else render();
})();
