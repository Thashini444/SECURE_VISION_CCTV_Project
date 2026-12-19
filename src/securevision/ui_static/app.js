"use strict";
// Dashboard. All server data is untrusted: it is rendered with textContent only, never as markup.
(function () {
  var REFRESH_MS = 10000;
  var ACTIVITY_MIN_GAP_MS = 30000;

  var csrf = null;
  var scopes = [];
  var idleLeft = 0;
  var absoluteLeft = 0;
  var lastActivitySent = 0;
  var cameras = [];
  var events = [];
  var selectedCamera = null;

  function $(id) { return document.getElementById(id); }

  function make(tag, text, className) {
    var node = document.createElement(tag);
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    if (className) { node.className = className; }
    return node;
  }

  function badge(value, kind) {
    var tones = {
      online: "ok", degraded: "warn", offline: "bad", unknown: "neutral", connecting: "neutral", disabled: "neutral",
      info: "neutral", low: "neutral", medium: "warn", high: "bad", critical: "bad",
      observation: "neutral", suspected_threat: "warn", confirmed_incident: "bad"
    };
    var tone = Object.prototype.hasOwnProperty.call(tones, value) ? tones[value] : "neutral";
    var label = value === "suspected_threat" ? "suspected threat (unconfirmed)" : String(value).replace(/_/g, " ");
    return make("span", label, "badge badge-" + tone + (kind ? " " + kind : ""));
  }

  function can(scope) { return scopes.indexOf(scope) !== -1; }

  function expired() { window.location.replace("/login#expired"); }

  function message(text) {
    var node = $("message");
    node.textContent = text;
    node.hidden = !text;
  }

  function getJson(path, headers) {
    return fetch(path, { credentials: "same-origin", headers: Object.assign({ "Accept": "application/json" }, headers || {}) })
      .then(function (response) {
        if (response.status === 401) { expired(); return Promise.reject(new Error("signed out")); }
        return response.json().then(function (body) { return { status: response.status, body: body }; });
      });
  }

  function table(columns, rows) {
    var t = make("table");
    var head = make("tr");
    columns.forEach(function (c) { head.appendChild(make("th", c)); });
    t.appendChild(head);
    rows.forEach(function (cells) {
      var tr = make("tr");
      cells.forEach(function (cell) {
        var td = make("td");
        td.appendChild(cell instanceof Node ? cell : document.createTextNode(cell === null || cell === undefined ? "-" : String(cell)));
        tr.appendChild(td);
      });
      t.appendChild(tr);
    });
    return t;
  }

  function denied(container, what) {
    container.replaceChildren(make("p", "This token cannot view " + what + ".", "muted"));
  }

  // ---------------------------------------------------------------- panels
  function renderStatus(data) {
    var box = $("status-body");
    var runtime = data.runtime || {};
    var counts = (data.cameras || {}).by_health || {};
    var ev = data.events || {};
    var verification = ev.last_verification || {};
    var rows = [
      ["Uptime", Math.floor((runtime.uptime_seconds || 0) / 60) + " min"],
      ["Cameras", String((data.cameras || {}).total === undefined ? "-" : data.cameras.total)],
      ["Operational (valid frame received)", String((data.cameras || {}).operational === undefined ? "-" : data.cameras.operational)],
      ["Camera checks", String(data.transport || "-").replace(/_/g, " ")],
      ["Stored events", ev.count],
      ["Event integrity", String(ev.chain_mode || "-") + (verification.ok === true ? ", verified at start" : verification.ok === false ? ", VERIFICATION FAILED" : "")],
      ["API sign-in", String(data.authentication || "-").replace(/_/g, " ")]
    ];
    var health = Object.keys(counts).sort().map(function (k) { return k + ": " + counts[k]; }).join(", ");
    if (health) { rows.splice(2, 0, ["By health", health]); }
    box.replaceChildren(table(["Item", "Value"], rows));
  }

  // What the health state means for the stream. "online" is only ever reported after a valid video frame was received.
  function streamCheck(c) {
    if (c.health === "online") { return "valid frame received"; }
    if (c.failure_class === "unverified") { return "not verified (no frame)"; }
    if (c.failure_class === "stream") { return "stream problem"; }
    return "-";
  }

  function renderCameras() {
    var box = $("cameras-body");
    if (!cameras.length) { box.replaceChildren(make("p", "No cameras are registered.", "muted")); return; }
    var rows = cameras.map(function (c) {
      var link = make("button", c.camera_id, "link");
      link.type = "button";
      link.addEventListener("click", function () { selectedCamera = c.camera_id; loadHealth(); });
      return [link, c.display_name, c.endpoint, badge(c.health), streamCheck(c), String(c.failure_class || "none").replace(/_/g, " "), c.last_checked_at];
    });
    box.replaceChildren(table(["ID", "Name", "Endpoint", "Health", "Stream check", "Failure", "Last checked"], rows));
  }

  function renderHealth(data) {
    var box = $("health-body");
    var rows = [
      ["Camera", data.camera_id], ["Health", badge(data.health)],
      ["Failure class", String(data.failure_class || "none").replace(/_/g, " ")],
      ["Consecutive connectivity failures", data.consecutive_connectivity_failures],
      ["Last connected", data.last_connected_utc], ["Last stream verified", data.last_stream_verified_utc],
      ["Last checked", data.last_checked_at]
    ];
    box.replaceChildren(make("h3", "Camera health"), table(["Item", "Value"], rows));
    box.hidden = false;
  }

  function renderEvents() {
    var box = $("events-body");
    var wanted = $("severity-filter").value;
    var shown = events.filter(function (e) { return wanted === "all" || e.severity === wanted; });
    if (!shown.length) { box.replaceChildren(make("p", "No events to show.", "muted")); return; }
    var rows = shown.map(function (e) {
      var evidence = Object.keys(e.evidence || {}).sort().map(function (k) { return k + ": " + e.evidence[k]; }).join("; ");
      return [e.timestamp_utc, badge(e.severity), badge(e.classification), e.camera_id, String(e.category).replace(/_/g, " "), evidence];
    });
    box.replaceChildren(table(["Time (UTC)", "Severity", "Classification", "Source", "Category", "Evidence"], rows));
  }

  // ---------------------------------------------------------------- loading
  function loadHealth() {
    if (!selectedCamera || !can("health:read")) { return Promise.resolve(); }
    return getJson("/ui/data/cameras/" + encodeURIComponent(selectedCamera) + "/health").then(function (r) {
      if (r.status === 200) { renderHealth(r.body); }
    });
  }

  function loadAll() {
    var jobs = [];
    if (can("status:read")) {
      jobs.push(getJson("/ui/data/status").then(function (r) { if (r.status === 200) { renderStatus(r.body); } }));
    } else { denied($("status-body"), "system status"); }
    if (can("cameras:read")) {
      jobs.push(getJson("/ui/data/cameras").then(function (r) { if (r.status === 200) { cameras = r.body; renderCameras(); } }));
    } else { denied($("cameras-body"), "cameras"); }
    if (can("events:read")) {
      jobs.push(getJson("/ui/data/events").then(function (r) { if (r.status === 200) { events = r.body; renderEvents(); } }));
    } else { denied($("events-body"), "events"); }
    jobs.push(loadHealth());
    return Promise.all(jobs).then(function () {
      message("");
      $("refreshed").textContent = "Updated " + new Date().toLocaleTimeString();
    }).catch(function () {
      message("Could not refresh. Retrying.");
    });
  }

  function loadSession(activity) {
    return getJson("/ui/session", activity ? { "X-SV-Activity": "1" } : {}).then(function (r) {
      if (r.status !== 200) { return; }
      csrf = r.body.csrf_token;
      scopes = r.body.scopes || [];
      idleLeft = r.body.idle_seconds_remaining;
      absoluteLeft = r.body.absolute_seconds_remaining;
      $("principal").textContent = "Signed in as " + r.body.principal;
    });
  }

  function minutes(seconds) {
    var s = Math.max(0, seconds);
    return Math.floor(s / 60) + ":" + ("0" + (s % 60)).slice(-2);
  }

  function tick() {
    idleLeft -= 1;
    absoluteLeft -= 1;
    if (idleLeft <= 0 || absoluteLeft <= 0) { expired(); return; }
    $("countdown").textContent = "Idle " + minutes(idleLeft) + " / Session " + minutes(absoluteLeft);
  }

  // Only deliberate user activity extends the idle limit. Background refreshes never do.
  function noteActivity() {
    var now = Date.now();
    if (now - lastActivitySent < ACTIVITY_MIN_GAP_MS) { return; }
    lastActivitySent = now;
    loadSession(true).catch(function () {});
  }

  function logout() {
    $("logout").disabled = true;
    fetch("/ui/logout", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf || "" }, body: "{}"
    }).then(function () { window.location.replace("/login"); })
      .catch(function () { $("logout").disabled = false; message("Could not sign out. Try again."); });
  }

  $("logout").addEventListener("click", logout);
  $("severity-filter").addEventListener("change", renderEvents);
  document.addEventListener("click", noteActivity);
  document.addEventListener("keydown", noteActivity);

  loadSession(false).then(function () {
    tick();
    window.setInterval(tick, 1000);
    return loadAll();
  }).then(function () {
    window.setInterval(function () { if (!document.hidden) { loadAll(); } }, REFRESH_MS);
  }).catch(function () { /* a 401 already redirected to the login page */ });
})();
