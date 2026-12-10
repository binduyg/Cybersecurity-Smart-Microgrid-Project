(() => {
  const TOKEN_KEY = "microgrid_jwt_token";
  const USER_KEY = "microgrid_user";

  const VIEW_TITLES = {
    overview: "System Overview",
    solar: "Solar Energy",
    battery: "Battery Status",
    load: "Load Monitoring",
    grid: "Grid Status",
    ml: "AI/ML Anomaly Detection",
    alerts: "Cybersecurity Alerts",
    "alert-report": "Alert Report",
    controller: "Controller Status",
    logs: "Security Logs",
    "attack-lab": "Attack Lab",
    users: "User Management",
  };

  const state = {
    token: localStorage.getItem(TOKEN_KEY),
    user: JSON.parse(localStorage.getItem(USER_KEY) || "null"),
    activeView: "overview",
    readings: [],
    actions: [],
    alerts: [],
    logs: [],
    users: [],
    summary: null,
    mlMetrics: null,
    eventSource: null,
    popupTimer: null,
    hoverMaps: {},
  };

  const $ = (id) => document.getElementById(id);

  function formatTime(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = text == null ? "" : String(text);
    return div.innerHTML;
  }

  function statusBadgeClass(status) {
    if (status === "NORMAL") return "badge-normal";
    if (status === "MANUAL_OVERRIDE") return "badge-low";
    if (status === "ML_ANOMALY") return "badge-anomaly";
    if (status === "REPLAY_ATTACK") return "badge-replay";
    if (status === "INVALID_DATA") return "badge-invalid";
    return "badge-tampered";
  }

  function severityBadgeClass(sev) {
    const s = (sev || "").toLowerCase();
    if (s === "critical") return "badge-critical";
    if (s === "high") return "badge-high";
    if (s === "medium") return "badge-medium";
    if (s === "low") return "badge-low";
    return "badge-info";
  }

  async function apiFetch(path, options = {}) {
    const headers = Object.assign({ "Content-Type": "application/json" }, options.headers || {});
    if (state.token) {
      headers["Authorization"] = `Bearer ${state.token}`;
    }
    const resp = await fetch(path, Object.assign({}, options, { headers }));
    const data = await resp.json().catch(() => ({}));
    if (resp.status === 401) {
      logout();
      throw new Error(data.error || "Session expired");
    }
    if (!resp.ok) {
      const err = new Error(data.error || `Request failed (${resp.status})`);
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  // Auth & Navigation
  function showLogin(message = "") {
    $("login-view").classList.remove("hidden");
    $("dashboard-view").classList.add("hidden");
    const errBox = $("login-error");
    if (message) {
      errBox.textContent = message;
      errBox.classList.remove("hidden");
    } else {
      errBox.classList.add("hidden");
    }
  }

  function showDashboard() {
    $("login-view").classList.add("hidden");
    $("dashboard-view").classList.remove("hidden");
    applyRoleUI();
    switchView("overview");
    loadInitialData();
    connectStream();
  }

  function logout() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
    state.token = null;
    state.user = null;
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    showLogin();
  }

  function applyRoleUI() {
    const role = state.user?.role || "viewer";
    const username = state.user?.username || "-";
    $("sidebar-username").textContent = username;
    $("sidebar-role").textContent = role.toUpperCase();

    const adminGroup = $("admin-nav-group");
    if (role === "admin") {
      adminGroup.classList.remove("hidden");
    } else {
      adminGroup.classList.add("hidden");
    }

    const canOperate = role === "admin" || role === "operator";
    document.querySelectorAll(".ctrl-mode-btn").forEach((btn) => {
      btn.disabled = !canOperate;
    });

    $("log-filter-severity").disabled = !canOperate;
    $("log-filter-type").disabled = !canOperate;
    $("log-filter-unack").disabled = !canOperate;
    $("logs-rbac-note").textContent = canOperate
      ? "Forensic audit trail (Acknowledge & filter enabled)"
      : "Read-only alert feed (Viewer)";
    $("alerts-access-note").textContent = canOperate
      ? "Real-time security alerts with acknowledgement"
      : "Real-time security alerts (Read-only)";
  }

  function switchView(viewId) {
    const role = state.user?.role || "viewer";
    if ((viewId === "attack-lab" || viewId === "users") && role !== "admin") {
      viewId = "overview";
    }
    state.activeView = viewId;
    $("page-title").textContent = VIEW_TITLES[viewId] || "Dashboard";

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewId);
    });
    document.querySelectorAll(".view-section").forEach((sec) => {
      sec.classList.toggle("hidden", sec.id !== `view-${viewId}`);
    });

    closeMobileSidebar();
    if (viewId === "users" && role === "admin") {
      refreshUsers();
    }
    requestAnimationFrame(drawActiveCharts);
  }

  function closeMobileSidebar() {
    $("sidebar").classList.remove("open");
    $("sidebar-backdrop").classList.add("hidden");
  }

  // Data Loading
  async function loadInitialData() {
    const tasks = [
      refreshSummary(),
      refreshReadings(),
      refreshControllerStatus(),
      refreshAlertsAndLogs(),
    ];
    if (state.user?.role === "admin") {
      tasks.push(refreshUsers());
    }
    await Promise.all(tasks);
  }

  async function refreshSummary() {
    try {
      const data = await apiFetch("/api/dashboard/summary");
      state.summary = data;
      state.mlMetrics = data.ml_info?.metrics || null;
      renderSummary();
    } catch (err) {
      console.error("Summary fetch failed:", err);
    }
  }

  async function refreshReadings() {
    try {
      const data = await apiFetch("/api/readings?limit=60");
      state.readings = data.readings || [];
      renderReadingsViews();
      drawActiveCharts();
    } catch (err) {
      console.error("Readings fetch failed:", err);
    }
  }

  async function refreshControllerStatus() {
    try {
      const data = await apiFetch("/api/controller/status?limit=30");
      state.actions = data.actions || [];
      renderControllerViews(data.status);
      drawActiveCharts();
    } catch (err) {
      console.error("Controller status fetch failed:", err);
    }
  }

  async function refreshAlertsAndLogs() {
    const role = state.user?.role;
    try {
      const recentData = await apiFetch("/api/alerts/recent?limit=30");
      state.alerts = recentData.alerts || [];

      if (role === "admin" || role === "operator") {
        const params = new URLSearchParams({ limit: "100" });
        const sev = $("log-filter-severity").value;
        const evtType = $("log-filter-type").value;
        const unack = $("log-filter-unack").checked;
        if (sev) params.set("severity", sev);
        if (evtType) params.set("event_type", evtType);
        if (unack) params.set("unacknowledged", "true");
        const logsData = await apiFetch(`/api/security-logs?${params.toString()}`);
        state.logs = logsData.logs || [];
      } else {
        state.logs = state.alerts;
      }

      renderAlertsAndLogsViews();
    } catch (err) {
      console.error("Alerts/logs fetch failed:", err);
    }
  }

  async function refreshUsers() {
    if (state.user?.role !== "admin") return;
    try {
      const data = await apiFetch("/api/users");
      state.users = data.users || [];
      renderUsersTable();
    } catch (err) {
      console.error("Users fetch failed:", err);
    }
  }

  // Rendering
  function renderSummary() {
    const s = state.summary;
    if (!s) return;

    const mqtt = s.mqtt_status || {};
    const mqttPill = $("pill-mqtt");
    if (mqtt.connected) {
      mqttPill.textContent = "MQTT: Connected";
      mqttPill.className = "status-pill pill-ok";
    } else {
      mqttPill.textContent = "MQTT: Disconnected";
      mqttPill.className = "status-pill pill-danger";
    }

    $("auto-sim-label").textContent = mqtt.auto_simulator_running
      ? "Auto-telemetry active (4s interval)"
      : "Auto-telemetry paused";

    const r = s.latest_valid_reading || s.latest_reading;
    const solar = r && r.solar != null ? Number(r.solar) : null;
    const battery = r && r.battery != null ? Number(r.battery) : null;
    const load = r && r.load != null ? Number(r.load) : null;
    const net = r && r.net_power != null ? Number(r.net_power) : null;

    $("ov-solar").textContent = solar != null ? solar.toFixed(2) : "--";
    $("ov-solar-ts").textContent = r ? `${formatTime(r.timestamp)} (${r.status})` : "Awaiting telemetry";
    $("ov-battery").textContent = battery != null ? battery.toFixed(1) : "--";
    $("ov-battery-bar").style.width = `${Math.max(0, Math.min(100, battery || 0))}%`;
    $("ov-load").textContent = load != null ? load.toFixed(2) : "--";
    $("ov-net-power").textContent = net != null ? `Net: ${net >= 0 ? "+" : ""}${net.toFixed(2)} kW` : "Net: -- kW";

    const ctrl = s.controller_status || {};
    const last = ctrl.last_decision || {};
    const mode = ctrl.mode || "AUTO_GRID";

    const ctrlPill = $("pill-ctrl");
    ctrlPill.textContent = `Mode: ${mode}`;
    ctrlPill.className =
      mode === "SAFE_HOLD" ? "status-pill pill-danger"
      : mode === "ISLANDED" ? "status-pill pill-warn"
      : "status-pill pill-ok";

    const gridKw = Number(last.grid_exchange_kw || 0);
    $("ov-grid-kw").textContent = Math.abs(gridKw).toFixed(2);
    $("ov-grid-badge").textContent = last.grid_action || "BALANCED";
    $("ov-grid-badge").className =
      mode === "SAFE_HOLD" ? "tag tag-red"
      : gridKw > 0 ? "tag tag-amber"
      : gridKw < 0 ? "tag tag-cyan"
      : "tag tag-green";
    $("ov-grid-mode").textContent = `Mode: ${mode}`;

    $("ov-bat-tag").textContent = last.battery_action || "STANDBY";
    $("ov-quarantine").textContent = ctrl.quarantined ? "QUARANTINED" : "CLEAR";
    $("ov-quarantine").className = ctrl.quarantined ? "text-danger" : "text-ok";

    const alertStats = s.alert_stats || {};
    const openAlerts = Number(alertStats.unacknowledged || 0);
    $("ov-open-alerts").textContent = openAlerts;
    $("ov-open-alerts").className = (alertStats.critical_open || 0) > 0 ? "text-danger" : "text-ok";
    $("pill-alerts").textContent = `Alerts: ${openAlerts}`;
    $("pill-alerts").className =
      (alertStats.critical_open || 0) > 0 ? "status-pill pill-danger"
      : openAlerts > 0 ? "status-pill pill-warn"
      : "status-pill pill-neutral";

    const navBadge = $("nav-alert-count");
    if (openAlerts > 0) {
      navBadge.textContent = openAlerts;
      navBadge.classList.remove("hidden");
    } else {
      navBadge.classList.add("hidden");
    }

    const rStats = s.reading_stats || {};
    const blocked = (rStats.anomalies || 0) + (rStats.tampered || 0) + (rStats.invalid || 0) + (rStats.replay || 0);
    $("ov-reading-counts").textContent = `${rStats.normal || 0} Normal / ${blocked} Blocked`;

    const mlInfo = s.ml_info || {};
    const healthy = Boolean(mqtt.connected) && Boolean(mlInfo.loaded) && !ctrl.quarantined;
    $("ov-health-status").textContent = ctrl.quarantined ? "Safe Hold" : healthy ? "Nominal" : "Degraded";
    $("ov-health-status").className = ctrl.quarantined ? "text-danger" : healthy ? "text-ok" : "text-warn";
    $("ov-ml-status").textContent = mlInfo.loaded ? "Loaded (Active)" : "Unavailable";

    // Cybersecurity Alert KPIs
    $("sec-fdi-count").textContent = alertStats.fdi_events ?? 0;
    $("sec-replay-count").textContent = alertStats.replay_events ?? 0;
    $("sec-hash-count").textContent = alertStats.hash_events ?? 0;
    $("sec-ml-count").textContent = alertStats.ml_events ?? 0;
    $("sec-auth-count").textContent = alertStats.auth_rbac_events ?? 0;

    // ML Info KPIs
    $("ml-loaded-tag").textContent = mlInfo.loaded ? "LOADED" : "OFFLINE";
    $("ml-loaded-tag").className = mlInfo.loaded ? "tag tag-green" : "tag tag-red";
    $("ml-model-rows").textContent = mlInfo.train_rows ? `${mlInfo.train_rows} samples` : "--";
    $("ml-trained-at").textContent = mlInfo.trained_at ? `Trained ${formatTime(mlInfo.trained_at)}` : "--";

    if (mlInfo.metrics && mlInfo.metrics.available) {
      $("ml-accuracy").textContent = mlInfo.metrics.accuracy;
      $("ml-prf").textContent = `P: ${mlInfo.metrics.anomaly_precision}% | R: ${mlInfo.metrics.anomaly_recall}% | F1: ${mlInfo.metrics.anomaly_f1}%`;
    }

    renderControllerViews(ctrl);
  }

  function renderReadingsViews() {
    const all = state.readings;
    const newest = [...all].reverse();
    const valid = all.filter((r) => r.integrity_valid && r.validation_valid && r.solar != null && r.load != null && r.battery != null);
    const latestValid = valid[valid.length - 1] || newest[0];

    // Overview recent telemetry (top 6)
    const ovBody = $("ov-readings-body");
    if (!newest.length) {
      ovBody.innerHTML = '<tr><td colspan="6" class="empty-cell">Waiting for telemetry</td></tr>';
    } else {
      ovBody.innerHTML = newest.slice(0, 6).map((r) => `
        <tr>
          <td>${escapeHtml(formatTime(r.timestamp))}</td>
          <td>${r.solar != null ? r.solar.toFixed(2) + " kW" : "-"}</td>
          <td>${r.battery != null ? r.battery.toFixed(1) + "%" : "-"}</td>
          <td>${r.load != null ? r.load.toFixed(2) + " kW" : "-"}</td>
          <td class="mono">${r.integrity_valid ? "OK" : "FAIL"}</td>
          <td><span class="badge ${statusBadgeClass(r.status)}">${escapeHtml(r.status)}</span></td>
        </tr>
      `).join("");
    }

    // Solar Energy view
    if (latestValid) {
      $("sol-power").textContent = latestValid.solar != null ? Number(latestValid.solar).toFixed(2) : "--";
      $("sol-updated").textContent = formatTime(latestValid.timestamp);
      const quarantined = Boolean(state.summary?.controller_status?.quarantined);
      const solVal = Number(latestValid.solar || 0);
      $("sol-health-tag").textContent = quarantined ? "QUARANTINED" : solVal > 0.05 ? "ACTIVE" : "STANDBY";
      $("sol-health-tag").className = quarantined ? "tag tag-red" : solVal > 0.05 ? "tag tag-green" : "tag tag-neutral";
      $("sol-health-text").textContent = quarantined ? "Isolated" : solVal > 0.05 ? "Generating" : "Night Standby";
    }
    if (valid.length) {
      const solVals = valid.map((r) => Number(r.solar));
      $("sol-peak").textContent = Math.max(...solVals).toFixed(2);
      $("sol-avg").textContent = (solVals.reduce((a, b) => a + b, 0) / solVals.length).toFixed(2);
    }
    $("sol-table-body").innerHTML = newest.length
      ? newest.slice(0, 20).map((r) => `
          <tr>
            <td>${escapeHtml(formatTime(r.timestamp))}</td>
            <td>${r.solar != null ? r.solar.toFixed(2) : "-"}</td>
            <td>${r.net_power != null ? r.net_power.toFixed(2) : "-"}</td>
            <td class="mono">${r.integrity_valid ? "Verified" : "Failed"}</td>
            <td><span class="badge ${statusBadgeClass(r.status)}">${escapeHtml(r.status)}</span></td>
          </tr>
        `).join("")
      : '<tr><td colspan="5" class="empty-cell">No readings</td></tr>';

    // Battery view KPI
    if (latestValid && latestValid.battery != null) {
      const soc = Number(latestValid.battery);
      $("bat-soc").textContent = soc.toFixed(1);
      $("bat-bar").style.width = `${Math.max(0, Math.min(100, soc))}%`;
    }

    // Load Monitoring view
    if (latestValid) {
      const ld = Number(latestValid.load || 0);
      const net = Number(latestValid.net_power || 0);
      $("ld-current").textContent = ld.toFixed(2);
      $("ld-updated").textContent = formatTime(latestValid.timestamp);
      $("ld-net").textContent = `${net >= 0 ? "+" : ""}${net.toFixed(2)}`;
      $("ld-balance-dir").textContent = net > 0.05 ? "Solar surplus" : net < -0.05 ? "Net deficit" : "Balanced";
    }
    if (valid.length) {
      const ldVals = valid.map((r) => Number(r.load));
      $("ld-peak").textContent = Math.max(...ldVals).toFixed(2);
      $("ld-avg").textContent = `Avg: ${(ldVals.reduce((a, b) => a + b, 0) / ldVals.length).toFixed(2)} kW`;

      let energyKwh = 0;
      for (let i = 1; i < valid.length; i++) {
        const dtMs = new Date(valid[i].timestamp) - new Date(valid[i - 1].timestamp);
        if (dtMs > 0 && dtMs < 3600000) {
          const avgKw = (Number(valid[i].load) + Number(valid[i - 1].load)) / 2;
          energyKwh += avgKw * (dtMs / 3600000);
        }
      }
      $("ld-energy").textContent = energyKwh.toFixed(3);
    }
    $("ld-table-body").innerHTML = newest.length
      ? newest.slice(0, 20).map((r) => `
          <tr>
            <td>${escapeHtml(formatTime(r.timestamp))}</td>
            <td>${r.load != null ? r.load.toFixed(2) : "-"}</td>
            <td>${r.solar != null ? r.solar.toFixed(2) : "-"}</td>
            <td>${r.net_power != null ? r.net_power.toFixed(2) : "-"}</td>
            <td><span class="badge ${statusBadgeClass(r.status)}">${escapeHtml(r.status)}</span></td>
          </tr>
        `).join("")
      : '<tr><td colspan="5" class="empty-cell">No readings</td></tr>';

    // AI/ML view
    const mlRows = newest.filter((r) => r.ml_prediction != null);
    if (mlRows.length) {
      const latestMl = mlRows[0];
      const isNorm = latestMl.ml_prediction === 1;
      $("ml-latest-status").textContent = isNorm ? "NORMAL" : "ANOMALY";
      $("ml-status-tag").textContent = isNorm ? "NORMAL" : "ANOMALY";
      $("ml-status-tag").className = isNorm ? "tag tag-green" : "tag tag-red";
      $("ml-latest-score").textContent = Number(latestMl.ml_score).toFixed(4);
      $("ml-latest-ts").textContent = formatTime(latestMl.timestamp);
    }
    $("ml-table-body").innerHTML = mlRows.length
      ? mlRows.slice(0, 20).map((r) => `
          <tr>
            <td>${escapeHtml(formatTime(r.timestamp))}</td>
            <td>${r.solar != null ? r.solar.toFixed(2) + " kW" : "-"}</td>
            <td>${r.battery != null ? r.battery.toFixed(1) + "%" : "-"}</td>
            <td>${r.load != null ? r.load.toFixed(2) + " kW" : "-"}</td>
            <td class="mono">${Number(r.ml_score).toFixed(4)}</td>
            <td><span class="badge ${r.ml_prediction === 1 ? "badge-normal" : "badge-anomaly"}">${r.ml_prediction === 1 ? "NORMAL" : "ML_ANOMALY"}</span></td>
          </tr>
        `).join("")
      : '<tr><td colspan="6" class="empty-cell">No ML predictions</td></tr>';
  }

  function renderControllerViews(ctrlStatus) {
    if (ctrlStatus) {
      const mode = ctrlStatus.mode || "AUTO_GRID";
      const last = ctrlStatus.last_decision || {};
      const quarantined = Boolean(ctrlStatus.quarantined);
      const gridVal = Number(last.grid_exchange_kw || 0);

      // Controller Status view
      $("ctrl-mode").textContent = mode;
      $("ctrl-mode-tag").textContent = mode;
      $("ctrl-mode-tag").className = mode === "SAFE_HOLD" ? "tag tag-red" : mode === "ISLANDED" ? "tag tag-amber" : "tag tag-green";
      $("ctrl-source").textContent = last.triggered_by || "system";

      $("ctrl-quarantine").textContent = quarantined ? "QUARANTINED" : "CLEAR";
      $("ctrl-safe-tag").textContent = quarantined ? "ACTIVE" : "CLEAR";
      $("ctrl-safe-tag").className = quarantined ? "tag tag-red" : "tag tag-green";

      $("ctrl-bat-action").textContent = last.battery_action || "STANDBY";
      $("ctrl-bat-kw").textContent = `${Number(last.battery_power_kw || 0).toFixed(2)} kW`;
      $("ctrl-grd-action").textContent = last.grid_action || "BALANCED";
      $("ctrl-grd-kw").textContent = gridVal < 0
        ? `${Math.abs(gridVal).toFixed(2)} kW export`
        : gridVal > 0 ? `${gridVal.toFixed(2)} kW import` : "0.00 kW";
      $("ctrl-reason").textContent = ctrlStatus.reason || last.reason || "-";

      // Battery view dispatch KPIs
      $("bat-action").textContent = last.battery_action || "STANDBY";
      $("bat-action-tag").textContent = last.battery_action || "STANDBY";
      $("bat-action-tag").className =
        last.battery_action === "CHARGING" ? "tag tag-green"
        : last.battery_action === "DISCHARGING" ? "tag tag-cyan"
        : last.battery_action === "HOLD" ? "tag tag-red" : "tag tag-neutral";
      $("bat-power").textContent = `${Number(last.battery_power_kw || 0).toFixed(2)} kW`;
      $("bat-op-status").textContent = quarantined ? "Held (Safe Mode)" : "Active";
      $("bat-op-tag").textContent = quarantined ? "HOLD" : "NORMAL";
      $("bat-op-tag").className = quarantined ? "tag tag-red" : "tag tag-green";

      // Grid Status view KPIs
      $("grd-mode").textContent = mode;
      $("grd-mode-tag").textContent = mode;
      $("grd-mode-tag").className = mode === "SAFE_HOLD" ? "tag tag-red" : mode === "ISLANDED" ? "tag tag-amber" : "tag tag-green";
      $("grd-kw").textContent = Math.abs(gridVal).toFixed(2);
      $("grd-action-tag").textContent = last.grid_action || "BALANCED";
      $("grd-action-tag").className = gridVal > 0 ? "tag tag-amber" : gridVal < 0 ? "tag tag-cyan" : "tag tag-green";
      $("grd-direction").textContent = gridVal > 0 ? "Importing from grid" : gridVal < 0 ? "Exporting to grid" : "Zero net exchange";
      $("grd-conn").textContent = mode === "SAFE_HOLD" ? "Isolated" : mode === "ISLANDED" ? "Islanded" : "Grid Connected";
      $("grd-conn-tag").textContent = mode === "AUTO_GRID" ? "ONLINE" : mode === "ISLANDED" ? "ISLAND" : "ISOLATED";
      $("grd-conn-tag").className = mode === "AUTO_GRID" ? "tag tag-green" : mode === "ISLANDED" ? "tag tag-amber" : "tag tag-red";
      $("grd-source").textContent = last.triggered_by || "system";
      $("grd-iso").textContent = quarantined ? "Locked (SAFE_HOLD)" : "Permitted";
      $("grd-iso-tag").textContent = quarantined ? "LOCKED" : "CLEAR";
      $("grd-iso-tag").className = quarantined ? "tag tag-red" : "tag tag-green";
    }

    // Tables
    const actions = state.actions;
    $("ctrl-actions-body").innerHTML = actions.length
      ? actions.map((a) => `
          <tr>
            <td>${escapeHtml(formatTime(a.timestamp))}</td>
            <td><span class="badge ${a.controller_mode === "SAFE_HOLD" ? "badge-critical" : a.controller_mode === "ISLANDED" ? "badge-medium" : "badge-normal"}">${escapeHtml(a.controller_mode)}</span></td>
            <td>${escapeHtml(a.battery_action)} (${Number(a.battery_power_kw || 0).toFixed(2)} kW)</td>
            <td>${escapeHtml(a.grid_action)} (${Math.abs(Number(a.grid_exchange_kw || 0)).toFixed(2)} kW)</td>
            <td><span class="badge ${statusBadgeClass(a.reading_status)}">${escapeHtml(a.reading_status)}</span></td>
            <td>${escapeHtml(a.reason)}</td>
          </tr>
        `).join("")
      : '<tr><td colspan="6" class="empty-cell">No controller actions</td></tr>';

    $("bat-table-body").innerHTML = actions.length
      ? actions.slice(0, 15).map((a) => `
          <tr>
            <td>${escapeHtml(formatTime(a.timestamp))}</td>
            <td>${escapeHtml(a.battery_action)}</td>
            <td>${Number(a.battery_power_kw || 0).toFixed(2)}</td>
            <td>${escapeHtml(a.controller_mode)}</td>
            <td>${escapeHtml(a.reason)}</td>
          </tr>
        `).join("")
      : '<tr><td colspan="5" class="empty-cell">No dispatch actions</td></tr>';

    $("grd-table-body").innerHTML = actions.length
      ? actions.slice(0, 15).map((a) => `
          <tr>
            <td>${escapeHtml(formatTime(a.timestamp))}</td>
            <td>${escapeHtml(a.controller_mode)}</td>
            <td>${escapeHtml(a.grid_action)}</td>
            <td>${Number(a.grid_exchange_kw || 0).toFixed(2)} kW</td>
            <td><span class="badge ${statusBadgeClass(a.reading_status)}">${escapeHtml(a.reading_status)}</span></td>
          </tr>
        `).join("")
      : '<tr><td colspan="5" class="empty-cell">No grid actions</td></tr>';
  }

  function renderAlertsAndLogsViews() {
    const canAck = state.user?.role === "admin" || state.user?.role === "operator";

    // Overview mini alert feed
    const ovAlertsBody = $("ov-alerts-body");
    ovAlertsBody.innerHTML = state.alerts.length
      ? state.alerts.slice(0, 6).map((l) => `
          <tr>
            <td>${escapeHtml(formatTime(l.timestamp))}</td>
            <td><span class="badge ${severityBadgeClass(l.severity)}">${escapeHtml(l.severity)}</span></td>
            <td class="mono">${escapeHtml(l.event_type)}</td>
            <td>${escapeHtml(l.message)}</td>
          </tr>
        `).join("")
      : '<tr><td colspan="4" class="empty-cell">No security events</td></tr>';

    // Cybersecurity Alerts feed
    const renderAckCell = (log) => {
      if (log.acknowledged) {
        return `<span class="badge badge-normal">Ack (${escapeHtml(log.acknowledged_by || "user")})</span>`;
      }
      if (canAck) {
        return `<button type="button" class="btn btn-outline btn-xs ack-btn" data-id="${log.id}">Acknowledge</button>`;
      }
      return '<span class="badge badge-medium">Open</span>';
    };

    $("alerts-table-body").innerHTML = state.alerts.length
      ? state.alerts.map((l) => `
          <tr>
            <td>${escapeHtml(formatTime(l.timestamp))}</td>
            <td><span class="badge ${severityBadgeClass(l.severity)}">${escapeHtml(l.severity)}</span></td>
            <td class="mono">${escapeHtml(l.event_type)}</td>
            <td title="${escapeHtml(l.details || "")}">${escapeHtml(l.message)}</td>
            <td class="mono">${escapeHtml(l.source)}</td>
            <td>${renderAckCell(l)}</td>
          </tr>
        `).join("")
      : '<tr><td colspan="6" class="empty-cell">No security alerts</td></tr>';

    // Security Logs table
    $("security-logs-body").innerHTML = state.logs.length
      ? state.logs.map((l) => `
          <tr>
            <td>${escapeHtml(formatTime(l.timestamp))}</td>
            <td class="mono">${escapeHtml(l.event_type)}</td>
            <td><span class="badge ${severityBadgeClass(l.severity)}">${escapeHtml(l.severity)}</span></td>
            <td title="${escapeHtml(l.details || "")}">${escapeHtml(l.message)}</td>
            <td class="mono">${escapeHtml(l.source)}</td>
            <td>${renderAckCell(l)}</td>
          </tr>
        `).join("")
      : '<tr><td colspan="6" class="empty-cell">No logs matching filters</td></tr>';

    // Alert Report preview table (attack & security events only)
    const attackAlerts = state.alerts.filter((l) => l.event_type !== "AUTH_SUCCESS");
    const reportBody = $("report-attacks-body");
    if (reportBody) {
      reportBody.innerHTML = attackAlerts.length
        ? attackAlerts.map((l) => `
            <tr>
              <td>${escapeHtml(formatTime(l.timestamp))}</td>
              <td><span class="badge ${severityBadgeClass(l.severity)}">${escapeHtml(l.severity)}</span></td>
              <td class="mono">${escapeHtml(l.event_type)}</td>
              <td>${escapeHtml(l.message)}</td>
            </tr>
          `).join("")
        : '<tr><td colspan="4" class="empty-cell">No attacks recorded yet.</td></tr>';
    }
  }

  function renderUsersTable() {
    const tbody = $("users-table-body");
    if (!state.users.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No users found</td></tr>';
      return;
    }

    tbody.innerHTML = state.users.map((u) => {
      const isSelf = u.username === state.user?.username;
      return `
        <tr data-user-id="${u.id}">
          <td class="mono">${u.id}</td>
          <td><strong>${escapeHtml(u.username)}</strong></td>
          <td>
            <select class="select-sm user-role-select" data-id="${u.id}">
              <option value="admin" ${u.role === "admin" ? "selected" : ""}>admin</option>
              <option value="operator" ${u.role === "operator" ? "selected" : ""}>operator</option>
              <option value="viewer" ${u.role === "viewer" ? "selected" : ""}>viewer</option>
            </select>
          </td>
          <td><input type="password" class="input-xs user-pass-input" data-id="${u.id}" placeholder="Optional reset" /></td>
          <td>
            <div class="btn-row">
              <button type="button" class="btn btn-primary btn-xs user-save-btn" data-id="${u.id}">Save</button>
              <button type="button" class="btn btn-danger btn-xs user-del-btn" data-id="${u.id}" ${isSelf ? "disabled" : ""}>Delete</button>
            </div>
          </td>
        </tr>
      `;
    }).join("");
  }

  // Canvas Charting Engine (Separate clean scales, zero dual-axis clutter)
  function setupCanvas(canvasId) {
    const canvas = $(canvasId);
    if (!canvas || canvas.offsetParent === null) return null;
    const rect = canvas.parentElement.getBoundingClientRect();
    if (rect.width < 40 || rect.height < 40) return null;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.floor(rect.width * dpr);
    canvas.height = Math.floor(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { canvas, ctx, width: rect.width, height: rect.height };
  }

  function drawLineChart(canvasId, config) {
    const setup = setupCanvas(canvasId);
    if (!setup) return;
    const { ctx, width, height } = setup;
    const pad = { top: 14, right: 16, bottom: 26, left: 46 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;

    ctx.clearRect(0, 0, width, height);

    const { points, yMin, yMax, yUnit, series, zeroLine, markAnomalies, tooltipMapKey } = config;
    const ySpan = yMax - yMin || 1;

    ctx.font = "11px Inter, Segoe UI, sans-serif";
    ctx.lineWidth = 1;
    for (let i = 0; i <= 5; i++) {
      const y = pad.top + (plotH * i) / 5;
      const val = yMax - (ySpan * i) / 5;
      ctx.strokeStyle = "#e2e8f0";
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(pad.left + plotW, y);
      ctx.stroke();

      ctx.fillStyle = "#64748b";
      ctx.textAlign = "right";
      const label = Math.abs(ySpan) <= 1 ? val.toFixed(2) : val.toFixed(0);
      ctx.fillText(`${label}${yUnit}`, pad.left - 6, y + 4);
    }

    if (zeroLine && yMin < 0 && yMax > 0) {
      const y0 = pad.top + plotH - ((0 - yMin) / ySpan) * plotH;
      ctx.strokeStyle = "#94a3b8";
      ctx.setLineDash([4, 4]);
      ctx.beginPath();
      ctx.moveTo(pad.left, y0);
      ctx.lineTo(pad.left + plotW, y0);
      ctx.stroke();
      ctx.setLineDash([]);
    }

    if (!points.length) {
      ctx.fillStyle = "#64748b";
      ctx.textAlign = "center";
      ctx.fillText("Waiting for telemetry...", width / 2, height / 2);
      if (tooltipMapKey) state.hoverMaps[tooltipMapKey] = [];
      return;
    }

    const xFor = (i) => (points.length === 1 ? pad.left + plotW / 2 : pad.left + (i / (points.length - 1)) * plotW);
    const yFor = (val) => {
      const clamped = Math.max(yMin, Math.min(yMax, Number(val)));
      return pad.top + plotH - ((clamped - yMin) / ySpan) * plotH;
    };

    series.forEach((s) => {
      ctx.strokeStyle = s.color;
      ctx.lineWidth = 2;
      ctx.beginPath();
      points.forEach((pt, i) => {
        const x = xFor(i);
        const y = yFor(s.accessor(pt));
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.stroke();
    });

    const hoverPts = [];
    points.forEach((pt, i) => {
      const x = xFor(i);
      const y = yFor(series[0].accessor(pt));
      hoverPts.push({ x, y, item: pt });

      if (markAnomalies && pt.status && pt.status !== "NORMAL") {
        ctx.fillStyle = "#dc2626";
        ctx.beginPath();
        ctx.arc(x, y, 4.5, 0, Math.PI * 2);
        ctx.fill();
        ctx.strokeStyle = "#ffffff";
        ctx.lineWidth = 1.5;
        ctx.stroke();
      } else if (series[0].pointColorFn) {
        ctx.fillStyle = series[0].pointColorFn(pt);
        ctx.beginPath();
        ctx.arc(x, y, 3, 0, Math.PI * 2);
        ctx.fill();
      }
    });

    if (tooltipMapKey) state.hoverMaps[tooltipMapKey] = hoverPts;

    ctx.fillStyle = "#64748b";
    ctx.textAlign = "left";
    ctx.fillText(formatTime(points[0].timestamp), pad.left, height - 6);
    if (points.length > 1) {
      ctx.textAlign = "right";
      ctx.fillText(formatTime(points[points.length - 1].timestamp), pad.left + plotW, height - 6);
    }
  }

  function drawActiveCharts() {
    const validReadings = state.readings.filter((r) => r.solar != null && r.load != null && r.battery != null);
    const view = state.activeView;

    if (view === "overview") {
      drawLineChart("chart-power-flow", {
        points: validReadings,
        yMin: 0,
        yMax: 15,
        yUnit: "kW",
        markAnomalies: true,
        tooltipMapKey: "power",
        series: [
          { color: "#f59e0b", accessor: (r) => r.solar },
          { color: "#38bdf8", accessor: (r) => r.load },
        ],
      });
      drawLineChart("chart-battery-soc", {
        points: validReadings,
        yMin: 0,
        yMax: 100,
        yUnit: "%",
        markAnomalies: true,
        tooltipMapKey: "battery",
        series: [{ color: "#22c55e", accessor: (r) => r.battery }],
      });
    } else if (view === "solar") {
      drawLineChart("chart-solar-detail", {
        points: validReadings,
        yMin: 0,
        yMax: 15,
        yUnit: "kW",
        markAnomalies: true,
        series: [{ color: "#f59e0b", accessor: (r) => r.solar }],
      });
    } else if (view === "battery") {
      drawLineChart("chart-battery-detail", {
        points: validReadings,
        yMin: 0,
        yMax: 100,
        yUnit: "%",
        markAnomalies: true,
        series: [{ color: "#22c55e", accessor: (r) => r.battery }],
      });
    } else if (view === "load") {
      drawLineChart("chart-load-detail", {
        points: validReadings,
        yMin: 0,
        yMax: 15,
        yUnit: "kW",
        markAnomalies: true,
        series: [{ color: "#38bdf8", accessor: (r) => r.load }],
      });
    } else if (view === "grid") {
      const actionsAsc = [...state.actions].reverse();
      drawLineChart("chart-grid-detail", {
        points: actionsAsc,
        yMin: -10,
        yMax: 10,
        yUnit: "kW",
        zeroLine: true,
        series: [{ color: "#38bdf8", accessor: (a) => a.grid_exchange_kw || 0 }],
      });
    } else if (view === "ml") {
      const mlPts = state.readings.filter((r) => r.ml_score != null);
      drawLineChart("chart-ml-scores", {
        points: mlPts,
        yMin: -0.3,
        yMax: 0.3,
        yUnit: "",
        zeroLine: true,
        series: [{
          color: "#38bdf8",
          accessor: (r) => r.ml_score,
          pointColorFn: (r) => (r.ml_prediction === 1 ? "#22c55e" : "#ef4444"),
        }],
      });
    }
  }

  function bindChartTooltip(canvasId, tooltipId, mapKey, htmlFn) {
    const canvas = $(canvasId);
    const tip = $(tooltipId);
    if (!canvas || !tip) return;

    canvas.addEventListener("mousemove", (e) => {
      const pts = state.hoverMaps[mapKey] || [];
      if (!pts.length) return;
      const rect = canvas.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      let nearest = pts[0];
      let best = Math.abs(mx - nearest.x);
      for (const p of pts) {
        const d = Math.abs(mx - p.x);
        if (d < best) {
          best = d;
          nearest = p;
        }
      }
      if (best > 24) {
        tip.classList.add("hidden");
        return;
      }
      tip.innerHTML = htmlFn(nearest.item);
      tip.style.left = `${Math.min(rect.width - 170, Math.max(8, nearest.x + 10))}px`;
      tip.style.top = `${Math.max(8, nearest.y - 32)}px`;
      tip.classList.remove("hidden");
    });

    canvas.addEventListener("mouseleave", () => tip.classList.add("hidden"));
  }

  function showTopAlertPopup(alert) {
    const popup = $("top-alert-popup");
    if (!popup || !alert) return;
    $("popup-severity").textContent = alert.severity || "HIGH";
    $("popup-severity").className = `badge ${severityBadgeClass(alert.severity)}`;
    $("popup-title").textContent = alert.event_type || "SECURITY ALERT";
    $("popup-message").textContent = alert.message || "Security event detected.";
    popup.classList.remove("hidden");

    if (state.popupTimer) clearTimeout(state.popupTimer);
    state.popupTimer = setTimeout(() => {
      popup.classList.add("hidden");
    }, 8000);
  }

  async function downloadAlertReport(triggerBtn) {
    const feedback = $("report-feedback");
    if (triggerBtn) triggerBtn.disabled = true;
    if (feedback) {
      feedback.classList.remove("hidden", "alert-danger");
      feedback.textContent = "Generating PDF Alert Report...";
    }
    try {
      const resp = await fetch("/api/reports/alert-pdf", {
        headers: state.token ? { Authorization: `Bearer ${state.token}` } : {},
      });
      if (resp.status === 401) {
        logout();
        return;
      }
      if (!resp.ok) {
        throw new Error(`Failed to generate report (${resp.status})`);
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "alert_report.pdf";
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      if (feedback) {
        feedback.textContent = "Downloaded alert_report.pdf.";
      }
    } catch (err) {
      if (feedback) {
        feedback.classList.add("alert-danger");
        feedback.textContent = err.message;
      }
    } finally {
      if (triggerBtn) triggerBtn.disabled = false;
    }
  }

  // Real-time SSE Stream
  function connectStream() {
    if (state.eventSource) state.eventSource.close();
    const ssePill = $("pill-sse");
    const es = new EventSource(`/api/stream?token=${encodeURIComponent(state.token)}`);
    state.eventSource = es;

    es.addEventListener("connected", () => {
      ssePill.textContent = "Stream: Live";
      ssePill.className = "status-pill pill-ok";
    });

    es.addEventListener("reading", (ev) => {
      const reading = JSON.parse(ev.data);
      state.readings.push(reading);
      if (state.readings.length > 60) state.readings.shift();
      renderReadingsViews();
      drawActiveCharts();
      refreshSummary();
    });

    es.addEventListener("alert", (ev) => {
      const alert = JSON.parse(ev.data);
      if (alert.severity === "CRITICAL" || alert.severity === "HIGH" || alert.severity === "MEDIUM") {
        $("banner-severity").textContent = alert.severity;
        $("banner-severity").className = `badge ${severityBadgeClass(alert.severity)}`;
        $("banner-title").textContent = alert.event_type;
        $("banner-message").textContent = alert.message;
        $("live-alert-banner").classList.remove("hidden");
        showTopAlertPopup(alert);
      }
      refreshAlertsAndLogs();
      refreshSummary();
    });

    es.addEventListener("alert_ack", () => {
      refreshAlertsAndLogs();
      refreshSummary();
    });

    es.addEventListener("controller", () => {
      refreshControllerStatus();
      refreshSummary();
    });

    es.onerror = () => {
      ssePill.textContent = "Stream: Reconnecting";
      ssePill.className = "status-pill pill-warn";
    };
  }

  // Event Bindings
  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const username = $("username").value.trim();
    const password = $("password").value;
    $("login-error").classList.add("hidden");

    try {
      const data = await apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      state.token = data.token;
      state.user = data.user;
      localStorage.setItem(TOKEN_KEY, state.token);
      localStorage.setItem(USER_KEY, JSON.stringify(state.user));
      $("password").value = "";
      showDashboard();
    } catch (err) {
      showLogin(err.message);
    }
  });

  $("btn-logout").addEventListener("click", logout);
  $("banner-dismiss").addEventListener("click", () => $("live-alert-banner").classList.add("hidden"));
  $("popup-close").addEventListener("click", () => $("top-alert-popup").classList.add("hidden"));
  $("popup-view-alerts").addEventListener("click", () => {
    $("top-alert-popup").classList.add("hidden");
    switchView("alerts");
  });
  $("btn-download-alert-pdf").addEventListener("click", (e) => downloadAlertReport(e.currentTarget));
  $("btn-download-alert-pdf-quick").addEventListener("click", (e) => downloadAlertReport(e.currentTarget));

  $("btn-open-sidebar").addEventListener("click", () => {
    $("sidebar").classList.add("open");
    $("sidebar-backdrop").classList.remove("hidden");
  });
  $("btn-close-sidebar").addEventListener("click", closeMobileSidebar);
  $("sidebar-backdrop").addEventListener("click", closeMobileSidebar);

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  document.querySelectorAll(".refresh-readings-btn").forEach((btn) => btn.addEventListener("click", refreshReadings));
  document.querySelectorAll(".refresh-alerts-btn").forEach((btn) => btn.addEventListener("click", refreshAlertsAndLogs));
  $("btn-refresh-controller").addEventListener("click", refreshControllerStatus);
  $("btn-refresh-logs").addEventListener("click", refreshAlertsAndLogs);
  $("log-filter-severity").addEventListener("change", refreshAlertsAndLogs);
  $("log-filter-type").addEventListener("change", refreshAlertsAndLogs);
  $("log-filter-unack").addEventListener("change", refreshAlertsAndLogs);
  $("btn-refresh-users").addEventListener("click", refreshUsers);

  // Controller mode buttons
  document.querySelectorAll(".ctrl-mode-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const mode = btn.dataset.mode;
      const box = $("ctrl-feedback");
      box.classList.remove("hidden", "alert-danger");
      box.textContent = `Switching mode to ${mode}...`;
      try {
        const res = await apiFetch("/api/controller/mode", {
          method: "POST",
          body: JSON.stringify({ mode }),
        });
        box.textContent = `Controller mode updated to ${res.status.mode}.`;
        refreshControllerStatus();
        refreshSummary();
      } catch (err) {
        box.classList.add("alert-danger");
        box.textContent = `Blocked (${err.status || "Error"}): ${err.message}`;
        refreshAlertsAndLogs();
      }
    });
  });

  // Alert Acknowledgement (both Alerts and Security Logs tables)
  const handleAckClick = async (e) => {
    const btn = e.target.closest(".ack-btn");
    if (!btn) return;
    const id = btn.dataset.id;
    try {
      await apiFetch(`/api/security-logs/${id}/acknowledge`, { method: "POST" });
      refreshAlertsAndLogs();
      refreshSummary();
    } catch (err) {
      console.error("Acknowledge failed:", err);
    }
  };
  $("alerts-table-body").addEventListener("click", handleAckClick);
  $("security-logs-body").addEventListener("click", handleAckClick);

  // Admin Attack Lab
  document.querySelectorAll(".sim-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const mode = btn.dataset.mode;
      const box = $("sim-feedback");
      box.classList.remove("hidden", "alert-danger");
      box.textContent = `Sending '${mode}' packet...`;
      try {
        const res = await apiFetch(`/api/simulate/${mode}`, { method: "POST" });
        box.textContent = res.message;
      } catch (err) {
        box.classList.add("alert-danger");
        box.textContent = `Error (${err.status || "Error"}): ${err.message}`;
      }
    });
  });

  $("btn-toggle-auto").addEventListener("click", async () => {
    const box = $("sim-feedback");
    box.classList.remove("hidden", "alert-danger");
    try {
      const res = await apiFetch("/api/simulator/auto", { method: "POST", body: JSON.stringify({}) });
      box.textContent = res.auto_simulator_running ? "Auto-telemetry started." : "Auto-telemetry paused.";
      refreshSummary();
    } catch (err) {
      box.classList.add("alert-danger");
      box.textContent = err.message;
    }
  });

  // Admin User Management
  $("create-user-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const box = $("user-mgmt-feedback");
    box.classList.remove("hidden", "alert-danger");
    const username = $("new-username").value.trim();
    const password = $("new-password").value;
    const role = $("new-role").value;

    try {
      const res = await apiFetch("/api/users", {
        method: "POST",
        body: JSON.stringify({ username, password, role }),
      });
      box.textContent = `Created account '${res.user.username}' (${res.user.role}).`;
      $("create-user-form").reset();
      refreshUsers();
    } catch (err) {
      box.classList.add("alert-danger");
      box.textContent = err.message;
    }
  });

  $("users-table-body").addEventListener("click", async (e) => {
    const saveBtn = e.target.closest(".user-save-btn");
    const delBtn = e.target.closest(".user-del-btn");
    const box = $("user-mgmt-feedback");

    if (saveBtn) {
      const id = saveBtn.dataset.id;
      const row = saveBtn.closest("tr");
      const role = row.querySelector(".user-role-select").value;
      const password = row.querySelector(".user-pass-input").value;
      const body = { role };
      if (password) body.password = password;

      box.classList.remove("hidden", "alert-danger");
      try {
        const res = await apiFetch(`/api/users/${id}`, {
          method: "PATCH",
          body: JSON.stringify(body),
        });
        box.textContent = `Updated '${res.user.username}' (${res.user.role}).`;
        refreshUsers();
      } catch (err) {
        box.classList.add("alert-danger");
        box.textContent = err.message;
      }
    }

    if (delBtn) {
      const id = delBtn.dataset.id;
      box.classList.remove("hidden", "alert-danger");
      try {
        await apiFetch(`/api/users/${id}`, { method: "DELETE" });
        box.textContent = `Deleted user ID ${id}.`;
        refreshUsers();
      } catch (err) {
        box.classList.add("alert-danger");
        box.textContent = err.message;
      }
    }
  });

  bindChartTooltip("chart-power-flow", "tooltip-power", "power", (r) => `
    <strong>${escapeHtml(formatTime(r.timestamp))} (${escapeHtml(r.status)})</strong><br/>
    Solar: ${r.solar} kW | Load: ${r.load} kW
  `);
  bindChartTooltip("chart-battery-soc", "tooltip-battery", "battery", (r) => `
    <strong>${escapeHtml(formatTime(r.timestamp))} (${escapeHtml(r.status)})</strong><br/>
    Battery SoC: ${r.battery}%
  `);

  window.addEventListener("resize", drawActiveCharts);

  // Boot
  (async function init() {
    if (!state.token) {
      showLogin();
      return;
    }
    try {
      const me = await apiFetch("/api/auth/me");
      state.user = me.user;
      localStorage.setItem(USER_KEY, JSON.stringify(me.user));
      showDashboard();
    } catch {
      logout();
    }
  })();
})();
