(() => {
  const TOKEN_KEY = "microgrid_jwt_token";
  const USER_KEY = "microgrid_user";

  const state = {
    token: localStorage.getItem(TOKEN_KEY),
    user: JSON.parse(localStorage.getItem(USER_KEY) || "null"),
    readings: [],
    eventSource: null,
    chartPoints: [],
  };

  // DOM helpers
  const $ = (id) => document.getElementById(id);

  function formatTime(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = text == null ? "" : String(text);
    return div.innerHTML;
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

  // Auth & RBAC UI
  function showLogin(message = "") {
    $("login-view").classList.remove("hidden");
    $("dashboard-view").classList.add("hidden");
    if (message) {
      $("login-error").textContent = message;
      $("login-error").classList.remove("hidden");
    } else {
      $("login-error").classList.add("hidden");
    }
  }

  function showDashboard() {
    $("login-view").classList.add("hidden");
    $("dashboard-view").classList.remove("hidden");
    renderRolePermissions();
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

  function renderRolePermissions() {
    const role = state.user?.role || "viewer";
    const username = state.user?.username || "-";
    $("pill-user").textContent = `${username} (${role})`;
    $("rbac-role-name").textContent = role.toUpperCase();

    const permsByRole = {
      admin: [
        "View live telemetry, charts & recent alerts",
        "Inspect full forensic security logs & acknowledge alerts",
        "Switch Smart Controller mode (Auto Grid / Islanded / Reset Safe Hold)",
        "Trigger simulated FDI, SHA-256 tamper, ML anomaly & replay tests",
        "Start/stop background MQTT auto-telemetry",
      ],
      operator: [
        "View live telemetry, charts & recent alerts",
        "Inspect full forensic security logs & acknowledge alerts",
        "Switch Smart Controller mode (Auto Grid / Islanded / Reset Safe Hold)",
        "Attack simulations blocked by RBAC (Admin only)",
      ],
      viewer: [
        "View live telemetry, charts, Smart Controller status & summary alerts",
        "Forensic security log filtering & acknowledgement blocked by RBAC",
        "Controller mode changes & attack simulations blocked by RBAC",
      ],
    };

    const list = $("rbac-perm-list");
    list.innerHTML = (permsByRole[role] || [])
      .map((item) => `<li>${escapeHtml(item)}</li>`)
      .join("");
  }

  // Data loading
  async function loadInitialData() {
    await Promise.all([
      refreshSummary(),
      refreshReadings(),
      refreshSecurityLogs(),
      refreshControllerStatus(),
    ]);
  }

  async function refreshSummary() {
    try {
      const data = await apiFetch("/api/dashboard/summary");
      updateSummaryUI(data);
    } catch (err) {
      console.error("Summary error:", err);
    }
  }

  async function refreshReadings() {
    try {
      const data = await apiFetch("/api/readings?limit=40");
      state.readings = data.readings || [];
      renderReadingsTable();
      drawChart();
    } catch (err) {
      console.error("Readings error:", err);
    }
  }

  async function refreshSecurityLogs() {
    const notice = $("logs-rbac-notice");
    const role = state.user?.role;
    const severity = $("log-filter-severity").value;
    const unack = $("log-filter-unack").checked;

    try {
      if (role === "viewer") {
        notice.textContent = "Viewer role has read-only live alert visibility. Operator or Admin role is required for forensic filtering & alert acknowledgement.";
        notice.classList.remove("hidden");
        const data = await apiFetch("/api/alerts/recent?limit=20");
        renderSecurityLogsTable(data.alerts || [], true);
        return;
      }

      notice.classList.add("hidden");
      const params = new URLSearchParams({ limit: "60" });
      if (severity) params.set("severity", severity);
      if (unack) params.set("unacknowledged", "true");
      const data = await apiFetch(`/api/security-logs?${params.toString()}`);
      renderSecurityLogsTable(data.logs || [], false);
    } catch (err) {
      notice.textContent = err.message;
      notice.classList.remove("hidden");
    }
  }

  function updateSummaryUI(summary) {
    const mqtt = summary.mqtt_status || {};
    const mqttPill = $("pill-mqtt");
    if (mqtt.connected) {
      mqttPill.textContent = `MQTT: Connected (${mqtt.broker})`;
      mqttPill.className = "status-pill pill-ok";
    } else {
      mqttPill.textContent = "MQTT: Disconnected";
      mqttPill.className = "status-pill pill-danger";
    }

    $("auto-sim-label").textContent = mqtt.auto_simulator_running
      ? "Running (publishing every 4s via Mosquitto)"
      : "Paused";

    const validReading = summary.latest_valid_reading || summary.latest_reading;
    if (validReading) {
      $("kpi-solar").textContent = validReading.solar != null ? validReading.solar.toFixed(2) : "--";
      $("kpi-battery").textContent = validReading.battery != null ? validReading.battery.toFixed(1) : "--";
      $("kpi-load").textContent = validReading.load != null ? validReading.load.toFixed(2) : "--";
      $("kpi-net-foot").textContent = `Net Power: ${validReading.net_power != null ? validReading.net_power.toFixed(2) : "--"} kW`;
      $("kpi-solar-foot").textContent = `Last update: ${formatTime(validReading.timestamp)} (${validReading.status})`;
      const pct = Math.max(0, Math.min(100, Number(validReading.battery || 0)));
      $("battery-bar").style.width = `${pct}%`;
    }

    const stats = summary.reading_stats || {};
    const alertStats = summary.alert_stats || {};
    $("kpi-open-alerts").textContent = alertStats.unacknowledged ?? 0;
    $("kpi-stats-foot").textContent =
      `Normal: ${stats.normal || 0} • ML: ${stats.anomalies || 0} • Tamper: ${stats.tampered || 0} • FDI: ${stats.invalid || 0}`;

    const badge = $("posture-badge");
    if ((alertStats.critical_open || 0) > 0) {
      badge.textContent = "ALERT ACTIVE";
      badge.className = "kpi-tag danger-tag";
    } else {
      badge.textContent = "SECURE";
      badge.className = "kpi-tag ok-tag";
    }

    if (summary.controller_status) {
      updateControllerCard(summary.controller_status);
    }

    const metrics = summary.ml_info?.metrics;
    if (metrics && metrics.available) {
      $("ml-acc").textContent = `${metrics.accuracy}%`;
      $("ml-prec").textContent = `${metrics.anomaly_precision}%`;
      $("ml-rec").textContent = `${metrics.anomaly_recall}%`;
      $("ml-f1").textContent = `${metrics.anomaly_f1}%`;
    }
  }

  function updateControllerCard(ctrlStatus) {
    const mode = ctrlStatus.mode || "AUTO_GRID";
    const last = ctrlStatus.last_decision || {};
    const modeBadge = $("ctrl-mode-badge");

    modeBadge.textContent = mode;
    if (mode === "SAFE_HOLD") {
      modeBadge.className = "kpi-tag danger-tag";
    } else if (mode === "ISLANDED") {
      modeBadge.className = "kpi-tag solar-tag";
    } else {
      modeBadge.className = "kpi-tag ok-tag";
    }

    $("ctrl-battery-action").textContent = last.battery_action || "STANDBY";
    $("ctrl-battery-kw").textContent = `${Number(last.battery_power_kw || 0).toFixed(2)} kW`;

    const gridVal = Number(last.grid_exchange_kw || 0);
    $("ctrl-grid-action").textContent = last.grid_action || "BALANCED";
    $("ctrl-grid-kw").textContent =
      gridVal < 0 ? `${Math.abs(gridVal).toFixed(2)} kW export`
      : gridVal > 0 ? `${gridVal.toFixed(2)} kW import`
      : "0.00 kW";

    $("ctrl-quarantine").textContent = ctrlStatus.quarantined ? "QUARANTINED" : "CLEAR";
    $("ctrl-quarantine").style.color = ctrlStatus.quarantined ? "#fca5a5" : "#86efac";
    $("ctrl-source").textContent = last.triggered_by || "system";
    $("ctrl-reason").textContent = ctrlStatus.reason || last.reason || "-";
  }

  async function refreshControllerStatus() {
    try {
      const data = await apiFetch("/api/controller/status?limit=15");
      if (data.status) {
        updateControllerCard(data.status);
      }
      renderControllerActionsTable(data.actions || []);
    } catch (err) {
      console.error("Controller status error:", err);
    }
  }

  function renderControllerActionsTable(actions) {
    const tbody = $("controller-actions-body");
    if (!tbody) return;
    if (!actions.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No controller actions yet.</td></tr>';
      return;
    }

    tbody.innerHTML = actions
      .map((a) => {
        const modeClass =
          a.controller_mode === "SAFE_HOLD" ? "badge-critical"
          : a.controller_mode === "ISLANDED" ? "badge-medium"
          : "badge-normal";
        const gridKw = Number(a.grid_exchange_kw || 0);
        const gridText = `${a.grid_action} (${Math.abs(gridKw).toFixed(2)} kW)`;
        return `
          <tr>
            <td>${escapeHtml(formatTime(a.timestamp))}</td>
            <td><span class="badge ${modeClass}">${escapeHtml(a.controller_mode)}</span></td>
            <td>${escapeHtml(a.battery_action)} (${Number(a.battery_power_kw || 0).toFixed(2)} kW)</td>
            <td>${escapeHtml(gridText)}</td>
            <td><span class="badge ${statusBadgeClass(a.reading_status)}">${escapeHtml(a.reading_status)}</span></td>
          </tr>
        `;
      })
      .join("");
  }

  function statusBadgeClass(status) {
    if (status === "NORMAL") return "badge-normal";
    if (status === "MANUAL_OVERRIDE") return "badge-low";
    if (status === "ML_ANOMALY") return "badge-anomaly";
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

  function renderReadingsTable() {
    const tbody = $("readings-body");
    if (!state.readings.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">Waiting for readings...</td></tr>';
      return;
    }

    const newestFirst = [...state.readings].reverse().slice(0, 25);
    tbody.innerHTML = newestFirst
      .map((r) => {
        const hashShort = r.payload_hash ? `${r.payload_hash.slice(0, 10)}...` : "none";
        const hashState = r.integrity_valid ? "OK" : "FAIL";
        const mlText = r.ml_prediction == null
          ? "-"
          : `${r.ml_prediction === 1 ? "Normal" : "Anomaly"} (${r.ml_score})`;
        return `
          <tr>
            <td>${escapeHtml(formatTime(r.timestamp))}</td>
            <td>${r.solar != null ? r.solar.toFixed(2) + " kW" : "-"}</td>
            <td>${r.battery != null ? r.battery.toFixed(1) + "%" : "-"}</td>
            <td>${r.load != null ? r.load.toFixed(2) + " kW" : "-"}</td>
            <td class="mono" title="${escapeHtml(r.payload_hash || "")}">${escapeHtml(hashShort)} (${hashState})</td>
            <td>${escapeHtml(mlText)}</td>
            <td><span class="badge ${statusBadgeClass(r.status)}">${escapeHtml(r.status)}</span></td>
          </tr>
        `;
      })
      .join("");
  }

  function renderSecurityLogsTable(logs, readOnly) {
    const tbody = $("security-logs-body");
    if (!logs.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No security events yet.</td></tr>';
      return;
    }

    tbody.innerHTML = logs
      .map((log) => {
        let actionHtml = '<span class="muted">Resolved</span>';
        if (!log.acknowledged) {
          actionHtml = readOnly
            ? '<span class="muted">Open</span>'
            : `<button class="btn btn-outline btn-sm ack-btn" data-id="${log.id}">Acknowledge</button>`;
        } else if (log.acknowledged_by) {
          actionHtml = `<span class="muted">Ack by ${escapeHtml(log.acknowledged_by)}</span>`;
        }

        return `
          <tr>
            <td>${escapeHtml(formatTime(log.timestamp))}</td>
            <td><span class="badge ${severityBadgeClass(log.severity)}">${escapeHtml(log.severity)}</span></td>
            <td><span class="mono">${escapeHtml(log.event_type)}</span></td>
            <td title="${escapeHtml(log.details || "")}">${escapeHtml(log.message)}</td>
            <td>${actionHtml}</td>
          </tr>
        `;
      })
      .join("");
  }

  // Real-time SSE Stream
  function connectStream() {
    if (state.eventSource) {
      state.eventSource.close();
    }
    const ssePill = $("pill-sse");
    const url = `/api/stream?token=${encodeURIComponent(state.token)}`;
    const es = new EventSource(url);
    state.eventSource = es;

    es.addEventListener("connected", () => {
      ssePill.textContent = "Stream: Live";
      ssePill.className = "status-pill pill-ok";
    });

    es.addEventListener("reading", (ev) => {
      const reading = JSON.parse(ev.data);
      state.readings.push(reading);
      if (state.readings.length > 40) {
        state.readings.shift();
      }
      renderReadingsTable();
      drawChart();
      refreshSummary();
    });

    es.addEventListener("alert", (ev) => {
      const alert = JSON.parse(ev.data);
      if (alert.severity === "CRITICAL" || alert.severity === "HIGH") {
        $("banner-title").textContent = `${alert.severity}: ${alert.event_type}`;
        $("banner-message").textContent = alert.message;
        $("live-alert-banner").classList.remove("hidden");
      }
      refreshSecurityLogs();
      refreshSummary();
    });

    es.addEventListener("alert_ack", () => {
      refreshSecurityLogs();
      refreshSummary();
    });

    es.addEventListener("controller", () => {
      refreshControllerStatus();
      refreshSummary();
    });

    es.onerror = () => {
      ssePill.textContent = "Stream: Reconnecting...";
      ssePill.className = "status-pill pill-warn";
    };
  }

  // Canvas Multi-Series Chart
  function drawChart() {
    const canvas = $("telemetry-chart");
    if (!canvas) return;
    const rect = canvas.parentElement.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.max(300, Math.floor(rect.width * dpr));
    canvas.height = Math.max(220, Math.floor(rect.height * dpr));

    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);

    const width = rect.width;
    const height = rect.height;
    const pad = { top: 18, right: 44, bottom: 28, left: 42 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;

    ctx.clearRect(0, 0, width, height);

    // Gridlines (0..15 kW left axis, 0..100% right axis)
    ctx.strokeStyle = "#243044";
    ctx.lineWidth = 1;
    ctx.font = "11px Segoe UI, sans-serif";
    ctx.fillStyle = "#94a3b8";

    for (let i = 0; i <= 5; i++) {
      const y = pad.top + (plotH * i) / 5;
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(pad.left + plotW, y);
      ctx.stroke();

      const kwVal = (15 - i * 3).toFixed(0);
      const pctVal = (100 - i * 20).toFixed(0);
      ctx.textAlign = "right";
      ctx.fillText(`${kwVal}kW`, pad.left - 6, y + 4);
      ctx.textAlign = "left";
      ctx.fillText(`${pctVal}%`, pad.left + plotW + 6, y + 4);
    }

    const pts = state.readings.filter((r) => r.solar != null && r.load != null && r.battery != null);
    state.chartPoints = [];
    if (!pts.length) {
      ctx.fillStyle = "#94a3b8";
      ctx.textAlign = "center";
      ctx.fillText("Waiting for MQTT sensor readings...", width / 2, height / 2);
      return;
    }

    const xFor = (idx) => {
      if (pts.length === 1) return pad.left + plotW / 2;
      return pad.left + (idx / (pts.length - 1)) * plotW;
    };
    const yKw = (val) => {
      const clamped = Math.max(0, Math.min(15, Number(val)));
      return pad.top + plotH - (clamped / 15) * plotH;
    };
    const yPct = (val) => {
      const clamped = Math.max(0, Math.min(100, Number(val)));
      return pad.top + plotH - (clamped / 100) * plotH;
    };

    const drawSeries = (color, valueFn) => {
      ctx.strokeStyle = color;
      ctx.lineWidth = 2.2;
      ctx.beginPath();
      pts.forEach((p, i) => {
        const x = xFor(i);
        const y = valueFn(p);
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.stroke();
    };

    drawSeries("#22c55e", (p) => yPct(p.battery));
    drawSeries("#38bdf8", (p) => yKw(p.load));
    drawSeries("#f59e0b", (p) => yKw(p.solar));

    // Points & anomaly highlights
    pts.forEach((p, i) => {
      const x = xFor(i);
      const ys = yKw(p.solar);
      state.chartPoints.push({ x, y: ys, reading: p });

      if (p.status !== "NORMAL") {
        ctx.fillStyle = "#ef4444";
        ctx.beginPath();
        ctx.arc(x, ys, 5.5, 0, Math.PI * 2);
        ctx.fill();
        ctx.strokeStyle = "#fff";
        ctx.lineWidth = 1.5;
        ctx.stroke();
      }
    });

    // X-axis first/last timestamps
    ctx.fillStyle = "#94a3b8";
    ctx.textAlign = "left";
    ctx.fillText(formatTime(pts[0].timestamp), pad.left, height - 8);
    if (pts.length > 1) {
      ctx.textAlign = "right";
      ctx.fillText(formatTime(pts[pts.length - 1].timestamp), pad.left + plotW, height - 8);
    }
  }

  // Event Listeners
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
      showDashboard();
    } catch (err) {
      showLogin(err.message);
    }
  });

  document.querySelectorAll(".demo-fill").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("username").value = btn.dataset.user;
      $("password").value = btn.dataset.pass;
    });
  });

  $("btn-logout").addEventListener("click", logout);
  $("banner-dismiss").addEventListener("click", () => $("live-alert-banner").classList.add("hidden"));
  $("btn-refresh-readings").addEventListener("click", refreshReadings);
  $("btn-refresh-logs").addEventListener("click", refreshSecurityLogs);
  $("btn-refresh-controller").addEventListener("click", refreshControllerStatus);
  $("log-filter-severity").addEventListener("change", refreshSecurityLogs);
  $("log-filter-unack").addEventListener("change", refreshSecurityLogs);

  document.querySelectorAll(".ctrl-mode-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const mode = btn.dataset.mode;
      const box = $("ctrl-feedback");
      box.classList.remove("hidden");
      box.textContent = `Switching Smart Controller to '${mode}'...`;
      try {
        const res = await apiFetch("/api/controller/mode", {
          method: "POST",
          body: JSON.stringify({ mode }),
        });
        box.textContent = `Controller mode set to ${res.status.mode}.`;
        refreshControllerStatus();
        refreshSummary();
      } catch (err) {
        box.textContent = `Blocked (${err.status || "Error"}): ${err.message}`;
        refreshSecurityLogs();
      }
    });
  });

  document.querySelectorAll(".sim-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const mode = btn.dataset.mode;
      const box = $("sim-feedback");
      box.classList.remove("hidden");
      box.textContent = `Sending simulated '${mode}' packet...`;
      try {
        const res = await apiFetch(`/api/simulate/${mode}`, { method: "POST" });
        box.textContent = res.message;
      } catch (err) {
        box.textContent = `Blocked (${err.status || "Error"}): ${err.message}`;
        refreshSecurityLogs();
      }
    });
  });

  $("btn-toggle-auto").addEventListener("click", async () => {
    const box = $("sim-feedback");
    box.classList.remove("hidden");
    try {
      const res = await apiFetch("/api/simulator/auto", { method: "POST", body: JSON.stringify({}) });
      box.textContent = res.auto_simulator_running
        ? "Auto-telemetry MQTT simulator started."
        : "Auto-telemetry MQTT simulator paused.";
      refreshSummary();
    } catch (err) {
      box.textContent = `Blocked (${err.status || "Error"}): ${err.message}`;
      refreshSecurityLogs();
    }
  });

  $("security-logs-body").addEventListener("click", async (e) => {
    const btn = e.target.closest(".ack-btn");
    if (!btn) return;
    const id = btn.dataset.id;
    try {
      await apiFetch(`/api/security-logs/${id}/acknowledge`, { method: "POST" });
      refreshSecurityLogs();
      refreshSummary();
    } catch (err) {
      alert(err.message);
    }
  });

  // Chart hover tooltip
  $("telemetry-chart").addEventListener("mousemove", (e) => {
    const tooltip = $("chart-tooltip");
    if (!state.chartPoints.length) return;
    const rect = e.target.getBoundingClientRect();
    const mx = e.clientX - rect.left;

    let nearest = state.chartPoints[0];
    let minDist = Math.abs(mx - nearest.x);
    for (const pt of state.chartPoints) {
      const d = Math.abs(mx - pt.x);
      if (d < minDist) {
        minDist = d;
        nearest = pt;
      }
    }

    if (minDist > 26) {
      tooltip.classList.add("hidden");
      return;
    }

    const r = nearest.reading;
    tooltip.innerHTML = `
      <strong>${escapeHtml(formatTime(r.timestamp))} (${escapeHtml(r.status)})</strong><br/>
      Solar: ${r.solar} kW | Load: ${r.load} kW | Battery: ${r.battery}%<br/>
      ML Score: ${r.ml_score ?? "-"}
    `;
    tooltip.style.left = `${Math.min(rect.width - 190, Math.max(10, nearest.x + 10))}px`;
    tooltip.style.top = `${Math.max(10, nearest.y - 36)}px`;
    tooltip.classList.remove("hidden");
  });

  $("telemetry-chart").addEventListener("mouseleave", () => {
    $("chart-tooltip").classList.add("hidden");
  });

  window.addEventListener("resize", drawChart);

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
