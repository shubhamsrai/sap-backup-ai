/* SAP HANA Backup & Recovery — 4-Tab XSS-Safe Client Controller */
(() => {
  "use strict";

  /** Private in-memory state (kept strictly in closure memory, never persisted in web storage). */
  const state = {
    csrfToken: "",
    authenticated: false,
    defaultProjectId: "",
    defaultRegion: "US",
    projectBucketsByProject: {},
    projectSnapshotsByProject: {},
    projectSnapshotsByKey: {},
    lastSnapshotDiscovery: null,
    restoreSnapshotRequestToken: 0,
    restoreSnapshotManuallyPicked: false,
    restoreSnapshotAutoFilledFor: "",
    restoreDataDiskAutoFilled: false,
    showOtherProjectSnapshots: false,
    securityPosture: {},
    activeJobPollToken: 0,
    activeTab: "overview",
    sidebarCollapsed: false,
    mobileSidebarOpen: false,
    cfgSubtab: "saved", // "saved" | "wizard"
    cfgSubtabUserChosen: false,
    savedConfigs: [],
    savedFilter: {
      search: "",
      engine: "all",
      status: "all",
      project: "all",
      selectedKeys: new Set(),
    },
    editingKey: "", // "<project>::<engine>::<SID>" when updating an existing saved config
    wizardStep: 1,
    profiles: [],
    lastPlanRes: null,
    lastStatus: null,
    lastRcaScan: null,
    statusInFlight: false,
    rcaInFlight: false,
    autoRefresh: {
      statusSeconds: 60,
      statusRemaining: 60,
      rcaSeconds: 60,
      rcaRemaining: 60,
      tickerId: null,
    },
    notifications: [],
    desktopAlertsEnabled: false,
    alertStripDismissedKey: "",
    dismissedAlertKeys: new Set(),
    aiPilot: {
      selectedItem: null,
      messagesByKey: {},
      inFlight: false,
    },
    rcaWorkbench: {
      workspaceMode: "workbench", // "workbench" | "scenarios" | "analyzer"
      selectedKey: "",
      queueFilter: "all", // "all" | "active" | "backup" | "restore"
      activeSubtab: "diagnosis", // "diagnosis" | "evidence" | "chat" | "archive"
      highlightedCite: "",
      investigationsByKey: {},
      investigatingKey: "",
      fleetSynthesis: null,
      archives: [],
      archivesLoaded: false,
      scenarios: [],
      scenariosLoaded: false,
      scenarioFilter: "all",
    },
    restoreScope: "db_only",
    restoreExecutionMode: "automated",
    restoreBackupSource: "backint", // "backint" | "disk_snapshot"
    restoreWizardStep: 1,
    restoreViewMode: "setup", // "setup" | "workspace" | "archived_detail"
    lastRestorePlan: null,
    activeRestorePollToken: 0,
    restoreArchives: [],
    restoreArchivesExpanded: false,
    activeArchiveRecord: null,
    aiHub: {
      activeSubtab: "copilot",
      skills: [],
      skillCount: 8,
      toolCount: 20,
      autonomyTiers: [],
      governancePolicy: null,
      approvals: [],
      lastSlaAudit: null,
      lastCyberScan: null,
      lastDrDrillPlan: null,
      lastFinopsAudit: null,
      chatInFlight: false,
      rbacRoles: [],
      rbacBindings: [],
      rbacSync: null,
      aiFinops: null,
    },
    protection: {
      activeSubtab: "vault",
      templates: [],
      lastDrift: null,
      last32110: null,
      legalHolds: [],
      maintWindows: [],
      hooks: [],
      hookBlueprints: [],
    },
    actorRoles: [],
    actorRoleLabels: [],
    actorPermissions: new Set(),
    actorAllowedSids: ["*"],
    actorRbacSource: "",
    actorAuthzOrigin: "",
    modalAction: null,
  };

  /* ------------------------------------------------------------------ */
  /* Safe DOM Helpers (DOM API only, zero HTML string sinks)            */
  /* ------------------------------------------------------------------ */

  const $ = (id) => document.getElementById(id);

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs && typeof attrs === "object") {
      Object.entries(attrs).forEach(([key, val]) => {
        if (val === null || val === undefined || val === false) {
          return;
        }
        if (key.toLowerCase().startsWith("on") || key.toLowerCase() === "style") {
          return;
        }
        if (key === "className") {
          node.className = String(val);
        } else if (key === "text") {
          node.textContent = String(val);
        } else if (typeof val === "boolean") {
          if (val) {
            node.setAttribute(key, "");
          }
        } else {
          node.setAttribute(key, String(val));
        }
      });
    }
    if (Array.isArray(children)) {
      children.forEach((child) => {
        if (child === null || child === undefined || child === false) {
          return;
        }
        if (typeof child === "string" || typeof child === "number") {
          node.append(document.createTextNode(String(child)));
        } else {
          node.append(child);
        }
      });
    } else if (typeof children === "string" || typeof children === "number") {
      node.textContent = String(children);
    } else if (children instanceof Node) {
      node.append(children);
    }
    return node;
  }

  function maskEmail(raw) {
    const str = String(raw || "").trim();
    if (!str) {
      return "Not configured";
    }
    return str.replace(
      /([A-Za-z0-9._%+-]{1,2})[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g,
      "$1***@$2"
    );
  }

  function cleanBucket(val) {
    return String(val || "")
      .trim()
      .replace(/^gs:\/\//, "")
      .replace(/\/+$/, "");
  }

  function statusBadge(label, tone) {
    const map = {
      ok: "badge badge-ok",
      warn: "badge badge-warn",
      err: "badge badge-err",
      info: "badge badge-info",
      neutral: "badge badge-neutral",
    };
    return el("span", { className: map[tone] || map.neutral, text: label });
  }

  function classifyTone(val) {
    const s = String(val || "").toLowerCase();
    if (
      s.includes("success") ||
      s.includes("active") ||
      s.includes("healthy") ||
      s.includes("functional") ||
      s.includes("granted") ||
      s.includes("applied") ||
      s.includes("created") ||
      s.includes("already_exists") ||
      s === "ok" ||
      s === "enabled"
    ) {
      return "ok";
    }
    if (
      s.includes("fail") ||
      s.includes("error") ||
      s.includes("block") ||
      s.includes("critical") ||
      s.includes("split") ||
      s.includes("denied")
    ) {
      return "err";
    }
    if (
      s.includes("warn") ||
      s.includes("preview") ||
      s.includes("dry_run") ||
      s.includes("draft") ||
      s.includes("high") ||
      s.includes("inactive") ||
      s.includes("no_backup") ||
      s.includes("approval")
    ) {
      return "warn";
    }
    return "info";
  }

  function showToast(message, tone) {
    const banner = $("toast-banner");
    const msgEl = $("toast-message");
    if (!banner || !msgEl) {
      return;
    }
    banner.className =
      "toast " +
      (tone === "err" ? "toast-err" : tone === "warn" ? "toast-warn" : "toast-ok");
    msgEl.textContent = String(message || "");
    banner.classList.remove("hidden");
  }

  function hideToast() {
    const banner = $("toast-banner");
    if (banner) {
      banner.classList.add("hidden");
    }
  }

  function setBusy(btn, busy, busyLabel) {
    if (!btn) {
      return;
    }
    if (busy) {
      btn.dataset.origLabel = btn.textContent;
      btn.disabled = true;
      btn.textContent = busyLabel || "Working...";
    } else {
      btn.disabled = false;
      if (btn.dataset.origLabel) {
        btn.textContent = btn.dataset.origLabel;
      }
    }
  }

  /* ------------------------------------------------------------------ */
  /* Authenticated & CSRF-Protected Fetch Wrapper (with GET Coalescing) */
  /* ------------------------------------------------------------------ */

  const _inFlightGets = new Map();

  async function apiRequest(path, options) {
    const method = (options && options.method) || "GET";
    if (method === "GET" && _inFlightGets.has(path)) {
      return _inFlightGets.get(path);
    }

    const execFetch = async () => {
      const headers = { Accept: "application/json" };
      let body;

      if (method !== "GET") {
        headers["Content-Type"] = "application/json";
        if (state.csrfToken && path !== "/api/auth/login") {
          headers["X-CSRF-Token"] = state.csrfToken;
        }
        body = JSON.stringify((options && options.body) || {});
      }

      const res = await fetch(path, {
        method,
        headers,
        body,
        credentials: "same-origin",
        keepalive: Boolean(options && options.keepalive),
      });

      let data = {};
      try {
        data = await res.json();
      } catch (_err) {
        data = { status: "error", error: `HTTP ${res.status}` };
      }

      if (res.status === 401) {
        setAuthUI(false);
        throw new Error(data.detail || "Session expired. Please start a fresh session.");
      }
      if (
        res.status === 403 &&
        method !== "GET" &&
        !(options && options._csrfRetried) &&
        String(data.detail || data.error || "").toLowerCase().includes("csrf")
      ) {
        // Multi-tab session or Cloud Run revision rollover rotated the CSRF token; sync once and retry.
        try {
          const sessRes = await fetch("/api/auth/session", {
            method: "GET",
            headers: { Accept: "application/json" },
            credentials: "same-origin",
          });
          if (sessRes.ok) {
            const sessData = await sessRes.json();
            if (sessData && sessData.csrf_token) {
              state.csrfToken = sessData.csrf_token;
              return await apiRequest(path, {
                ...(options || {}),
                _csrfRetried: true,
              });
            }
          }
        } catch (_retryErr) {
          // Fall through to original error
        }
      }
      if (!res.ok) {
        const detail =
          typeof data.detail === "string"
            ? data.detail
            : Array.isArray(data.detail)
            ? data.detail.map((d) => `${(d.loc || []).join(".")}: ${d.msg}`).join("; ")
            : data.error || `Request failed (HTTP ${res.status})`;
        throw new Error(detail);
      }
      return data;
    };

    if (method === "GET") {
      const p = execFetch().finally(() => _inFlightGets.delete(path));
      _inFlightGets.set(path, p);
      return p;
    }
    return execFetch();
  }

  /* ------------------------------------------------------------------ */
  /* Session & Mode Management                                          */
  /* ------------------------------------------------------------------ */

  function setAuthUI(authenticated, expiresUtc, userMasked) {
    state.authenticated = Boolean(authenticated);
    $("auth-gate").classList.toggle("hidden", state.authenticated);
    $("app-main").classList.toggle("hidden", !state.authenticated);
    $("session-dot").className = state.authenticated
      ? "status-dot dot-ok"
      : "status-dot dot-err";
    const userTag = String(userMasked || "").trim();
    const expTag = expiresUtc ? `${expiresUtc.slice(11, 16)} UTC` : "";
    $("session-label").textContent = state.authenticated
      ? userTag
        ? expTag
          ? `${userTag} · ${expTag}`
          : userTag
        : expTag
        ? `Session (${expTag})`
        : "Authenticated"
      : "Signed out";
    $("btn-auth-toggle").textContent = state.authenticated ? "Sign out" : "Sign in";
    if (state.authenticated) {
      startAutoRefreshTicker();
    } else {
      stopAutoRefreshTicker();
      closeAuditDrawer();
    }
  }

  function formatIntervalLabel(seconds) {
    if (!seconds || seconds <= 0) {
      return "Off";
    }
    if (seconds >= 60 && seconds % 60 === 0) {
      return `Every ${seconds / 60}m`;
    }
    return `Every ${seconds}s`;
  }

  function updateAutoRefreshLabels() {
    const ar = state.autoRefresh;
    const stMeta = $("st-auto-refresh-meta");
    if (stMeta) {
      if (ar.statusSeconds <= 0) {
        stMeta.textContent = "Auto-refresh: Off";
        stMeta.className = "autorefresh-pill";
      } else if (state.statusInFlight) {
        stMeta.textContent = "Auto-refresh: Refreshing live backup status...";
        stMeta.className = "autorefresh-pill is-live";
      } else if (state.activeTab === "status") {
        stMeta.textContent = `Auto-refresh: ${formatIntervalLabel(ar.statusSeconds)} · Next refresh in ${ar.statusRemaining}s`;
        stMeta.className = "autorefresh-pill is-live";
      } else {
        stMeta.textContent = `Auto-refresh: ${formatIntervalLabel(ar.statusSeconds)} (paused while on another tab)`;
        stMeta.className = "autorefresh-pill";
      }
    }

    const rcaMeta = $("rca-auto-refresh-meta");
    if (rcaMeta) {
      if (ar.rcaSeconds <= 0) {
        rcaMeta.textContent = "Auto-refresh: Off";
        rcaMeta.className = "autorefresh-pill";
      } else if (state.rcaInFlight) {
        rcaMeta.textContent = "Auto-refresh: Scanning HANA catalogs & logs...";
        rcaMeta.className = "autorefresh-pill is-live";
      } else if (state.activeTab === "rca") {
        rcaMeta.textContent = `Auto-refresh: ${formatIntervalLabel(ar.rcaSeconds)} · Next scan in ${ar.rcaRemaining}s`;
        rcaMeta.className = "autorefresh-pill is-live";
      } else {
        rcaMeta.textContent = `Auto-refresh: ${formatIntervalLabel(ar.rcaSeconds)} (paused while on another tab)`;
        rcaMeta.className = "autorefresh-pill";
      }
    }
  }

  function startAutoRefreshTicker() {
    if (state.autoRefresh.tickerId !== null) {
      return;
    }
    state.autoRefresh.tickerId = window.setInterval(() => {
      if (!state.authenticated || document.hidden) {
        return;
      }
      const modalOpen = !$("confirm-modal").classList.contains("hidden");
      if (modalOpen) {
        return;
      }
      const ar = state.autoRefresh;
      if (state.activeTab === "status" && ar.statusSeconds > 0 && !state.statusInFlight) {
        ar.statusRemaining -= 1;
        if (ar.statusRemaining <= 0) {
          ar.statusRemaining = ar.statusSeconds;
          refreshBackupStatus({ silent: true });
        }
      }
      if (state.activeTab === "rca" && ar.rcaSeconds > 0 && !state.rcaInFlight) {
        ar.rcaRemaining -= 1;
        if (ar.rcaRemaining <= 0) {
          ar.rcaRemaining = ar.rcaSeconds;
          scanFailedBackupsRca({ silent: true });
        }
      }
      updateAutoRefreshLabels();
    }, 1000);
    updateAutoRefreshLabels();
  }

  function stopAutoRefreshTicker() {
    if (state.autoRefresh.tickerId !== null) {
      window.clearInterval(state.autoRefresh.tickerId);
      state.autoRefresh.tickerId = null;
    }
    updateAutoRefreshLabels();
  }

  function setStatusAutoRefresh(seconds) {
    const val = Math.max(0, Number(seconds) || 0);
    state.autoRefresh.statusSeconds = val;
    state.autoRefresh.statusRemaining = val;
    updateAutoRefreshLabels();
  }

  function setRcaAutoRefresh(seconds) {
    const val = Math.max(0, Number(seconds) || 0);
    state.autoRefresh.rcaSeconds = val;
    state.autoRefresh.rcaRemaining = val;
    updateAutoRefreshLabels();
  }

  /* ------------------------------------------------------------------ */
  /* Backup Failure Notification Center & Alert Strip                   */
  /* ------------------------------------------------------------------ */

  function formatElapsedMs(ms) {
    if (typeof ms !== "number" || ms <= 0) {
      return "";
    }
    return ms >= 1000 ? `${(ms / 1000).toFixed(1)}s` : `${ms}ms`;
  }

  function normalizeAlertTimestamp(raw) {
    return String(raw || "")
      .trim()
      .replace(/^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})/, "$1 $2")
      .replace(/\s+UTC$/i, "")
      .replace(/Z$/i, "")
      .replace(/\.\d+$/, "");
  }

  async function persistDismissedAlerts(keys) {
    const clean = (keys || []).map((k) => String(k || "").trim()).filter(Boolean);
    if (!clean.length) {
      return;
    }
    clean.forEach((k) => state.dismissedAlertKeys.add(k));
    try {
      await apiRequest("/api/alerts/dismiss", {
        method: "POST",
        body: { keys: clean },
        keepalive: true,
      });
    } catch (_err) {
      // Keep in-memory dismissal active even if network blips
    }
  }

  function pushNotification(entry) {
    const key = String(entry.dedupeKey || "");
    if (key && state.dismissedAlertKeys.has(key)) {
      return false;
    }
    const existing = key
      ? state.notifications.find((n) => n.dedupeKey === key)
      : null;
    if (existing) {
      // Upgrade an existing alert in-place when enriched RCA details or active state arrive
      let changed = false;
      if (entry.failedItem && !existing.failedItem) {
        existing.failedItem = entry.failedItem;
        changed = true;
      }
      if (entry.severity && entry.severity !== existing.severity) {
        existing.severity = String(entry.severity).toUpperCase();
        changed = true;
      }
      if (entry.title && entry.title !== existing.title) {
        existing.title = String(entry.title);
        changed = true;
      }
      if (entry.message && entry.message !== existing.message) {
        existing.message = String(entry.message);
        changed = true;
      }
      if (
        typeof entry.isActive === "boolean" &&
        entry.isActive !== existing.isActive
      ) {
        existing.isActive = entry.isActive;
        changed = true;
      }
      if (changed) {
        renderNotifications();
        renderFailureAlertStrip();
      }
      return false;
    }
    const item = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      dedupeKey: key,
      severity: String(entry.severity || "HIGH").toUpperCase(),
      isActive: Boolean(entry.isActive),
      alertBanner: entry.alertBanner !== false,
      dismissed: false,
      title: String(entry.title || "Backup Alert"),
      message: String(entry.message || ""),
      sid: String(entry.sid || ""),
      database: String(entry.database || ""),
      timestampUtc: new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC",
      read: false,
      failedItem: entry.failedItem || null,
    };
    state.notifications.unshift(item);
    if (state.notifications.length > 30) {
      state.notifications.length = 30;
    }
    renderNotifications();
    renderFailureAlertStrip();

    if (
      state.desktopAlertsEnabled &&
      typeof window.Notification === "function" &&
      window.Notification.permission === "granted" &&
      (item.alertBanner || entry.desktopNotify === true)
    ) {
      try {
        new window.Notification(item.title, { body: item.message.slice(0, 160) });
      } catch (_err) {
        // Ignore browser notification restrictions
      }
    }
    return true;
  }

  function renderNotifications() {
    const unread = state.notifications.filter((n) => !n.read && !n.dismissed).length;
    const badge = $("notif-unread-badge");
    if (badge) {
      badge.textContent = String(unread);
      badge.classList.toggle("hidden", unread === 0);
    }
    const toggleBtn = $("btn-notif-toggle");
    if (toggleBtn) {
      toggleBtn.classList.toggle("has-alerts", unread > 0);
    }
    syncRcaTabBadgeFromState();
    renderExecutiveOverview();

    const list = $("notif-list");
    if (!list) {
      return;
    }
    list.replaceChildren();
    if (!state.notifications.length) {
      list.append(
        el("p", {
          className: "muted-text notif-empty",
          text: "No backup failure alerts yet.",
        })
      );
      return;
    }

    state.notifications.forEach((n) => {
      const openRcaBtn = el("button", {
        type: "button",
        className: "btn btn-secondary btn-sm",
        text: "Inspect RCA",
      });
      openRcaBtn.addEventListener("click", () => {
        n.read = true;
        n.dismissed = true;
        if (n.dedupeKey) {
          persistDismissedAlerts([n.dedupeKey]);
        }
        renderNotifications();
        renderFailureAlertStrip();
        closeNotifPanel();
        if (n.sid) {
          $("rca-sid-filter").value = n.sid;
        }
        switchTab("rca");
        if (n.failedItem) {
          selectAiPilotItem(n.failedItem, false);
        } else if (!state.rcaInFlight) {
          scanFailedBackupsRca({ silent: true });
        }
      });

      const askAiBtn = n.failedItem
        ? (() => {
            const b = el("button", {
              type: "button",
              className: "btn btn-primary btn-sm",
              text: "Ask Gemini AI Pilot",
            });
            b.addEventListener("click", () => {
              n.read = true;
              n.dismissed = true;
              if (n.dedupeKey) {
                persistDismissedAlerts([n.dedupeKey]);
              }
              renderNotifications();
              renderFailureAlertStrip();
              closeNotifPanel();
              switchTab("rca");
              selectAiPilotItem(n.failedItem, true);
            });
            return b;
          })()
        : null;

      const markBtn = !n.read
        ? (() => {
            const b = el("button", {
              type: "button",
              className: "link-btn",
              text: "Mark read",
            });
            b.addEventListener("click", () => {
              n.read = true;
              n.dismissed = true;
              if (n.dedupeKey) {
                persistDismissedAlerts([n.dedupeKey]);
              }
              renderNotifications();
              renderFailureAlertStrip();
            });
            return b;
          })()
        : null;

      list.append(
        el(
          "div",
          { className: n.read ? "notif-item" : "notif-item is-unread" },
          [
            el("div", { className: "notif-item-top" }, [
              el("strong", { text: n.title }),
              statusBadge(n.severity, classifyTone(n.severity)),
            ]),
            el("div", { className: "notif-item-body", text: n.message }),
            el("div", { className: "cell-sub mono", text: n.timestampUtc }),
            el("div", { className: "notif-item-actions" }, [
              openRcaBtn,
              askAiBtn,
              markBtn,
            ]),
          ]
        )
      );
    });
  }

  function getUnreadBannerAlerts() {
    const items = state.notifications.filter(
      (n) =>
        !n.read &&
        !n.dismissed &&
        n.alertBanner !== false &&
        !(n.dedupeKey && state.dismissedAlertKeys.has(n.dedupeKey))
    );
    items.sort((a, b) => Number(Boolean(b.isActive)) - Number(Boolean(a.isActive)));
    return items;
  }

  function renderFailureAlertStrip() {
    const strip = $("failure-alert-strip");
    const textEl = $("failure-alert-text");
    const badgeEl = $("failure-alert-badge");
    if (!strip || !textEl) {
      return;
    }
    const activeAlerts = getUnreadBannerAlerts();
    if (!activeAlerts.length) {
      strip.classList.add("hidden");
      return;
    }
    const topKey = activeAlerts.map((a) => a.dedupeKey || a.id).join("|");
    if (state.alertStripDismissedKey === topKey) {
      strip.classList.add("hidden");
      return;
    }
    const hasUrgentActive = activeAlerts.some((a) => a.isActive);
    strip.classList.toggle("is-warn", !hasUrgentActive);
    if (badgeEl) {
      badgeEl.textContent = hasUrgentActive
        ? "BACKUP FAILURE ALERT"
        : "RECENT BACKUP FAILURE (30d)";
      badgeEl.className = hasUrgentActive ? "badge badge-err" : "badge badge-warn";
    }
    const top = activeAlerts[0];
    textEl.textContent =
      activeAlerts.length === 1
        ? `${top.title}: ${top.message}`
        : `${activeAlerts.length} backup failure alerts — Latest: ${top.title} (${top.message})`;
    strip.classList.remove("hidden");
  }

  function toggleNotifPanel() {
    const panel = $("notif-panel");
    const btn = $("btn-notif-toggle");
    if (!panel || !btn) {
      return;
    }
    const isHidden = panel.classList.toggle("hidden");
    btn.setAttribute("aria-expanded", isHidden ? "false" : "true");
  }

  function closeNotifPanel() {
    const panel = $("notif-panel");
    const btn = $("btn-notif-toggle");
    if (panel) {
      panel.classList.add("hidden");
    }
    if (btn) {
      btn.setAttribute("aria-expanded", "false");
    }
  }

  async function toggleDesktopAlerts() {
    const btn = $("btn-notif-desktop");
    if (state.desktopAlertsEnabled) {
      state.desktopAlertsEnabled = false;
      if (btn) {
        btn.textContent = "Desktop Alerts: Off";
      }
      return;
    }
    if (typeof window.Notification !== "function") {
      showToast("Browser desktop notifications are not supported in this browser.", "warn");
      return;
    }
    try {
      const perm =
        window.Notification.permission === "granted"
          ? "granted"
          : await window.Notification.requestPermission();
      state.desktopAlertsEnabled = perm === "granted";
      if (btn) {
        btn.textContent = state.desktopAlertsEnabled
          ? "Desktop Alerts: On"
          : "Desktop Alerts: Blocked";
      }
      showToast(
        state.desktopAlertsEnabled
          ? "Browser desktop backup failure alerts enabled."
          : "Desktop notification permission was not granted.",
        state.desktopAlertsEnabled ? "ok" : "warn"
      );
    } catch (_err) {
      showToast("Unable to enable desktop notifications.", "warn");
    }
  }

  function syncNotificationsFromBackupStatus(data) {
    const dbs = data.databases || [];
    let newAlertCount = 0;
    let newActiveCount = 0;
    const failedSids = new Set();
    const activeFailedSids = new Set();

    dbs.forEach((row) => {
      const fullState = String(row.last_full_state || "").toLowerCase();
      const logState = String(row.last_log_state || "").toLowerCase();
      const fullFailTs = String(row.last_full_failed_utc || "").trim();
      const logFailTs = String(row.last_log_failed_utc || "").trim();

      const fullIsActive = Boolean(
        row.full_backup_actively_failing ||
          fullState.includes("fail") ||
          fullState.includes("error") ||
          fullState.includes("cancel")
      );
      const logIsActive = Boolean(
        row.log_backup_actively_failing ||
          logState.includes("fail") ||
          logState.includes("error") ||
          logState.includes("cancel")
      );

      if (fullIsActive || fullFailTs) {
        const tsLabel =
          normalizeAlertTimestamp(fullFailTs || row.last_full_start_utc) || "recent run";
        const fullKey = `backup_fail:${row.sid}:${row.database}:${tsLabel}`;
        if (!state.dismissedAlertKeys.has(fullKey)) {
          failedSids.add(row.sid);
          if (fullIsActive) {
            activeFailedSids.add(row.sid);
          }
        }
        const failState = row.last_full_failed_state || "failed";
        const added = pushNotification({
          dedupeKey: fullKey,
          severity: fullIsActive ? "CRITICAL" : "MEDIUM",
          isActive: fullIsActive,
          alertBanner: true,
          title: fullIsActive
            ? `Full Backup Failed — ${row.sid} / ${row.database}`
            : `Recent Full Backup Failure (30d) — ${row.sid} / ${row.database}`,
          message: fullIsActive
            ? `Latest full backup (${row.last_full_failed_type || row.last_full_type || "data"}) ${failState} at ${tsLabel} UTC on ${row.primary_node || "primary"}.`
            : `Full backup (${row.last_full_failed_type || "data"}) ${failState} at ${tsLabel} UTC on ${row.primary_node || "primary"} (later recovered at ${row.last_full_start_utc || "—"} UTC).`,
          sid: row.sid,
          database: row.database,
        });
        if (added) {
          newAlertCount += 1;
          if (fullIsActive) {
            newActiveCount += 1;
          }
        }
      }
      if (logIsActive || logFailTs) {
        const tsLabel =
          normalizeAlertTimestamp(logFailTs || row.last_log_time_utc) || "recent run";
        const logKey = `backup_fail:${row.sid}:${row.database}:${tsLabel}`;
        if (!state.dismissedAlertKeys.has(logKey)) {
          failedSids.add(row.sid);
          if (logIsActive) {
            activeFailedSids.add(row.sid);
          }
        }
        const failState = row.last_log_failed_state || "failed";
        const added = pushNotification({
          dedupeKey: logKey,
          severity: logIsActive ? "HIGH" : "MEDIUM",
          isActive: logIsActive,
          alertBanner: true,
          title: logIsActive
            ? `Log Backup Failed — ${row.sid} / ${row.database}`
            : `Recent Log Backup Failure (30d) — ${row.sid} / ${row.database}`,
          message: logIsActive
            ? `Latest log backup ${failState} at ${tsLabel} UTC on ${row.primary_node || "primary"}.`
            : `Log backup ${failState} at ${tsLabel} UTC on ${row.primary_node || "primary"} (later recovered at ${row.last_log_time_utc || "—"} UTC).`,
          sid: row.sid,
          database: row.database,
        });
        if (added) {
          newAlertCount += 1;
          if (logIsActive) {
            newActiveCount += 1;
          }
        }
      }
      if (row.cluster_health === "SPLIT_BRAIN" || row.cluster_health === "UNKNOWN") {
        const clKey = `cluster_unhealthy:${row.sid}:${row.cluster_health}`;
        if (!state.dismissedAlertKeys.has(clKey)) {
          failedSids.add(row.sid);
          activeFailedSids.add(row.sid);
        }
        const added = pushNotification({
          dedupeKey: clKey,
          severity: "CRITICAL",
          isActive: true,
          alertBanner: true,
          title: `HA Cluster ${row.cluster_health} — ${row.sid}`,
          message: `HSR primary state for ${row.sid} is ${row.cluster_health}; backups are blocked until resolved.`,
          sid: row.sid,
          database: row.database,
        });
        if (added) {
          newAlertCount += 1;
          newActiveCount += 1;
        }
      }
    });
    if (data.failover_detected) {
      const sids = (data.discovered_sids || [])
        .map((s) => `${s.sid}->${s.primary_node}`)
        .join(", ");
      pushNotification({
        dedupeKey: `failover:${sids}:${data.checked_at_utc || ""}`,
        severity: "MEDIUM",
        isActive: false,
        alertBanner: false,
        title: "HA Failover Detected",
        message: `Primary node switch detected automatically via live HSR check (${sids}).`,
        sid: (data.discovered_sids && data.discovered_sids[0] && data.discovered_sids[0].sid) || "",
      });
    }
    syncRcaTabBadgeFromState();
    if (newActiveCount > 0) {
      showToast(
        `Backup Failure Alert: ${newActiveCount} active failure(s) detected — click Inspect RCA & AI Pilot.`,
        "err"
      );
    }
  }

  function syncNotificationsFromRcaScan(data) {
    let newAlertCount = 0;
    let newActiveCount = 0;
    (data.failed_backups || []).forEach((item) => {
      const rca = item.rca || {};
      const isActive = Boolean(item.is_latest_failed);
      const sev = String(rca.severity || (isActive ? "HIGH" : "MEDIUM")).toUpperCase();
      const tsKey =
        normalizeAlertTimestamp(item.start_time_utc || item.backup_id) || "recent";
      const added = pushNotification({
        dedupeKey: `backup_fail:${item.sid}:${item.database}:${tsKey}`,
        severity: sev,
        isActive,
        alertBanner: true,
        title: isActive
          ? `Active Failure — ${item.sid} / ${item.database} (${rca.root_cause_category || "FAILED"})`
          : `Recent Failure (30d) — ${item.sid} / ${item.database} (${rca.root_cause_category || "FAILED"})`,
        message:
          rca.summary ||
          item.catalog_message ||
          "Backup failed — open Failure RCA for HANA logs and Gemini AI Pilot.",
        sid: item.sid,
        database: item.database,
        failedItem: item,
      });
      if (added) {
        newAlertCount += 1;
        if (isActive) {
          newActiveCount += 1;
        }
      }
    });
    if (newActiveCount > 0) {
      showToast(
        `Backup Failure Alert: ${newActiveCount} active failure(s) found during RCA scan.`,
        "err"
      );
    }
  }

  function renderSecurityPosture(info) {
    const pill = $("security-posture-pill");
    if (!pill || !info) {
      return;
    }
    const posture = info.posture || {};
    state.securityPosture = posture;
    const railCard = $("rail-posture-card");
    const railTitle = $("rail-posture-title");
    const railSub = $("rail-posture-sub");
    if (posture.iap_ssh_blocked && posture.hdbuserstore_blocked) {
      const modeTag = posture.inbound_db_ports_blocked
        ? "Zero-SSH · Zero-Inbound"
        : "Zero-SSH · Secret Mgr";
      pill.textContent = `${modeTag} · ${String(info.role || "viewer").toUpperCase()}`;
      pill.className = "badge badge-ok";
      if (railCard) {
        railCard.classList.remove("is-local");
      }
      if (railTitle) {
        railTitle.textContent = "Zero-SSH Enforced";
      }
      if (railSub) {
        railSub.textContent = posture.inbound_db_ports_blocked
          ? "Zero-Inbound · Private Pub/Sub"
          : "Private Pub/Sub · IAP";
      }
    } else {
      pill.textContent = "Local Dev · Loopback";
      pill.className = "badge badge-info";
      if (railCard) {
        railCard.classList.add("is-local");
      }
      if (railTitle) {
        railTitle.textContent = "Local Dev Mode";
      }
      if (railSub) {
        railSub.textContent = "Loopback Operations";
      }
    }
    renderExecutiveOverview();
  }

  function applyActorRbacFromSession(info) {
    if (!info || typeof info !== "object") {
      return;
    }
    state.actorRoles = Array.isArray(info.roles) ? info.roles : [];
    state.actorRoleLabels = Array.isArray(info.role_labels)
      ? info.role_labels
      : state.actorRoles;
    state.actorPermissions = new Set(
      Array.isArray(info.permissions) ? info.permissions : []
    );
    state.actorAllowedSids = Array.isArray(info.allowed_sids)
      ? info.allowed_sids
      : ["*"];
    if (info.rbac_source) {
      state.actorRbacSource = String(info.rbac_source);
    }
    if (info.authz_origin) {
      state.actorAuthzOrigin = String(info.authz_origin);
    }
    applyRbacUiCapabilities();
  }

  function hasPermission(perm) {
    if (!state.actorPermissions || state.actorPermissions.size === 0) {
      return true;
    }
    return state.actorPermissions.has(perm);
  }

  function applyRbacUiCapabilities() {
    const rolePill = $("header-role-pill");
    if (rolePill) {
      const labels = state.actorRoleLabels || [];
      if (labels.length > 0) {
        const sidScope =
          state.actorAllowedSids &&
          state.actorAllowedSids.length &&
          !state.actorAllowedSids.includes("*")
            ? ` · SIDs: ${state.actorAllowedSids.join(",")}`
            : "";
        const iamPrefix =
          state.actorRbacSource === "gcp_iam" ||
          state.actorRbacSource === "gcp_iam_strict" ||
          state.actorAuthzOrigin === "gcp_iam"
            ? "GCP IAM · "
            : "";
        rolePill.textContent = `${iamPrefix}${labels.join(" + ")}${sidScope}`;
        rolePill.className = "badge badge-info";
        rolePill.setAttribute(
          "title",
          `RBAC Source: ${state.actorRbacSource || "local"} · Origin: ${state.actorAuthzOrigin || "default"} · Roles: ${state.actorRoles.join(", ")}`
        );
        rolePill.classList.remove("hidden");
      } else {
        rolePill.classList.add("hidden");
      }
    }

    const gatedButtons = [
      ["btn-validate-restore", "restore.validate", "recovery_operator"],
      ["btn-save-config", "config.save", "backup_architect"],
      ["btn-save-and-add-another", "config.save", "backup_architect"],
      ["btn-validate-plan", "config.plan", "backup_architect"],
      ["btn-saved-add-db", "config.save", "backup_architect"],
      ["btn-new-config", "config.save", "backup_architect"],
      ["btn-ov-add-db", "config.save", "backup_architect"],
      ["btn-save-governance", "governance.write", "security_governance_admin"],
      ["btn-save-ai-finops-policy", "governance.write", "security_governance_admin"],
      ["btn-prot-place-hold", "governance.write", "security_governance_admin"],
      ["btn-prot-create-maint", "config.save", "backup_architect"],
      ["btn-prot-save-hook", "config.save", "backup_architect"],
      ["btn-rbac-save-binding", "rbac.manage", "security_governance_admin"],
      ["btn-gov-create-approval", "restore.approval.request", "recovery_operator"],
      ["btn-run-dr-drill-plan", "dr_drill.plan", "backup_operator / recovery_operator"],
    ];
    gatedButtons.forEach(([id, perm, roleName]) => {
      const btn = $(id);
      if (!btn) {
        return;
      }
      const allowed = hasPermission(perm);
      btn.disabled = !allowed;
      btn.classList.toggle("rbac-locked-btn", !allowed);
      if (!allowed) {
        btn.setAttribute(
          "title",
          `Access restricted: requires '${roleName}' role (${perm})`
        );
      } else {
        btn.removeAttribute("title");
      }
    });
  }

  function applyRuntimeDefaults(info) {
    if (!info || typeof info !== "object") {
      return;
    }
    const defProj = String(info.default_project_id || "").trim();
    const defReg = String(info.default_region || "").trim();
    if (defProj) {
      state.defaultProjectId = defProj;
      ["cfg-project", "st-project", "res-src-project", "res-tgt-project", "rca-project"].forEach(
        (id) => {
          const inp = $(id);
          if (inp && !inp.value.trim()) {
            inp.value = defProj;
          }
        }
      );
    }
    if (defReg) {
      state.defaultRegion = defReg;
      const locInp = $("cfg-bucket-loc");
      if (locInp && !locInp.value.trim()) {
        locInp.value = defReg;
      }
    }
    updateEnterpriseHeader(state.activeTab);
  }

  async function bootstrapSession() {
    try {
      const info = await apiRequest("/api/auth/session", { method: "GET" });
      state.csrfToken = info.csrf_token || "";
      if (Array.isArray(info.dismissed_alert_keys)) {
        state.dismissedAlertKeys = new Set(info.dismissed_alert_keys);
      }
      applyRuntimeDefaults(info);
      applyActorRbacFromSession(info);
      renderSecurityPosture(info);
      setAuthUI(Boolean(info.authenticated), info.expires_at_utc, info.user_masked);
      if (state.authenticated) {
        startOwnerApprovalBannerPoll();
        // Immediately hydrate the active visible tab in parallel with saved configs so
        // refreshing directly onto any tab (?tab=aihub&sub=governance, ?tab=restore, etc.)
        // loads its saved configuration right away without waiting for unrelated tabs!
        const activeTab = state.activeTab || "overview";
        const bootTasks = [loadSavedConfigs(), loadProfiles()];
        if (activeTab === "aihub") {
          bootTasks.push(loadEnterpriseGovernance());
          bootTasks.push(loadSidOwners());
          if (state.aiHub && state.aiHub.activeSubtab === "rbac") {
            bootTasks.push(loadEnterpriseRbac());
          }
          if (state.aiHub && state.aiHub.activeSubtab === "copilot") {
            bootTasks.push(loadEnterpriseAiFinops());
          }
        } else if (activeTab === "protection") {
          setProtectionSubtab((state.protection && state.protection.activeSubtab) || "vault");
        } else if (activeTab === "restore") {
          bootTasks.push(loadSidOwners());
          bootTasks.push(loadCustomHooks({ forceSync: false }));
          bootTasks.push(loadRestoreArchives({ silent: true }));
        } else if (activeTab === "rca") {
          bootTasks.push(loadRcaArchives({ silent: true }));
        } else if (activeTab === "overview") {
          bootTasks.push(loadRestoreArchives({ silent: true }));
        }

        await Promise.allSettled(bootTasks);
        if (!$("st-project").value.trim() && state.savedConfigs.length > 0) {
          $("st-project").value = state.savedConfigs[0].gcp_project_id || "";
        }
        renderExecutiveOverview();
        if (
          (activeTab === "overview" || activeTab === "status" || activeTab === "restore") &&
          $("st-project").value.trim() &&
          !state.statusInFlight
        ) {
          refreshBackupStatus({ silent: true });
        }
      }
    } catch (_err) {
      setAuthUI(false);
    }
  }

  async function signIn() {
    try {
      const info = await apiRequest("/api/auth/login", { method: "POST", body: {} });
      state.csrfToken = info.csrf_token || "";
      if (Array.isArray(info.dismissed_alert_keys)) {
        state.dismissedAlertKeys = new Set(info.dismissed_alert_keys);
      }
      applyRuntimeDefaults(info);
      applyActorRbacFromSession(info);
      setAuthUI(Boolean(info.authenticated), info.expires_at_utc, info.user_masked);
      await Promise.all([loadSavedConfigs(), loadProfiles()]);
      showToast("Started a fresh authenticated session.", "ok");
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function signOut() {
    try {
      await apiRequest("/api/auth/logout", { method: "POST", body: {} });
    } catch (_err) {
      // ignore
    }
    state.csrfToken = "";
    setAuthUI(false);
  }

  const ENTERPRISE_SECTION_META = {
    overview: {
      title: "Executive Fleet Overview",
      subtitle:
        "Enterprise backup SLA, multi-engine telemetry, and recovery readiness on Google Cloud",
    },
    aihub: {
      title: "AI & Governance",
      subtitle:
        "SAP Backup AI, Backup Guardrails & Approvals, and GCP IAM Access Control",
    },
    configure: {
      title: "Database Backup Policies",
      subtitle:
        "Multi-database fleet inventory and 4-step backup policy configuration wizard",
    },
    status: {
      title: "Backup Status & Telemetry",
      subtitle:
        "Real-time SYSTEMDB & tenant backup status, schedules, and on-demand ad-hoc backups",
    },
    restore: {
      title: "Restore & Point-in-Time Recovery",
      subtitle:
        "4-step guided recovery wizard with auto-identified SID snapshots and HA-safe orchestration",
    },
    rca: {
      title: "AI Failure RCA Workbench",
      subtitle:
        "Autonomous backup & restore failure diagnostics, causal timelines, and Zero-SSH fix actions",
    },
    protection: {
      title: "3-2-1-1-0, Compliance & Hooks",
      subtitle:
        "100% deterministic SLA policy templates, fleet drift detection, 3-2-1-1-0 vault scoring, legal holds, maintenance windows & signed SOC2/ISO audit packs",
    },
  };

  function updateEnterpriseHeader(tabName) {
    const meta =
      ENTERPRISE_SECTION_META[tabName] || ENTERPRISE_SECTION_META.overview;
    if ($("breadcrumb-section")) {
      $("breadcrumb-section").textContent = meta.title;
    }
    if ($("breadcrumb-subtitle")) {
      $("breadcrumb-subtitle").textContent = meta.subtitle;
    }
    const activeProj = String(
      ($("st-project") && $("st-project").value.trim()) ||
        (state.savedConfigs &&
          state.savedConfigs[0] &&
          state.savedConfigs[0].gcp_project_id) ||
        state.defaultProjectId ||
        ""
    ).trim();
    const projPill = $("header-project-pill");
    const projName = $("header-project-name");
    if (projPill && projName) {
      projName.textContent = activeProj;
      projPill.classList.toggle("hidden", !activeProj);
    }
  }

  function toggleSidebarCollapsed() {
    state.sidebarCollapsed = !state.sidebarCollapsed;
    const shell = $("enterprise-shell");
    const btn = $("btn-sidebar-collapse");
    if (shell) {
      shell.classList.toggle("is-collapsed", state.sidebarCollapsed);
    }
    if (btn) {
      btn.setAttribute("aria-expanded", state.sidebarCollapsed ? "false" : "true");
      btn.setAttribute(
        "title",
        state.sidebarCollapsed ? "Expand navigation rail" : "Collapse navigation rail"
      );
    }
  }

  function setMobileSidebarOpen(isOpen) {
    state.mobileSidebarOpen = Boolean(isOpen);
    const rail = $("enterprise-sidebar");
    const backdrop = $("sidebar-backdrop");
    const btn = $("btn-mobile-nav");
    if (rail) {
      rail.classList.toggle("is-mobile-open", state.mobileSidebarOpen);
    }
    if (backdrop) {
      backdrop.classList.toggle("hidden", !state.mobileSidebarOpen);
    }
    if (btn) {
      btn.setAttribute("aria-expanded", state.mobileSidebarOpen ? "true" : "false");
    }
  }

  function updateSidebarCounters() {
    const cfgPill = $("rail-configs-count");
    if (cfgPill) {
      const n = (state.savedConfigs || []).length;
      cfgPill.textContent = String(n);
      cfgPill.classList.toggle("hidden", n === 0);
    }
    const dbPill = $("rail-dbs-count");
    if (dbPill) {
      const dbs = (state.lastStatus && state.lastStatus.databases) || [];
      dbPill.textContent = String(dbs.length);
      dbPill.classList.toggle("hidden", dbs.length === 0);
    }
  }

  function renderExecutiveOverview() {
    updateSidebarCounters();
    updateEnterpriseHeader(state.activeTab);
    if (!$("panel-overview")) {
      return;
    }

    const configs = state.savedConfigs || [];
    const statusData = state.lastStatus || null;
    const dbs = (statusData && Array.isArray(statusData.databases) && statusData.databases) || [];
    const discoveredSids =
      (statusData && Array.isArray(statusData.discovered_sids) && statusData.discovered_sids) || [];
    const archives = state.restoreArchives || [];
    const unreadAlerts = (state.notifications || []).filter(
      (n) => !n.dismissed && n.activeFailure
    );

    // 1. Compute Fleet Protection SLA Health Ring
    let healthyCount = 0;
    let warnCount = 0;
    let failCount = 0;
    if (dbs.length > 0) {
      dbs.forEach((d) => {
        const fullState = String(d.last_full_state || "").toLowerCase();
        const logState = String(d.last_log_state || "").toLowerCase();
        const isFailing = fullState === "failed" || logState === "failed";
        const hasVerified = Boolean(
          d.last_full_end_utc || d.last_full_start_utc || d.last_log_time_utc
        );
        if (isFailing) {
          failCount += 1;
        } else if (hasVerified) {
          healthyCount += 1;
        } else {
          warnCount += 1;
        }
      });
    } else if (configs.length > 0) {
      configs.forEach((c) => {
        const st = String(c.status || "").toLowerCase();
        if (st === "applied" || st === "active") {
          healthyCount += 1;
        } else {
          warnCount += 1;
        }
      });
    }
    const totalEval = healthyCount + warnCount + failCount;
    const slaPct = totalEval > 0 ? Math.round((healthyCount / totalEval) * 100) : null;
    const circumference = 314.16;
    const arc = $("ov-sla-ring-arc");
    if (arc) {
      const offset =
        slaPct === null ? circumference : Math.max(0, circumference * (1 - slaPct / 100));
      arc.setAttribute("stroke-dashoffset", offset.toFixed(2));
      const tone =
        slaPct === null
          ? "is-neutral"
          : failCount > 0 || slaPct < 70
          ? "is-err"
          : warnCount > 0 || slaPct < 100
          ? "is-warn"
          : "is-ok";
      arc.setAttribute("class", `ov-ring-progress ${tone}`);
    }
    if ($("ov-sla-pct")) {
      $("ov-sla-pct").textContent = slaPct === null ? "—" : `${slaPct}%`;
    }
    const slaBadge = $("ov-sla-status-badge");
    if (slaBadge) {
      if (slaPct === null) {
        slaBadge.textContent = state.statusInFlight ? "Scanning Fleet..." : "Awaiting Scan";
        slaBadge.className = "badge badge-neutral";
      } else if (failCount > 0) {
        slaBadge.textContent = `${failCount} Failing`;
        slaBadge.className = "badge badge-err";
      } else if (warnCount > 0) {
        slaBadge.textContent = "Attention Needed";
        slaBadge.className = "badge badge-warn";
      } else {
        slaBadge.textContent = "SLA Compliant";
        slaBadge.className = "badge badge-ok";
      }
    }
    if ($("ov-sla-healthy")) {
      $("ov-sla-healthy").textContent = String(healthyCount);
    }
    if ($("ov-sla-warn")) {
      $("ov-sla-warn").textContent = String(warnCount);
    }
    if ($("ov-sla-fail")) {
      $("ov-sla-fail").textContent = String(failCount);
    }
    if ($("ov-last-sync")) {
      const checked =
        (statusData && statusData.checked_at_utc) ||
        (state.statusInFlight ? "Syncing..." : "Not yet synced");
      $("ov-last-sync").textContent = String(checked).replace(" UTC", " UTC");
    }

    // 2. Build unified SID map (Saved Configs + Live Discovered SIDs + Live DB Rows)
    const sysMap = new Map();
    const defaultProj = String(
      ($("st-project") && $("st-project").value.trim()) || state.defaultProjectId || ""
    ).trim();

    configs.forEach((rec) => {
      const cfg = rec.config || {};
      const proj = String(rec.gcp_project_id || cfg.gcp_project_id || defaultProj).trim();
      const sid = String(rec.sid || cfg.sid || "").trim().toUpperCase();
      if (!sid) {
        return;
      }
      const key = `${proj}::${sid}`;
      sysMap.set(key, {
        project: proj,
        sid,
        engine: String(cfg.db_engine || "hana").toLowerCase(),
        strategy: String(cfg.backup_strategy || "backint_full_and_log"),
        primaryVm: String(cfg.vm_hostname || "").trim(),
        secondaryVm: String(cfg.secondary_vm_hostname || "").trim(),
        deployment: cfg.secondary_vm_hostname ? "HA" : "Standalone",
        configStatus: String(rec.status || "saved"),
        savedRec: rec,
        dbs: [],
      });
    });

    discoveredSids.forEach((s) => {
      const sid = String(s.sid || "").trim().toUpperCase();
      const proj = String(s.gcp_project_id || defaultProj).trim();
      if (!sid) {
        return;
      }
      const key = `${proj}::${sid}`;
      const existing = sysMap.get(key) || {
        project: proj,
        sid,
        engine: String(s.engine_id || "hana").toLowerCase(),
        strategy: "",
        primaryVm: "",
        secondaryVm: "",
        deployment: "Standalone",
        configStatus: "discovered",
        savedRec: null,
        dbs: [],
      };
      if (s.primary_node) {
        existing.primaryVm = String(s.primary_node).trim();
      }
      if (
        Array.isArray(s.secondary_nodes) &&
        s.secondary_nodes[0] &&
        s.secondary_nodes[0].hostname
      ) {
        existing.secondaryVm = String(s.secondary_nodes[0].hostname).trim();
        existing.deployment = "HA";
      } else if (s.deployment_type) {
        existing.deployment = String(s.deployment_type);
      }
      sysMap.set(key, existing);
    });

    dbs.forEach((d) => {
      const sid = String(d.sid || "").trim().toUpperCase();
      const proj = String(d.gcp_project_id || defaultProj).trim();
      if (!sid) {
        return;
      }
      const key = `${proj}::${sid}`;
      const existing = sysMap.get(key) || {
        project: proj,
        sid,
        engine: String(d.engine_id || "hana").toLowerCase(),
        strategy: "",
        primaryVm: String(d.primary_node || "").trim(),
        secondaryVm: "",
        deployment: "Standalone",
        configStatus: "live",
        savedRec: null,
        dbs: [],
      };
      if (!existing.primaryVm && d.primary_node) {
        existing.primaryVm = String(d.primary_node).trim();
      }
      existing.dbs.push(d);
      sysMap.set(key, existing);
    });

    const systems = Array.from(sysMap.values());

    // 3. Executive KPI Quad
    if ($("ov-kpi-systems")) {
      $("ov-kpi-systems").textContent = `${systems.length} SID${
        systems.length === 1 ? "" : "s"
      } · ${dbs.length || configs.length} DB${
        (dbs.length || configs.length) === 1 ? "" : "s"
      }`;
    }
    if ($("ov-kpi-systems-meta")) {
      const haCnt = systems.filter((s) =>
        String(s.deployment || "").toUpperCase().includes("HA")
      ).length;
      const standaloneCnt = Math.max(0, systems.length - haCnt);
      $("ov-kpi-systems-meta").textContent = systems.length
        ? `${haCnt} HA Cluster · ${standaloneCnt} Standalone · ${configs.length} Saved Polic${
            configs.length === 1 ? "y" : "ies"
          }`
        : "Click + Protect Database to onboard your first SAP system";
    }

    // Latest Verified RPO timestamp
    let newestFull = "";
    let newestLog = "";
    dbs.forEach((d) => {
      const fTs = String(d.last_full_end_utc || d.last_full_start_utc || "").trim();
      const lTs = String(d.last_log_time_utc || "").trim();
      if (fTs && fTs > newestFull) {
        newestFull = fTs;
      }
      if (lTs && lTs > newestLog) {
        newestLog = lTs;
      }
    });
    const bestRpo = newestLog || newestFull;
    if ($("ov-kpi-rpo")) {
      $("ov-kpi-rpo").textContent = bestRpo ? bestRpo.slice(0, 19) : "Pending Scan";
    }
    if ($("ov-kpi-rpo-meta")) {
      $("ov-kpi-rpo-meta").textContent = bestRpo
        ? `Full: ${newestFull ? newestFull.slice(0, 16) : "—"} · Log: ${
            newestLog ? newestLog.slice(0, 16) : "—"
          } UTC`
        : "Refresh Fleet to query latest full & log catalog timestamps";
    }

    // Active Failure Incidents
    const rcaActive = Number(
      (state.lastRcaScan && state.lastRcaScan.active_failure_count) || 0
    );
    const totalActiveIncidents = Math.max(failCount, unreadAlerts.length, rcaActive);
    if ($("ov-kpi-incidents")) {
      $("ov-kpi-incidents").textContent = String(totalActiveIncidents);
      $("ov-kpi-incidents").className =
        totalActiveIncidents > 0 ? "kpi-value kpi-val-err" : "kpi-value kpi-val-ok";
    }
    if ($("ov-kpi-incidents-meta")) {
      $("ov-kpi-incidents-meta").textContent =
        totalActiveIncidents > 0
          ? "Active unresolved failures — click to launch AI RCA Workbench"
          : "Zero active backup or restore incidents detected";
    }

    // Recovery Audits & Posture
    const succArch = archives.filter(
      (a) => String(a.overall_state || "").toLowerCase() === "succeeded"
    ).length;
    const failArch = archives.filter(
      (a) => String(a.overall_state || "").toLowerCase() === "failed"
    ).length;
    if ($("ov-kpi-recoveries")) {
      $("ov-kpi-recoveries").textContent = `${archives.length} Audit${
        archives.length === 1 ? "" : "s"
      }`;
    }
    if ($("ov-kpi-recoveries-meta")) {
      $("ov-kpi-recoveries-meta").textContent = archives.length
        ? `${succArch} Succeeded · ${failArch} Failed · Cloud Logging Archived`
        : "Completed restores auto-archive to Cloud Logging";
    }

    // 4. Protected Systems Table
    const sysCountBadge = $("ov-systems-count-badge");
    if (sysCountBadge) {
      sysCountBadge.textContent = `${systems.length} system${
        systems.length === 1 ? "" : "s"
      }`;
    }
    const tbody = $("ov-systems-tbody");
    if (tbody) {
      tbody.replaceChildren();
      if (!systems.length) {
        tbody.append(
          el("tr", {}, [
            el("td", {
              colspan: "5",
              className: "empty-cell",
              text: "No protected SAP systems configured or discovered yet. Click '+ Protect Database' to onboard your first system.",
            }),
          ])
        );
      } else {
        systems.forEach((sys) => {
          const engLabel = DB_ENGINE_LABELS[sys.engine] || sys.engine.toUpperCase();
          const stratLabel =
            BACKUP_STRATEGY_SHORT[sys.strategy] ||
            (sys.strategy ? sys.strategy : "Live Discovered");
          const sysFailing = sys.dbs.filter(
            (d) =>
              String(d.last_full_state || "").toLowerCase() === "failed" ||
              String(d.last_log_state || "").toLowerCase() === "failed"
          ).length;
          const sysHealthy = sys.dbs.filter(
            (d) =>
              String(d.last_full_state || "").toLowerCase() !== "failed" &&
              String(d.last_log_state || "").toLowerCase() !== "failed" &&
              Boolean(d.last_full_end_utc || d.last_full_start_utc || d.last_log_time_utc)
          ).length;

          let healthBadge;
          if (sysFailing > 0) {
            healthBadge = el("span", {
              className: "badge badge-err",
              text: `${sysFailing} Failing`,
            });
          } else if (sys.dbs.length > 0 && sysHealthy === sys.dbs.length) {
            healthBadge = el("span", {
              className: "badge badge-ok",
              text: `${sysHealthy}/${sys.dbs.length} Healthy`,
            });
          } else if (sys.dbs.length > 0) {
            healthBadge = el("span", {
              className: "badge badge-warn",
              text: `${sysHealthy}/${sys.dbs.length} Verified`,
            });
          } else {
            healthBadge = el("span", {
              className: "badge badge-neutral",
              text: sys.configStatus === "applied" ? "Policy Applied" : "Saved Policy",
            });
          }

          let sysFull = "";
          let sysLog = "";
          sys.dbs.forEach((d) => {
            const ft = String(d.last_full_end_utc || d.last_full_start_utc || "").trim();
            const lt = String(d.last_log_time_utc || "").trim();
            if (ft && ft > sysFull) {
              sysFull = ft;
            }
            if (lt && lt > sysLog) {
              sysLog = lt;
            }
          });

          const btnStatus = el("button", {
            type: "button",
            className: "btn btn-ghost btn-xs",
            text: "Status",
          });
          btnStatus.addEventListener("click", () => {
            if ($("st-project") && sys.project) {
              $("st-project").value = sys.project;
            }
            if ($("st-sid-filter")) {
              $("st-sid-filter").value = sys.sid;
            }
            switchTab("status");
            refreshBackupStatus({ silent: false });
          });

          const btnRestore = el("button", {
            type: "button",
            className: "btn btn-ghost btn-xs",
            text: "Restore",
          });
          btnRestore.addEventListener("click", () => {
            if ($("res-src-project") && sys.project) {
              $("res-src-project").value = sys.project;
            }
            if ($("res-tgt-project") && sys.project) {
              $("res-tgt-project").value = sys.project;
            }
            if ($("res-src-sid")) {
              $("res-src-sid").value = sys.sid;
            }
            if ($("res-tgt-sid")) {
              $("res-tgt-sid").value = sys.sid;
            }
            if ($("res-src-vm") && sys.primaryVm) {
              $("res-src-vm").value = sys.primaryVm;
            }
            if ($("res-tgt-vm") && sys.primaryVm) {
              $("res-tgt-vm").value = sys.primaryVm;
            }
            if ($("res-tenant-db")) {
              $("res-tenant-db").value = sys.sid;
            }
            state.restoreSourceManuallyPicked = false;
            state.restoreSnapshotManuallyPicked = false;
            state.restoreSnapshotAutoFilledFor = "";
            syncRestoreDefaultsFromSavedConfig(sys.sid, sys.project);
            setRestoreViewMode("setup");
            switchTab("restore");
            setRestoreWizardStep(3, { validateBeforeAdvance: false });
          });

          const btnConfig = el("button", {
            type: "button",
            className: "btn btn-ghost btn-xs",
            text: "Policy",
          });
          btnConfig.addEventListener("click", () => {
            switchTab("configure");
            if (sys.savedRec) {
              loadConfigIntoForm(sys.savedRec);
            } else {
              setConfigureSubtab("wizard", { userTriggered: true });
              if ($("cfg-project") && sys.project) {
                $("cfg-project").value = sys.project;
              }
              if ($("cfg-sid")) {
                $("cfg-sid").value = sys.sid;
              }
              setWizardStep(1);
            }
          });

          tbody.append(
            el("tr", {}, [
              el("td", {}, [
                el("div", { className: "title-row" }, [
                  el("strong", { text: sys.sid }),
                  el("span", { className: "badge badge-info", text: engLabel }),
                ]),
                el("div", { className: "cell-sub mono", text: sys.project || "—" }),
              ]),
              el("td", {}, [
                el("div", { text: stratLabel }),
                el("div", {
                  className: "cell-sub",
                  text: `${sys.deployment}${sys.primaryVm ? ` · ${sys.primaryVm}` : ""}${
                    sys.secondaryVm ? ` / ${sys.secondaryVm}` : ""
                  }`,
                }),
              ]),
              el("td", {}, [
                healthBadge,
                el("div", {
                  className: "cell-sub",
                  text: sys.dbs.length
                    ? sys.dbs.map((d) => d.database).join(", ")
                    : "Pending live DB discovery",
                }),
              ]),
              el("td", {}, [
                el("div", {
                  className: "mono",
                  text: `Full: ${sysFull ? sysFull.slice(0, 16) : "—"}`,
                }),
                el("div", {
                  className: "cell-sub mono",
                  text: `Log: ${sysLog ? sysLog.slice(0, 16) : "—"}`,
                }),
              ]),
              el("td", {}, [
                el("div", { className: "row-actions" }, [
                  btnStatus,
                  btnRestore,
                  btnConfig,
                ]),
              ]),
            ])
          );
        });
      }
    }

    // 5. Active Incident Watchlist
    const alertsBox = $("ov-alerts-list");
    if (alertsBox) {
      alertsBox.replaceChildren();
      const failingRows = dbs.filter(
        (d) =>
          String(d.last_full_state || "").toLowerCase() === "failed" ||
          String(d.last_log_state || "").toLowerCase() === "failed"
      );
      if (unreadAlerts.length === 0 && failingRows.length === 0) {
        alertsBox.append(
          el("div", { className: "ov-healthy-banner" }, [
            el("span", { className: "ov-dot ov-dot-ok" }),
            el("span", {
              text: "All protected databases are healthy — zero active backup or restore incidents.",
            }),
          ])
        );
      } else {
        const items = unreadAlerts.length
          ? unreadAlerts.slice(0, 4).map((n) => ({
              title: n.title || `${n.sid || "SAP"} Backup Alert`,
              detail: n.message || "Active failure detected",
              severity: n.severity || "err",
            }))
          : failingRows.slice(0, 4).map((d) => ({
              title: `${d.sid}/${d.database} — Latest Backup Failed`,
              detail:
                d.last_full_failed_utc || d.last_log_failed_utc || "Inspect in Failure RCA",
              severity: "err",
            }));
        items.forEach((al) => {
          const invBtn = el("button", {
            type: "button",
            className: "btn btn-danger btn-xs",
            text: "Investigate",
          });
          invBtn.addEventListener("click", () => {
            switchTab("rca");
            if (!state.rcaInFlight) {
              scanFailedBackupsRca({ silent: false });
            }
          });
          alertsBox.append(
            el(
              "div",
              {
                className: `ov-alert-row${al.severity === "warn" ? " is-warn" : ""}`,
              },
              [
                el("div", { className: "ov-alert-copy" }, [
                  el("strong", { text: al.title }),
                  el("span", { text: String(al.detail).slice(0, 120) }),
                ]),
                invBtn,
              ]
            )
          );
        });
      }
    }

    // 6. Engine & Policy Coverage Breakdown
    const covBox = $("ov-engine-breakdown");
    if (covBox) {
      covBox.replaceChildren();
      if (!systems.length) {
        covBox.append(
          el("p", {
            className: "muted-text",
            text: "No configured database engines yet.",
          })
        );
      } else {
        const engCounts = {};
        const stratCounts = {};
        systems.forEach((s) => {
          const elab = DB_ENGINE_LABELS[s.engine] || s.engine.toUpperCase();
          engCounts[elab] = (engCounts[elab] || 0) + 1;
          const slab =
            BACKUP_STRATEGY_SHORT[s.strategy] ||
            (s.strategy ? s.strategy : "Unconfigured");
          stratCounts[slab] = (stratCounts[slab] || 0) + 1;
        });
        Object.entries(engCounts).forEach(([k, v]) => {
          covBox.append(
            el("div", { className: "ov-breakdown-row" }, [
              el("span", { text: k }),
              el("span", {
                className: "badge badge-info",
                text: `${v} SID${v === 1 ? "" : "s"}`,
              }),
            ])
          );
        });
        Object.entries(stratCounts).forEach(([k, v]) => {
          covBox.append(
            el("div", { className: "ov-breakdown-row" }, [
              el("span", { text: k }),
              el("span", {
                className: "badge badge-neutral",
                text: `${v} Polic${v === 1 ? "y" : "ies"}`,
              }),
            ])
          );
        });
      }
    }

    // 7. Recent Recovery Runs
    const recBox = $("ov-recent-restores");
    if (recBox) {
      recBox.replaceChildren();
      if (!archives.length) {
        recBox.append(
          el("p", {
            className: "muted-text",
            text: "No archived recovery executions yet.",
          })
        );
      } else {
        archives.slice(0, 4).forEach((arch) => {
          const ok = String(arch.overall_state || "").toLowerCase() === "succeeded";
          const rowBtn = el("button", { type: "button", className: "ov-restore-row" }, [
            el("div", {}, [
              el("strong", {
                text: `${arch.sid || "?"} / ${arch.target_tenant_db || arch.sid || "?"}`,
              }),
              el("div", {
                className: "cell-sub mono",
                text: String(arch.archived_at_utc || arch.completed_at_utc || "").slice(
                  0,
                  19
                ),
              }),
            ]),
            el("span", {
              className: ok ? "badge badge-ok" : "badge badge-err",
              text: ok ? "SUCCEEDED" : "FAILED",
            }),
          ]);
          rowBtn.addEventListener("click", () => {
            switchTab("restore");
            openRestoreArchiveDetail(arch);
          });
          recBox.append(rowBtn);
        });
      }
    }
    // 8. Sync Executive Overview Agentic AI Strip
    const pol = state.aiHub.governancePolicy || {};
    const skCount = state.aiHub.skillCount || 8;
    const ceil = String(pol.autonomy_ceiling || "L1");
    const ceilLbl =
      ceil === "L2" ? "L2 Policy-Gated Self-Heal" : "L1 Advisory Only";
    if ($("ov-ai-strip-meta")) {
      $("ov-ai-strip-meta").textContent = `${skCount} progressive-disclosure ADK skills active · Autonomy Ceiling: ${ceilLbl}${
        pol.require_dual_approval_l4 ? " · 4-Eyes L4 Enforced" : ""
      }${pol.require_change_ticket_l3_l4 ? " · ITSM Ticket Required" : ""}`;
    }
    if ($("ov-ai-freeze-badge")) {
      $("ov-ai-freeze-badge").classList.toggle(
        "hidden",
        !Boolean(pol.change_freeze_active)
      );
    }
  }

  /* ------------------------------------------------------------------ */
  /* AGENTIC AI HUB: SKILL COPILOT, GOVERNANCE, SLA, CYBER, DR & FINOPS */
  /* ------------------------------------------------------------------ */

  function getActiveAiHubProject() {
    return String(
      ($("st-project") && $("st-project").value.trim()) ||
        (state.savedConfigs &&
          state.savedConfigs[0] &&
          state.savedConfigs[0].gcp_project_id) ||
        state.defaultProjectId ||
        ""
    ).trim();
  }

  function setAiHubSubtab(subtab) {
    const aliasMap = { audits: "governance", sla: "governance", cyber: "governance", drfinops: "governance" };
    const normalized = aliasMap[subtab] || subtab;
    const clean = ["copilot", "governance", "rbac"].includes(normalized)
      ? normalized
      : "copilot";
    state.aiHub.activeSubtab = clean;
    if (state.activeTab === "aihub") {
      syncUrlToCurrentView();
    }
    syncApprovalsAutoPoll();
    document.querySelectorAll("[data-aihub-tab]").forEach((btn) => {
      const act = btn.getAttribute("data-aihub-tab") === clean;
      btn.classList.toggle("is-active", act);
      btn.setAttribute("aria-selected", act ? "true" : "false");
    });
    ["copilot", "governance", "rbac"].forEach((k) => {
      const pane = $(`aihub-view-${k}`);
      if (pane) {
        pane.classList.toggle("hidden", k !== clean);
      }
    });
    if (clean === "copilot") {
      loadEnterpriseAiFinops({ forceSync: false });
    }
    if (clean === "governance") {
      loadEnterpriseGovernance();
      loadEnterpriseAiFinops({ forceSync: false });
    }
    if (clean === "rbac") {
      loadEnterpriseRbac({ forceSync: false });
      loadEnterpriseSkills();
    }
    if (clean === "audits" && $("drill-sid") && !$("drill-sid").value.trim()) {
      const firstSid =
        ($("aihub-sid-filter") && $("aihub-sid-filter").value.trim().toUpperCase()) ||
        (state.savedConfigs && state.savedConfigs[0] && state.savedConfigs[0].sid) ||
        "";
      if (firstSid) {
        $("drill-sid").value = firstSid;
      }
    }
  }

  async function loadEnterpriseSkills() {
    if (!state.authenticated) {
      return;
    }
    const proj = getActiveAiHubProject();
    const qs = proj ? `?gcp_project_id=${encodeURIComponent(proj)}` : "";
    try {
      const res = await apiRequest(`/api/enterprise/skills${qs}`, { method: "GET" });
      state.aiHub.skills = Array.isArray(res.skills) ? res.skills : [];
      state.aiHub.skillCount = Number(res.skill_count || state.aiHub.skills.length || 8);
      state.aiHub.toolCount = Number(res.tool_count || 20);
      state.aiHub.autonomyTiers = Array.isArray(res.autonomy_tiers)
        ? res.autonomy_tiers
        : [];
      if ($("rail-skills-count")) {
        $("rail-skills-count").textContent = String(state.aiHub.skillCount);
      }
      if ($("aihub-skills-badge")) {
        $("aihub-skills-badge").textContent = `${state.aiHub.skillCount} LAZY Skills`;
      }
      if ($("aihub-skills-meta")) {
        $("aihub-skills-meta").textContent = `${state.aiHub.skillCount} LAZY skills (${res.total_skill_tokens || 0} tok total, loaded strictly on demand) · ${state.aiHub.toolCount} role-scoped tools`;
      }
      renderEnterpriseSkillsCatalog();
      renderAutonomyTiersStrip();
      renderExecutiveOverview();
    } catch (_err) {
      // Non-blocking
    }
  }

  function renderEnterpriseSkillsCatalog() {
    const box = $("aihub-skills-catalog");
    if (!box) {
      return;
    }
    box.replaceChildren();
    const skills = state.aiHub.skills || [];
    if (!skills.length) {
      box.append(el("p", { className: "muted-text", text: "No ADK skills loaded." }));
      return;
    }
    skills.forEach((sk) => {
      const tier = String(sk.max_autonomy_tier || "L0");
      const tierCls =
        tier === "L4"
          ? "badge badge-err"
          : tier === "L3"
          ? "badge badge-warn"
          : tier === "L2"
          ? "badge badge-info"
          : "badge badge-ok";
      const tm = sk.token_telemetry || {};
      const unlocked = tm.unlocked_for_actor !== false;
      const toolsRow = el("div", { className: "chip-row" });
      (sk.tools || []).forEach((t) => {
        const permTag = t.permitted === false ? " · IAM Locked" : "";
        toolsRow.append(
          el("span", {
            className: "saved-tier-pill",
            text: `${t.name} (${t.tier}${permTag})`,
          })
        );
      });
      box.append(
        el("div", { className: `rbac-role-card${unlocked ? "" : " rbac-locked-btn"}` }, [
          el("div", { className: "title-row" }, [
            el("strong", { className: "mono", text: sk.name }),
            el("span", { className: tierCls, text: tier }),
            el("span", {
              className: unlocked ? "badge badge-ok" : "badge badge-warn",
              text: unlocked ? "UNLOCKED" : "IAM RESTRICTED",
            }),
          ]),
          el("div", {
            className: "cell-sub mono",
            text: `~${tm.skill_md_tokens || 0} tok (${tm.load_mode || "LAZY"}) · Refs: ~${tm.reference_tokens || 0} tok · Roles: ${(tm.required_roles || ["any"]).join(", ")}`,
          }),
          el("p", {
            text: String(sk.description || "").slice(0, 180),
          }),
          toolsRow,
        ])
      );
    });
  }

  async function loadEnterpriseAiFinops(opts) {
    if (!state.authenticated) {
      return;
    }
    const proj = getActiveAiHubProject();
    const qs = new URLSearchParams();
    if (proj) {
      qs.set("gcp_project_id", proj);
    }
    if (opts && opts.forceSync) {
      qs.set("force_sync", "true");
    }
    try {
      const res = await apiRequest(
        `/api/enterprise/ai-finops${qs.toString() ? `?${qs.toString()}` : ""}`,
        { method: "GET" }
      );
      state.aiHub.aiFinops = res;
      renderEnterpriseAiFinops();
    } catch (_err) {
      // Non-blocking
    }
  }

  function renderEnterpriseAiFinops() {
    const data = state.aiHub.aiFinops;
    if (!data || !data.metrics) {
      return;
    }
    const m = data.metrics;
    const pol = data.policy || {};

    const headerPill = $("aihub-finops-pill");
    if (headerPill) {
      headerPill.textContent = `$${Number(m.month_spend_usd || 0).toFixed(2)}/$${Number(m.monthly_budget_usd || 50).toFixed(0)} · ${Number(m.zero_token_pct || 0).toFixed(0)}% 0-tok`;
      headerPill.className =
        Number(m.budget_used_pct || 0) >= 100
          ? "badge badge-err"
          : Number(m.budget_used_pct || 0) >= 80
          ? "badge badge-warn"
          : "badge badge-ok";
    }

    const bBadge = $("ai-finops-budget-badge");
    if (bBadge) {
      const pct = Number(m.budget_used_pct || 0);
      bBadge.textContent =
        pct >= 100
          ? `CAP REACHED (${pct}%) · TIER 0 ONLY`
          : pct >= 80
          ? `SOFT WARNING (${pct}%)`
          : `HEALTHY (${pct}% of $${Number(m.monthly_budget_usd || 50).toFixed(0)}/mo)`;
      bBadge.className =
        pct >= 100 ? "badge badge-err" : pct >= 80 ? "badge badge-warn" : "badge badge-ok";
    }

    // Mini card inside Pillar 1 (Smart Ops Copilot)
    const mini = $("aihub-finops-mini-body");
    if (mini) {
      mini.replaceChildren(
        el("div", { className: "aihub-finops-stat" }, [
          el("strong", {
            text: `$${Number(m.month_spend_usd || 0).toFixed(4)} / $${Number(m.monthly_budget_usd || 50).toFixed(2)}`,
          }),
          el("span", {
            text: `Month Spend (${Number(m.budget_used_pct || 0).toFixed(1)}%) · Saved ~$${Number(m.estimated_saved_usd || 0).toFixed(4)} (${Number(m.estimated_savings_pct || 0).toFixed(0)}% vs v1)`,
          }),
        ]),
        el("div", { className: "aihub-finops-stat" }, [
          el("strong", {
            text: `${Number(m.zero_token_pct || 0).toFixed(0)}% Zero-Token (${m.tier0_zero_token_calls || 0}/${m.total_interactions || 0})`,
          }),
          el("span", {
            text: `Prefix Cache Hit: ${Number(m.prefix_cache_hit_pct || 0).toFixed(0)}% · Today: ${Number(m.actor_today_tokens || 0).toLocaleString()} / ${Number(m.daily_user_token_limit || 150000).toLocaleString()} tok`,
          }),
        ]),
        el("div", { className: "aihub-finops-stat" }, [
          el("strong", { text: "3-Tier Routing Active" }),
          el("span", {
            text: `T0: Python ($0) · T1: ${(data.model_tiers && data.model_tiers.tier1_fast && data.model_tiers.tier1_fast.model) || "flash-lite"} · T2: ${(data.model_tiers && data.model_tiers.tier2_reasoning && data.model_tiers.tier2_reasoning.model) || "flash"}`,
          }),
        ])
      );
    }

    // 4-KPI Strip inside Pillar 3 (Governance & AI FinOps)
    const kpis = $("ai-finops-kpi-strip");
    if (kpis) {
      kpis.replaceChildren(
        el("div", { className: "saved-kpi-card" }, [
          el("span", { className: "saved-kpi-label", text: "Monthly AI Spend" }),
          el("strong", {
            className: "saved-kpi-val mono",
            text: `$${Number(m.month_spend_usd || 0).toFixed(4)} / $${Number(m.monthly_budget_usd || 50).toFixed(0)}`,
          }),
        ]),
        el("div", { className: "saved-kpi-card" }, [
          el("span", { className: "saved-kpi-label", text: "Zero-Token Fast Path" }),
          el("strong", {
            className: "saved-kpi-val mono",
            text: `${Number(m.zero_token_pct || 0).toFixed(1)}% (${m.tier0_zero_token_calls || 0} calls)`,
          }),
        ]),
        el("div", { className: "saved-kpi-card" }, [
          el("span", { className: "saved-kpi-label", text: "Prefix Cache Hit" }),
          el("strong", {
            className: "saved-kpi-val mono",
            text: `${Number(m.prefix_cache_hit_pct || 0).toFixed(1)}% (${Number(m.total_tokens || 0).toLocaleString()} tok)`,
          }),
        ]),
        el("div", { className: "saved-kpi-card" }, [
          el("span", { className: "saved-kpi-label", text: "Est. Savings vs. v1" }),
          el("strong", {
            className: "saved-kpi-val mono",
            text: `${Number(m.estimated_savings_pct || 0).toFixed(1)}% ($${Number(m.estimated_saved_usd || 0).toFixed(4)})`,
          }),
        ])
      );
    }

    // Hydrate Policy Form
    if ($("finops-monthly-usd")) {
      $("finops-monthly-usd").value = String(pol.monthly_budget_usd ?? 50);
    }
    if ($("finops-daily-tokens")) {
      $("finops-daily-tokens").value = String(pol.daily_user_token_limit ?? 150000);
    }
    if ($("finops-max-tool-calls")) {
      $("finops-max-tool-calls").value = String(pol.max_tool_calls_per_turn ?? 4);
    }
    if ($("finops-max-history")) {
      $("finops-max-history").value = String(pol.max_history_turns ?? 4);
    }
    if ($("finops-out-fast")) {
      $("finops-out-fast").value = String(pol.max_output_tokens_fast ?? 1024);
    }
    if ($("finops-out-reasoning")) {
      $("finops-out-reasoning").value = String(pol.max_output_tokens_reasoning ?? 2048);
    }
    if ($("finops-enable-tier0")) {
      $("finops-enable-tier0").checked = pol.enable_tier0_fast_path !== false;
    }
    if ($("finops-enable-lazy")) {
      $("finops-enable-lazy").checked = pol.enable_role_scoped_lazy_tools !== false;
    }
    if ($("finops-auto-downgrade")) {
      $("finops-auto-downgrade").checked = pol.auto_downgrade_to_tier0_on_budget !== false;
    }

    // Breakdown Table (by tier + top skills)
    const tbody = $("ai-finops-breakdown-tbody");
    if (tbody) {
      tbody.replaceChildren();
      const rows = [
        ...(data.by_tier || []).map((r) => ({
          label: `Tier: ${r.tier}`,
          calls: r.calls,
          tokens: r.tokens,
          usd: r.usd,
        })),
        ...(data.by_skill || []).slice(0, 6).map((r) => ({
          label: `Skill: ${r.skill}`,
          calls: r.calls,
          tokens: r.tokens,
          usd: r.usd,
        })),
      ];
      if (!rows.length) {
        tbody.append(
          el("tr", {}, [
            el("td", {
              colspan: "4",
              className: "empty-cell",
              text: "No SAP Backup AI calls recorded this month yet. Click any 0-token action or send a prompt to start live metering.",
            }),
          ])
        );
      } else {
        rows.forEach((r) => {
          tbody.append(
            el("tr", {}, [
              el("td", { className: "mono", text: r.label }),
              el("td", { className: "mono", text: String(r.calls || 0) }),
              el("td", { className: "mono", text: Number(r.tokens || 0).toLocaleString() }),
              el("td", { className: "mono", text: `$${Number(r.usd || 0).toFixed(5)}` }),
            ])
          );
        });
      }
    }
  }

  async function saveEnterpriseAiFinopsPolicy(event) {
    event.preventDefault();
    const btn = $("btn-save-ai-finops-policy");
    setBusy(btn, true, "Saving...");
    try {
      const res = await apiRequest("/api/enterprise/ai-finops/policy", {
        method: "POST",
        body: {
          gcp_project_id: getActiveAiHubProject(),
          monthly_budget_usd: Number($("finops-monthly-usd").value || 50),
          daily_user_token_limit: Number($("finops-daily-tokens").value || 150000),
          max_tool_calls_per_turn: Number($("finops-max-tool-calls").value || 4),
          max_history_turns: Number($("finops-max-history").value || 4),
          max_output_tokens_fast: Number($("finops-out-fast").value || 1024),
          max_output_tokens_reasoning: Number($("finops-out-reasoning").value || 2048),
          enable_tier0_fast_path: Boolean($("finops-enable-tier0").checked),
          enable_role_scoped_lazy_tools: Boolean($("finops-enable-lazy").checked),
          auto_downgrade_to_tier0_on_budget: Boolean($("finops-auto-downgrade").checked),
        },
      });
      if (state.aiHub.aiFinops && res.policy) {
        state.aiHub.aiFinops.policy = res.policy;
      }
      await loadEnterpriseAiFinops({ forceSync: false });
      showToast("Saved Enterprise AI Token FinOps & circuit-breaker policy.", "ok");
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  async function resetAiHubCopilotThread() {
    try {
      await apiRequest("/api/agent/chat/reset", { method: "POST", body: {} });
    } catch (_err) {
      // Non-blocking UI clear
    }
    if ($("aihub-chat-log")) {
      $("aihub-chat-log").replaceChildren(
        el("div", { className: "aihub-msg aihub-msg-bot" }, [
          el("div", { className: "aihub-msg-head" }, [
            el("strong", { text: "SAP Backup AI" }),
            el("span", { className: "badge badge-ok", text: "Fresh Thread · 0 History Tokens" }),
          ]),
          el("div", {
            className: "aihub-msg-body",
            text: "ADK context compacted and reset to 0 tokens. Click any 0-token action or start a new investigation.",
          }),
        ])
      );
    }
  }

  async function runAllZeroTokenAudits() {
    const btn = $("btn-aihub-run-all-audits");
    setBusy(btn, true, "Running (0 tok)...");
    try {
      await Promise.allSettled([
        runEnterpriseSlaAudit(),
        runEnterpriseCyberScan(),
        runEnterpriseFinopsAudit(),
      ]);
      showToast("Completed SLA, Cyber-Resilience & FinOps audits (0 LLM tokens).", "ok");
    } finally {
      setBusy(btn, false);
    }
  }

  async function generateExecutiveAiBriefFromAudits() {
    const summaryObj = {
      project: getActiveAiHubProject(),
      sid: ($("aihub-sid-filter") && $("aihub-sid-filter").value.trim().toUpperCase()) || "ALL",
      sla: state.aiHub.lastSlaAudit
        ? {
            compliance_pct: state.aiHub.lastSlaAudit.compliance_pct,
            breached: state.aiHub.lastSlaAudit.breached_count,
            collisions: state.aiHub.lastSlaAudit.collision_count,
          }
        : "not_run",
      cyber: state.aiHub.lastCyberScan
        ? {
            score: state.aiHub.lastCyberScan.resilience_score,
            grade: state.aiHub.lastCyberScan.grade,
            clean_point: state.aiHub.lastCyberScan.verified_clean_recovery_point,
          }
        : "not_run",
      finops: state.aiHub.lastFinopsAudit
        ? {
            aged_snapshots: state.aiHub.lastFinopsAudit.aged_snapshot_count,
            savings_usd_mo: state.aiHub.lastFinopsAudit.estimated_total_monthly_savings_usd,
          }
        : "not_run",
    };
    const prompt = `Write a concise 5-bullet Executive SAP Backup & Resilience Brief based strictly on this compact audit snapshot (do not re-run tools):\n${JSON.stringify(summaryObj)}`;
    setAiHubSubtab("copilot");
    await sendAiHubChat(prompt, { modelModeOverride: "fast" });
  }

  function renderAutonomyTiersStrip() {
    const strip = $("gov-tiers-strip");
    if (!strip) {
      return;
    }
    strip.replaceChildren();
    const tiers = state.aiHub.autonomyTiers || [];
    tiers.forEach((t) => {
      const cls =
        t.tier === "L4"
          ? "badge badge-err"
          : t.tier === "L3"
          ? "badge badge-warn"
          : t.tier === "L2"
          ? "badge badge-info"
          : "badge badge-ok";
      strip.append(
        el("div", { className: "gov-tier-card" }, [
          el("div", { className: "title-row" }, [
            el("span", { className: cls, text: t.label || t.tier }),
          ]),
          el("p", { text: t.description || "" }),
          el("span", {
            className: "cell-sub mono",
            text: t.requires_hitl ? "HITL Mandatory" : "Autonomous / Policy-Gated",
          }),
        ])
      );
    });
  }

  async function sendAiHubChat(promptOverride, opts) {
    if (state.aiHub.chatInFlight) {
      return;
    }
    const options = opts && typeof opts === "object" ? opts : {};
    const inp = $("aihub-chat-input");
    const msg = String(
      promptOverride !== undefined ? promptOverride : inp ? inp.value : ""
    ).trim();
    if (!msg) {
      return;
    }
    const modelMode =
      options.modelModeOverride ||
      ($("aihub-model-mode") && $("aihub-model-mode").value) ||
      "auto";
    const fastAction = String(options.fastAction || "");
    const log = $("aihub-chat-log");
    const sendBtn = $("btn-aihub-send");
    if (inp && promptOverride === undefined) {
      inp.value = "";
    }
    if (log) {
      log.append(
        el("div", { className: "aihub-msg aihub-msg-user" }, [
          el("div", { className: "aihub-msg-head" }, [
            el("strong", { text: "You" }),
            fastAction
              ? el("span", { className: "badge badge-ok", text: "Tier 0 · 0 tok" })
              : null,
          ]),
          el("div", { className: "aihub-msg-body", text: msg }),
        ])
      );
      log.scrollTop = log.scrollHeight;
    }
    state.aiHub.chatInFlight = true;
    setBusy(sendBtn, true, fastAction ? "Running..." : "Thinking...");
    try {
      const res = await apiRequest("/api/agent/chat", {
        method: "POST",
        body: {
          message: msg,
          gcp_project_id: getActiveAiHubProject(),
          sid:
            ($("aihub-sid-filter") &&
              $("aihub-sid-filter").value.trim().toUpperCase()) ||
            "",
          model_mode: modelMode,
          fast_action: fastAction,
          databases: Array.isArray(state.statusDatabases)
            ? state.statusDatabases
            : [],
        },
      });
      const badges = [];
      const routing = res.routing || {};
      const usage = res.usage || {};
      if (routing.tier === "tier0_deterministic") {
        badges.push(
          el("span", {
            className: "badge badge-ok",
            text: routing.cache_hit
              ? "Tier 0 Cached · 0 tok · $0.0000"
              : "Tier 0 · 0 tok · $0.0000",
          })
        );
      } else if (routing.model) {
        const cachePct =
          usage.prompt_tokens > 0 && usage.cached_tokens > 0
            ? ` (${Math.round((usage.cached_tokens / usage.prompt_tokens) * 100)}% cached)`
            : "";
        badges.push(
          el("span", {
            className: "badge badge-info",
            text: `${routing.model} · ${Number(usage.prompt_tokens || 0).toLocaleString()} in${cachePct} / ${Number(usage.output_tokens || 0).toLocaleString()} out · $${Number(usage.estimated_usd || 0).toFixed(4)}`,
          })
        );
      }
      (res.skills_loaded || []).forEach((s) => {
        badges.push(
          el("span", { className: "badge badge-neutral", text: `Skill: ${s}` })
        );
      });
      (res.tool_tiers || []).forEach((tt) => {
        if (tt.action_name && tt.action_name !== "load_skill") {
          badges.push(
            el("span", {
              className: "badge badge-neutral",
              text: `${tt.action_name} · ${tt.tier}`,
            })
          );
        }
      });

      const footParts = [];
      if (usage.latency_ms !== undefined) {
        footParts.push(
          el("span", {
            className: "cell-sub mono",
            text: `${usage.latency_ms} ms${routing.attached_tool_count ? ` · ${routing.attached_tool_count} IAM-scoped tools (${routing.discovery_mode || "LAZY"})` : ""}`,
          })
        );
      }
      if (res.ai_explain_prompt) {
        const explainBtn = el("button", {
          type: "button",
          className: "btn btn-ghost btn-xs",
          text: "Analyze with AI (Tier 1 Fast ~450 tok)",
        });
        explainBtn.addEventListener("click", () =>
          sendAiHubChat(res.ai_explain_prompt, { modelModeOverride: "fast" })
        );
        footParts.push(explainBtn);
      }

      if (log) {
        log.append(
          el("div", { className: "aihub-msg aihub-msg-bot" }, [
            el("div", { className: "aihub-msg-head" }, [
              el("strong", { text: "SAP Backup AI" }),
              ...badges,
            ]),
            el("div", {
              className: "aihub-msg-body",
              text:
                res.status === "success" || res.status === "budget_limited"
                  ? res.reply
                  : res.error || res.reply || "Agent error.",
            }),
            footParts.length
              ? el("div", { className: "aihub-msg-foot" }, footParts)
              : null,
          ])
        );
        log.scrollTop = log.scrollHeight;
      }
      loadEnterpriseAiFinops({ forceSync: false });
    } catch (err) {
      if (log) {
        log.append(
          el("div", { className: "aihub-msg aihub-msg-bot" }, [
            el("div", { className: "aihub-msg-head" }, [
              el("span", { className: "badge badge-err", text: "Error" }),
            ]),
            el("div", { className: "aihub-msg-body", text: err.message }),
          ])
        );
        log.scrollTop = log.scrollHeight;
      }
    } finally {
      state.aiHub.chatInFlight = false;
      setBusy(sendBtn, false);
    }
  }

  function applyGovernancePolicyToUi(pol) {
    const p = pol || {};
    state.aiHub.governancePolicy = p;
    if ($("gov-autonomy-ceiling")) {
      $("gov-autonomy-ceiling").value = p.autonomy_ceiling || "L1";
    }
    if ($("gov-rpo-hours")) {
      $("gov-rpo-hours").value = String(p.min_rpo_hours_prod || 24);
    }
    if ($("gov-log-rpo-mins")) {
      $("gov-log-rpo-mins").value = String(p.min_log_rpo_minutes_prod || 60);
    }
    if ($("gov-approval-ttl")) {
      $("gov-approval-ttl").value = String(p.restore_approval_ttl_minutes || 30);
    }
    if ($("gov-org-domain")) {
      $("gov-org-domain").value = p.organization_domain || state.aiHub.orgDomain || "";
    }
    if ($("gov-freeze-until")) {
      $("gov-freeze-until").value = p.change_freeze_until_utc || "";
    }
    if ($("gov-freeze-reason")) {
      $("gov-freeze-reason").value = p.change_freeze_reason || "";
    }
    if ($("gov-freeze-active")) {
      $("gov-freeze-active").checked = Boolean(p.change_freeze_active);
    }
    if ($("gov-ticket-l34")) {
      $("gov-ticket-l34").checked = Boolean(p.require_change_ticket_l3_l4);
    }
    if ($("gov-dual-l4")) {
      $("gov-dual-l4").checked = Boolean(p.require_dual_approval_l4);
    }
    if ($("gov-mfa-restore")) {
      $("gov-mfa-restore").checked = p.require_mfa_for_restore !== false;
    }
    if ($("gov-mfa-approval")) {
      $("gov-mfa-approval").checked = p.require_mfa_for_approval_signoff !== false;
    }
    if ($("aihub-gov-badge")) {
      $("aihub-gov-badge").textContent = p.change_freeze_active
        ? `${p.autonomy_ceiling || "L1"} · FREEZE`
        : p.require_dual_approval_l4
        ? `${p.autonomy_ceiling || "L1"} · APPROVAL`
        : p.autonomy_ceiling || "L1";
      $("aihub-gov-badge").className = p.change_freeze_active
        ? "badge badge-warn"
        : "badge badge-neutral";
    }
    if ($("gov-policy-meta") && p.updated_at_utc) {
      $("gov-policy-meta").textContent = `Last updated ${p.updated_at_utc} by ${p.updated_by || "operator"} (Cloud Logging persisted).`;
    }
    renderExecutiveOverview();
  }

  async function loadMfaStatus() {
    if (!state.authenticated) {
      return;
    }
    try {
      const res = await apiRequest("/api/enterprise/mfa/status", { method: "GET" });
      const mfa = res.mfa || {};
      state.aiHub.mfaStatus = mfa;
      const badge = $("mfa-status-badge");
      if (badge) {
        badge.textContent = mfa.totp_enrolled
          ? "TOTP Enrolled"
          : "Challenge OTP Ready";
        badge.className = mfa.totp_enrolled ? "badge badge-ok" : "badge badge-neutral";
      }
    } catch (_err) {
      // Non-blocking
    }
  }

  async function startTotpEnrollment() {
    const btn = $("btn-mfa-enroll");
    setBusy(btn, true, "Generating...");
    try {
      const res = await apiRequest("/api/enterprise/mfa/enroll", {
        method: "POST",
        body: { gcp_project_id: getActiveAiHubProject() },
      });
      const box = $("mfa-enroll-box");
      if (box) {
        box.replaceChildren(
          el("strong", { text: "Add to Google Authenticator / 1Password / Authy:" }),
          el("div", { className: "mono", text: `Secret (Base32): ${res.secret_b32 || ""}` }),
          el("div", { className: "mono", text: `URI: ${res.otpauth_uri || ""}` })
        );
        box.classList.remove("hidden");
      }
      if ($("form-mfa-confirm")) {
        $("form-mfa-confirm").classList.remove("hidden");
      }
      showToast("Generated TOTP secret. Enter the 6-digit code from your authenticator app to activate.", "ok");
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  async function confirmTotpEnrollment(event) {
    event.preventDefault();
    const btn = $("btn-mfa-confirm");
    const code = ($("mfa-confirm-code") && $("mfa-confirm-code").value.trim()) || "";
    if (!/^\d{6}$/.test(code)) {
      showToast("Enter a valid 6-digit TOTP code.", "warn");
      return;
    }
    setBusy(btn, true, "Verifying...");
    try {
      await apiRequest("/api/enterprise/mfa/confirm", {
        method: "POST",
        body: { gcp_project_id: getActiveAiHubProject(), code },
      });
      if ($("mfa-confirm-code")) {
        $("mfa-confirm-code").value = "";
      }
      if ($("mfa-enroll-box")) {
        $("mfa-enroll-box").classList.add("hidden");
      }
      if ($("form-mfa-confirm")) {
        $("form-mfa-confirm").classList.add("hidden");
      }
      await loadMfaStatus();
      showToast("TOTP MFA activated for your account.", "ok");
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  async function loadEnterpriseGovernance(opts) {
    if (!state.authenticated) {
      return;
    }
    const proj = getActiveAiHubProject();
    const qs = new URLSearchParams();
    if (proj) {
      qs.set("gcp_project_id", proj);
    }
    if (opts && opts.forceSync) {
      qs.set("force_sync", "true");
    }
    try {
      const res = await apiRequest(
        `/api/enterprise/governance${qs.toString() ? `?${qs.toString()}` : ""}`,
        { method: "GET" }
      );
      const pol = res.policy || {};
      state.aiHub.approvals = Array.isArray(res.approvals) ? res.approvals : [];
      if (Array.isArray(res.autonomy_tiers) && res.autonomy_tiers.length) {
        state.aiHub.autonomyTiers = res.autonomy_tiers;
      }
      applyGovernancePolicyToUi(pol);
      renderDualApprovalsQueue();
      renderAutonomyTiersStrip();
      loadMfaStatus();
      loadSidOwners({ forceSync: Boolean(opts && opts.forceSync) });
    } catch (_err) {
      // Non-blocking
    }
  }

  async function loadSidOwners(opts) {
    if (!state.authenticated) {
      return;
    }
    const proj = getActiveAiHubProject();
    const qs = new URLSearchParams();
    if (proj) {
      qs.set("gcp_project_id", proj);
    }
    if (opts && opts.forceSync) {
      qs.set("force_sync", "true");
    }
    try {
      const res = await apiRequest(
        `/api/enterprise/sid-owners${qs.toString() ? `?${qs.toString()}` : ""}`,
        { method: "GET" }
      );
      state.aiHub.sidOwners = Array.isArray(res.sid_owners) ? res.sid_owners : [];
      state.aiHub.orgDomain = String(res.organization_domain || "");
      state.aiHub.emailDelivery = res.email_delivery || {};
      if ($("gov-org-domain") && !$("gov-org-domain").value.trim() && state.aiHub.orgDomain) {
        $("gov-org-domain").value = state.aiHub.orgDomain;
      }
      const badge = $("mfa-email-delivery-badge");
      if (badge) {
        const mode = String((res.email_delivery || {}).mode || "gcp_cloud_monitoring");
        badge.textContent =
          mode === "gcp_cloud_monitoring"
            ? "GCP Monitoring Email (Zero-SMTP)"
            : mode === "smtp"
            ? `SMTP Active (${(res.email_delivery || {}).smtp_host || "relay"})`
            : mode === "webhook"
            ? "Email Webhook Active"
            : "GCP Monitoring Email (Zero-SMTP)";
        badge.className = "badge badge-ok";
      }
      renderSidOwnersTable();
    } catch (_err) {
      // Non-blocking
    }
  }

  function renderSidOwnersTable() {
    const tbody = $("sid-owners-tbody");
    if (!tbody) {
      return;
    }
    tbody.replaceChildren();
    const rows = state.aiHub.sidOwners || [];
    if (!rows.length) {
      tbody.append(
        el("tr", {}, [
          el("td", {
            colspan: "5",
            className: "empty-cell",
            text: `No SID restore owners configured yet${state.aiHub.orgDomain ? ` (Org Domain: @${state.aiHub.orgDomain})` : ""}.`,
          }),
        ])
      );
      return;
    }
    rows.forEach((r) => {
      const sidVal = String(r.sid || "");
      const ownVal = String(r.owner_email || "");
      const subVal = String(r.subowner_email || "");

      const editBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-xs",
        text: "Edit",
      });
      editBtn.addEventListener("click", () => {
        if ($("sid-owner-sid")) {
          $("sid-owner-sid").value = sidVal;
        }
        if ($("sid-owner-primary")) {
          $("sid-owner-primary").value = ownVal;
          $("sid-owner-primary").focus();
        }
        if ($("sid-owner-sub")) {
          $("sid-owner-sub").value = subVal === ownVal ? "" : subVal;
        }
        showToast(`Editing restore owners for SID ${sidVal}. Update email(s) and click Save SID Owners.`, "info");
      });

      const delBtn = el("button", {
        type: "button",
        className: "btn btn-danger btn-xs",
        text: "Delete",
      });
      delBtn.addEventListener("click", () => {
        openConfirmModal({
          title: `Delete Restore Owners — ${sidVal}`,
          paragraphs: [
            `Remove configured Primary Owner (${ownVal})${subVal && subVal !== ownVal ? ` and Sub-Owner (${subVal})` : ""} for SAP SID ${sidVal}?`,
            "After deletion, you will need to assign an Owner email again before triggering restores for this SID.",
          ],
          confirmLabel: `Delete ${sidVal} Owners`,
          confirmTone: "danger",
          onConfirm: async () => {
            try {
              const proj = getActiveAiHubProject();
              const res = await apiRequest(
                `/api/enterprise/sid-owners/${encodeURIComponent(sidVal)}?gcp_project_id=${encodeURIComponent(proj)}`,
                { method: "DELETE" }
              );
              state.aiHub.sidOwners = Array.isArray(res.sid_owners_list)
                ? res.sid_owners_list
                : (state.aiHub.sidOwners || []).filter(
                    (o) => String(o.sid || "").toUpperCase() !== sidVal.toUpperCase()
                  );
              renderSidOwnersTable();
              showToast(`Deleted restore owners for SID ${sidVal}.`, "ok");
            } catch (err) {
              showToast(err.message || `Failed to delete owners for ${sidVal}.`, "err");
            }
          },
        });
      });

      tbody.append(
        el("tr", {}, [
          el("td", { className: "mono", text: sidVal }),
          el("td", { className: "mono", text: ownVal }),
          el("td", { className: "mono", text: subVal || "—" }),
          el("td", { className: "mono", text: `@${String(r.org_domain || "")}` }),
          el("td", {}, [el("div", { className: "row-actions" }, [editBtn, delBtn])]),
        ])
      );
    });
  }

  async function saveSidOwners(event) {
    event.preventDefault();
    const btn = $("btn-save-sid-owners");
    const fb = $("sid-owners-feedback");
    if (fb) {
      fb.classList.add("hidden");
      fb.textContent = "";
    }
    const sid = ($("sid-owner-sid") && $("sid-owner-sid").value.trim().toUpperCase()) || "";
    const ownerEmail = ($("sid-owner-primary") && $("sid-owner-primary").value.trim()) || "";
    const subownerEmail = ($("sid-owner-sub") && $("sid-owner-sub").value.trim()) || "";
    if (!sid || !ownerEmail) {
      showToast("Enter SAP SID and Primary Owner Email.", "warn");
      return;
    }
    setBusy(btn, true, "Saving...");
    try {
      const res = await apiRequest("/api/enterprise/sid-owners", {
        method: "POST",
        body: {
          gcp_project_id: getActiveAiHubProject(),
          sid,
          owner_email: ownerEmail,
          subowner_email: subownerEmail,
          organization_domain: ($("gov-org-domain") && $("gov-org-domain").value.trim()) || "",
        },
      });
      state.aiHub.sidOwners = Array.isArray(res.sid_owners_list)
        ? res.sid_owners_list
        : state.aiHub.sidOwners || [];
      renderSidOwnersTable();
      if ($("sid-owner-sid")) {
        $("sid-owner-sid").value = "";
      }
      if ($("sid-owner-primary")) {
        $("sid-owner-primary").value = "";
      }
      if ($("sid-owner-sub")) {
        $("sid-owner-sub").value = "";
      }
      const monSync = res.monitoring_sync || {};
      const monMsg = monSync.configured
        ? " Cloud Monitoring Email Channel & Approval Alert Policy provisioned (Zero-SMTP)."
        : "";
      showToast(`Saved Restore Owners for SID ${sid}.${monMsg}`, "ok");
    } catch (err) {
      if (fb) {
        fb.textContent = err.message;
        fb.classList.remove("hidden");
      }
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  async function saveEnterpriseGovernance(event) {
    event.preventDefault();
    const btn = $("btn-save-governance");
    setBusy(btn, true, "Saving...");
    try {
      const freezeChecked = Boolean($("gov-freeze-active") && $("gov-freeze-active").checked);
      const res = await apiRequest("/api/enterprise/governance", {
        method: "POST",
        body: {
          gcp_project_id: getActiveAiHubProject(),
          organization_domain:
            ($("gov-org-domain") && $("gov-org-domain").value.trim()) || "",
          autonomy_ceiling: $("gov-autonomy-ceiling").value,
          min_rpo_hours_prod: Number($("gov-rpo-hours").value || 24),
          min_log_rpo_minutes_prod: Number($("gov-log-rpo-mins").value || 60),
          restore_approval_ttl_minutes: Number(
            ($("gov-approval-ttl") && $("gov-approval-ttl").value) || 30
          ),
          change_freeze_active: freezeChecked,
          change_freeze_reason: freezeChecked ? $("gov-freeze-reason").value.trim() : "",
          change_freeze_until_utc: freezeChecked ? $("gov-freeze-until").value.trim() : "",
          require_change_ticket_l3_l4: Boolean($("gov-ticket-l34").checked),
          require_dual_approval_l4: Boolean($("gov-dual-l4").checked),
          require_mfa_for_restore: false,
          require_mfa_for_approval_signoff: false,
          allow_l2_actions: [
            "refresh_telemetry",
            "retry_transient_backup",
            "purge_verified_staging",
          ],
        },
      });
      // Immediately reflect authoritative saved policy in UI (prevents stale multi-instance GET overwrite)
      applyGovernancePolicyToUi(res.policy || {});
      showToast(
        freezeChecked
          ? "Saved Guardrails (Change-Freeze ACTIVE)."
          : "Saved Guardrails (Change-Freeze DISABLED).",
        "ok"
      );
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  async function submitDualApprovalRequest(event) {
    event.preventDefault();
    const btn = $("btn-gov-create-approval");
    const sid = ($("gov-apr-sid") && $("gov-apr-sid").value.trim().toUpperCase()) || "";
    const summary = ($("gov-apr-summary") && $("gov-apr-summary").value.trim()) || "";
    const ticket = ($("gov-apr-ticket") && $("gov-apr-ticket").value.trim().toUpperCase()) || "";
    if (!sid || !summary) {
      showToast("Enter Target SID and recovery summary.", "warn");
      return;
    }
    setBusy(btn, true, "Submitting...");
    try {
      const res = await apiRequest("/api/enterprise/approvals", {
        method: "POST",
        body: {
          gcp_project_id: getActiveAiHubProject(),
          action_name: "execute_hana_restore",
          target_sid: sid,
          target_summary: summary,
          change_ticket: ticket,
        },
      });
      state.aiHub.approvals = res.approvals || [];
      if ($("gov-apr-summary")) {
        $("gov-apr-summary").value = "";
      }
      renderDualApprovalsQueue();
      showToast(
        `Created 4-Eyes approval request '${res.approval && res.approval.approval_id}'. A second operator must approve.`,
        "ok"
      );
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  let _approvalsPollTimer = null;

  async function pollPendingApprovalsOnly() {
    if (
      !state.authenticated ||
      state.activeTab !== "aihub" ||
      !state.aiHub ||
      state.aiHub.activeSubtab !== "governance"
    ) {
      return;
    }
    const proj = getActiveAiHubProject();
    const qs = new URLSearchParams({ force_sync: "true" });
    if (proj) {
      qs.set("gcp_project_id", proj);
    }
    try {
      const res = await apiRequest(`/api/enterprise/governance?${qs.toString()}`, {
        method: "GET",
      });
      if (Array.isArray(res.approvals)) {
        state.aiHub.approvals = res.approvals;
        renderDualApprovalsQueue();
      }
    } catch (_err) {
      // Non-blocking background refresh
    }
  }

  let _ownerBannerPollTimer = null;
  let _restoreApprovalWatchTimer = null;

  function renderOwnerApprovalBanner(approvals) {
    const banner = $("owner-approval-banner");
    if (!banner) {
      return;
    }
    const actionable = (Array.isArray(approvals) ? approvals : []).filter(
      (a) => String(a.status || "").toLowerCase() === "pending" && a.can_approve !== false
    );
    if (!actionable.length) {
      banner.classList.add("hidden");
      banner.replaceChildren();
      return;
    }
    banner.classList.remove("hidden");
    banner.replaceChildren(
      ...actionable.slice(0, 3).map((a) => {
        const approveBtn = el("button", {
          type: "button",
          className: "btn btn-primary btn-xs",
          text: "Approve Restore",
        });
        approveBtn.addEventListener("click", () =>
          reviewDualApproval(a.approval_id, "approved", a.target_sid, a.plan_hash)
        );
        const rejectBtn = el("button", {
          type: "button",
          className: "btn btn-ghost btn-xs",
          text: "Reject",
        });
        rejectBtn.addEventListener("click", () =>
          reviewDualApproval(a.approval_id, "rejected", a.target_sid, a.plan_hash)
        );
        return el("div", { className: "owner-approval-item" }, [
          el("div", { className: "owner-approval-copy" }, [
            statusBadge("RESTORE APPROVAL REQUIRED", "warn"),
            el("strong", { className: "mono", text: a.target_sid || "SAP" }),
            el("span", {
              text: `${a.approval_id} requested by ${a.requester || "operator"} — any one Owner or Sub-Owner approval unlocks restore.`,
            }),
          ]),
          el("div", { className: "row-actions" }, [approveBtn, rejectBtn]),
        ]);
      })
    );
  }

  async function pollMyPendingApprovals() {
    if (!state.authenticated || document.hidden) {
      return;
    }
    try {
      const proj = ($("st-project") && $("st-project").value.trim()) || "";
      const res = await apiRequest(
        `/api/enterprise/approvals/pending-for-me?gcp_project_id=${encodeURIComponent(proj)}`,
        { method: "GET" }
      );
      if (res && Array.isArray(res.approvals)) {
        renderOwnerApprovalBanner(res.approvals);
        if (
          state.activeTab === "aihub" &&
          state.aiHub &&
          state.aiHub.activeSubtab === "governance"
        ) {
          state.aiHub.approvals = res.approvals;
          renderDualApprovalsQueue();
        }
      }
    } catch (_err) {
      // Non-blocking background poll
    }
  }

  function startOwnerApprovalBannerPoll() {
    if (!state.authenticated) {
      if (_ownerBannerPollTimer) {
        window.clearInterval(_ownerBannerPollTimer);
        _ownerBannerPollTimer = null;
      }
      renderOwnerApprovalBanner([]);
      return;
    }
    pollMyPendingApprovals();
    if (!_ownerBannerPollTimer) {
      _ownerBannerPollTimer = window.setInterval(pollMyPendingApprovals, 8000);
    }
  }

  function syncApprovalsAutoPoll() {
    const shouldPoll =
      state.authenticated &&
      state.activeTab === "aihub" &&
      state.aiHub &&
      state.aiHub.activeSubtab === "governance";
    if (shouldPoll && !_approvalsPollTimer) {
      _approvalsPollTimer = window.setInterval(pollPendingApprovalsOnly, 5000);
    } else if (!shouldPoll && _approvalsPollTimer) {
      window.clearInterval(_approvalsPollTimer);
      _approvalsPollTimer = null;
    }
  }

  async function reviewDualApproval(approvalId, decision) {
    // Optimistically remove from the pending queue & top banner immediately for instant UI feedback
    state.aiHub.approvals = (state.aiHub.approvals || []).filter(
      (a) => String(a.approval_id || "") !== String(approvalId || "")
    );
    renderDualApprovalsQueue();
    renderOwnerApprovalBanner(state.aiHub.approvals);
    try {
      const res = await apiRequest("/api/enterprise/approvals/review", {
        method: "POST",
        body: {
          gcp_project_id: getActiveAiHubProject(),
          approval_id: approvalId,
          decision,
          note: `${decision} via Enterprise Console`,
        },
      });
      state.aiHub.approvals = (res.approvals || []).filter(
        (a) => String(a.approval_id || "") !== String(approvalId || "")
      );
      renderDualApprovalsQueue();
      renderOwnerApprovalBanner(state.aiHub.approvals);
      showToast(`Approval '${approvalId}' marked ${decision} & audited.`, "ok");
    } catch (err) {
      showToast(err.message, "err");
      pollPendingApprovalsOnly();
    }
  }

  function renderDualApprovalsQueue() {
    const box = $("gov-approvals-list");
    if (!box) {
      return;
    }
    box.replaceChildren();
    const list = (state.aiHub.approvals || []).filter(
      (a) => String(a.status || "pending").toLowerCase() === "pending"
    );
    if (!list.length) {
      box.append(
        el("p", {
          className: "muted-text",
          text: "No pending restore requests from the last 2 hours. All approvals, rejections, and 2h auto-rejections are recorded in the Audit Log.",
        })
      );
      return;
    }
    list.forEach((a) => {
      const st = String(a.status || "pending").toLowerCase();
      const badgeCls =
        st === "approved"
          ? "badge badge-ok"
          : st === "rejected"
          ? "badge badge-err"
          : "badge badge-warn";
      const actions = [];
      if (st === "pending" && a.can_approve !== false) {
        const appBtn = el("button", {
          type: "button",
          className: "btn btn-primary btn-xs",
          text: "Approve Restore",
        });
        appBtn.addEventListener("click", () =>
          reviewDualApproval(a.approval_id, "approved", a.target_sid, a.plan_hash)
        );
        const rejBtn = el("button", {
          type: "button",
          className: "btn btn-ghost btn-xs",
          text: "Reject",
        });
        rejBtn.addEventListener("click", () =>
          reviewDualApproval(a.approval_id, "rejected", a.target_sid, a.plan_hash)
        );
        actions.push(el("div", { className: "row-actions" }, [appBtn, rejBtn]));
      }
      box.append(
        el("div", { className: "gov-approval-card" }, [
          el("div", { className: "title-row" }, [
            el("strong", { className: "mono", text: a.approval_id }),
            el("span", { className: badgeCls, text: st.toUpperCase() }),
            el("span", { className: "badge badge-info", text: a.target_sid || "?" }),
            a.change_ticket
              ? el("span", { className: "badge badge-neutral", text: a.change_ticket })
              : null,
          ]),
          el("div", { text: a.target_summary || a.action_name }),
          el("div", {
            className: "cell-sub mono",
            text: `Requester: ${a.requester || "—"}${
              a.approver ? ` · Reviewer: ${a.approver}` : ""
            } · ${a.created_at_utc || ""}`,
          }),
          ...actions,
        ])
      );
    });
  }

  async function runEnterpriseSlaAudit() {
    const btn = $("btn-run-sla-audit");
    setBusy(btn, true, "Auditing...");
    try {
      const dbs = (state.lastStatus && state.lastStatus.databases) || [];
      const res = await apiRequest("/api/enterprise/sla-audit", {
        method: "POST",
        body: {
          gcp_project_id: getActiveAiHubProject(),
          sid:
            ($("aihub-sid-filter") &&
              $("aihub-sid-filter").value.trim().toUpperCase()) ||
            "",
          databases: dbs,
        },
      });
      state.aiHub.lastSlaAudit = res;
      renderEnterpriseSlaAudit(res);
      showToast("Completed Fleet SLA & Schedule Collision Audit.", "ok");
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  function renderEnterpriseSlaAudit(res) {
    const sum = (res && res.summary) || {};
    const kpis = $("aihub-sla-kpis");
    if (kpis) {
      kpis.classList.remove("hidden");
      kpis.replaceChildren(
        el("div", { className: "saved-kpi-tile" }, [
          el("span", { className: "saved-kpi-label", text: "Fleet SLA %" }),
          el("strong", {
            className: "saved-kpi-val",
            text: sum.fleet_sla_pct !== null && sum.fleet_sla_pct !== undefined
              ? `${sum.fleet_sla_pct}%`
              : "—",
          }),
        ]),
        el("div", { className: "saved-kpi-tile" }, [
          el("span", { className: "saved-kpi-label", text: "Compliant DBs" }),
          el("strong", {
            className: "saved-kpi-val saved-kpi-ok",
            text: String(sum.compliant || 0),
          }),
        ]),
        el("div", { className: "saved-kpi-tile" }, [
          el("span", { className: "saved-kpi-label", text: "At Risk / Breached" }),
          el("strong", {
            className: "saved-kpi-val",
            text: `${sum.at_risk || 0} / ${sum.breached || 0}`,
          }),
        ]),
        el("div", { className: "saved-kpi-tile" }, [
          el("span", { className: "saved-kpi-label", text: "Schedule Collisions" }),
          el("strong", {
            className: "saved-kpi-val",
            text: String(sum.schedule_collisions || 0),
          }),
        ])
      );
    }
    if ($("btn-export-sla-csv")) {
      $("btn-export-sla-csv").disabled = !(res && res.compliance_csv);
    }
    const tbody = $("aihub-sla-tbody");
    if (tbody) {
      tbody.replaceChildren();
      const rows = (res && res.databases) || [];
      if (!rows.length) {
        tbody.append(
          el("tr", {}, [
            el("td", {
              colspan: "6",
              className: "empty-cell",
              text: "No live database status rows loaded yet. Refresh Backup Status first, then re-run SLA Audit.",
            }),
          ])
        );
      } else {
        rows.forEach((r) => {
          const st = String(r.sla_status || "pending");
          const cls =
            st === "compliant"
              ? "badge badge-ok"
              : st === "breached"
              ? "badge badge-err"
              : "badge badge-warn";
          tbody.append(
            el("tr", {}, [
              el("td", {}, [
                el("strong", { text: `${r.sid} / ${r.database}` }),
              ]),
              el("td", {}, [
                el("div", { text: r.engine || "SAP HANA" }),
                el("div", { className: "cell-sub mono", text: r.primary_node || "—" }),
              ]),
              el("td", {
                className: "mono",
                text: r.full_age_hours !== null ? `${r.full_age_hours}h` : "—",
              }),
              el("td", {
                className: "mono",
                text: r.log_age_minutes !== null ? `${r.log_age_minutes}m` : "—",
              }),
              el("td", {}, [el("span", { className: cls, text: st.toUpperCase() })]),
              el("td", { text: (r.reasons || []).join("; ") }),
            ])
          );
        });
      }
    }
    const cWrap = $("aihub-collisions-wrap");
    const cList = $("aihub-collisions-list");
    const colls = (res && res.collisions) || [];
    if (cWrap && cList) {
      cList.replaceChildren();
      cWrap.classList.toggle("hidden", colls.length === 0);
      colls.forEach((c) => {
        cList.append(
          el("div", { className: "callout callout-warn" }, [
            el("strong", {
              text: `[${c.severity}] ${c.sid_a} (${c.tier_a}: ${c.cron_a}) overlaps with ${c.sid_b} (${c.tier_b}: ${c.cron_b}) — ${c.gap_minutes}m gap. `,
            }),
            el("span", { text: c.recommendation }),
          ])
        );
      });
    }
  }

  function exportSlaComplianceCsv() {
    const csvText =
      state.aiHub.lastSlaAudit && state.aiHub.lastSlaAudit.compliance_csv;
    if (!csvText) {
      showToast("Run SLA Audit first to export compliance CSV.", "warn");
      return;
    }
    const blob = new Blob([csvText], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sap-backup-sla-compliance-${getActiveAiHubProject() || "fleet"}.csv`;
    document.body.append(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast("Exported SLA Compliance Attestation CSV.", "ok");
  }

  async function runEnterpriseCyberScan() {
    const btn = $("btn-run-cyber-scan");
    setBusy(btn, true, "Scanning...");
    try {
      const res = await apiRequest("/api/enterprise/cyber-scan", {
        method: "POST",
        body: {
          gcp_project_id: getActiveAiHubProject(),
          sid:
            ($("aihub-sid-filter") &&
              $("aihub-sid-filter").value.trim().toUpperCase()) ||
            "",
        },
      });
      state.aiHub.lastCyberScan = res;
      renderEnterpriseCyberScan(res);
      showToast(`Cyber-Resilience Score: ${res.resilience_score}/100 (${res.posture_grade}).`, "ok");
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  function renderEnterpriseCyberScan(res) {
    const box = $("aihub-cyber-results");
    if (!box) {
      return;
    }
    box.replaceChildren();
    const grade = String(res.posture_grade || "MODERATE");
    const gradeCls =
      grade === "STRONG"
        ? "badge badge-ok"
        : grade === "AT_RISK"
        ? "badge badge-err"
        : "badge badge-warn";
    box.append(
      el("div", { className: "saved-kpi-strip" }, [
        el("div", { className: "saved-kpi-tile" }, [
          el("span", { className: "saved-kpi-label", text: "Resilience Score" }),
          el("strong", {
            className: "saved-kpi-val",
            text: `${res.resilience_score ?? "—"}/100`,
          }),
        ]),
        el("div", { className: "saved-kpi-tile" }, [
          el("span", { className: "saved-kpi-label", text: "Posture Grade" }),
          el("span", { className: gradeCls, text: grade }),
        ]),
        el("div", { className: "saved-kpi-tile" }, [
          el("span", { className: "saved-kpi-label", text: "Anomalies Flagged" }),
          el("strong", {
            className: "saved-kpi-val",
            text: String((res.anomalies || []).length),
          }),
        ]),
        el("div", { className: "saved-kpi-tile" }, [
          el("span", { className: "saved-kpi-label", text: "Buckets Inspected" }),
          el("strong", {
            className: "saved-kpi-val",
            text: String((res.buckets || []).length),
          }),
        ]),
      ])
    );

    const cleanPt = res.verified_clean_recovery_point;
    if (cleanPt && cleanPt.name) {
      box.append(
        el("div", { className: "callout callout-ok" }, [
          el("strong", { text: "Verified Clean Recovery Point: " }),
          el("code", { text: cleanPt.name }),
          el("span", {
            text: ` (${cleanPt.creation_timestamp_utc || ""} · ${cleanPt.source_disk || ""})`,
          }),
        ])
      );
    }

    (res.findings || []).forEach((f) => {
      const sev = String(f.severity || "INFO").toUpperCase();
      const cCls =
        sev === "CRITICAL"
          ? "callout callout-err"
          : sev === "WARN"
          ? "callout callout-warn"
          : sev === "PASS"
          ? "callout callout-ok"
          : "callout callout-info";
      box.append(
        el("div", { className: cCls }, [
          el("strong", { text: `[${sev}] ${f.control}: ` }),
          el("span", { text: f.detail }),
          f.remediation
            ? el("div", { className: "cell-sub", text: `Action: ${f.remediation}` })
            : null,
        ])
      );
    });
  }

  async function runEnterpriseDrDrillPlan(event) {
    event.preventDefault();
    const btn = $("btn-run-dr-drill-plan");
    setBusy(btn, true, "Planning...");
    try {
      const res = await apiRequest("/api/enterprise/dr-drill-plan", {
        method: "POST",
        body: {
          gcp_project_id: getActiveAiHubProject(),
          sid: $("drill-sid").value.trim().toUpperCase(),
          drill_vpc: $("drill-vpc").value.trim(),
          drill_subnet: $("drill-subnet").value.trim(),
          production_subnet: $("drill-prod-subnet").value.trim(),
          source_snapshot_name: $("drill-snapshot").value.trim() || "latest",
          ttl_minutes: Number($("drill-ttl").value || 90),
        },
      });
      state.aiHub.lastDrDrillPlan = res;
      renderDrDrillPlanResult(res);
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  function renderDrDrillPlanResult(res) {
    const box = $("aihub-dr-drill-result");
    if (!box) {
      return;
    }
    box.classList.remove("hidden");
    box.replaceChildren();
    if (res.status !== "planned") {
      box.append(
        el("div", { className: "callout callout-err" }, [
          el("strong", { text: "DR Isolation Guardrail / Validation: " }),
          el("span", { text: res.error || "Unable to plan drill." }),
        ])
      );
      showToast(res.error || "DR Drill plan blocked.", "err");
      return;
    }
    box.append(
      el("div", { className: "callout callout-ok" }, [
        el("strong", {
          text: `Isolated DR Plan Ready (Hash: ${res.drill_plan_hash}) · Est. RTO: ${res.estimated_rto_minutes} min · Snapshot: `,
        }),
        el("code", { text: res.source_snapshot_name }),
      ])
    );
    (res.phases || []).forEach((ph) => {
      box.append(
        el("div", { className: "aihub-skill-card" }, [
          el("strong", { text: `Phase ${ph.step}: ${ph.title}` }),
          el("p", { className: "aihub-skill-desc", text: ph.detail }),
        ])
      );
    });
    if (res.certificate_preview) {
      box.append(
        el("div", { className: "callout callout-info" }, [
          el("strong", {
            text: `Recovery Readiness Certificate Preview (${res.certificate_preview.certificate_id}): `,
          }),
          el("span", {
            text: `${res.certificate_preview.scope} · Status: ${res.certificate_preview.status}`,
          }),
        ])
      );
    }
    showToast(`Generated isolated DR Fire-Drill plan for ${res.sid}.`, "ok");
  }

  async function runEnterpriseFinopsAudit() {
    const btn = $("btn-run-finops-audit");
    setBusy(btn, true, "Analyzing...");
    try {
      const res = await apiRequest("/api/enterprise/finops-audit", {
        method: "POST",
        body: {
          gcp_project_id: getActiveAiHubProject(),
          sid:
            ($("aihub-sid-filter") &&
              $("aihub-sid-filter").value.trim().toUpperCase()) ||
            "",
        },
      });
      state.aiHub.lastFinopsAudit = res;
      renderEnterpriseFinopsResult(res);
      showToast("Backup FinOps analysis complete.", "ok");
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  function renderEnterpriseFinopsResult(res) {
    const box = $("aihub-finops-results");
    if (!box) {
      return;
    }
    box.replaceChildren();
    const sum = res.summary || {};
    box.append(
      el("div", { className: "saved-kpi-strip" }, [
        el("div", { className: "saved-kpi-tile" }, [
          el("span", { className: "saved-kpi-label", text: "Total Snapshots" }),
          el("strong", { className: "saved-kpi-val", text: String(sum.total_snapshots || 0) }),
        ]),
        el("div", { className: "saved-kpi-tile" }, [
          el("span", { className: "saved-kpi-label", text: "PITR-Floor Protected" }),
          el("strong", {
            className: "saved-kpi-val saved-kpi-ok",
            text: String(sum.protected_within_pitr_floor || 0),
          }),
        ]),
        el("div", { className: "saved-kpi-tile" }, [
          el("span", { className: "saved-kpi-label", text: "Reclaimable GiB" }),
          el("strong", {
            className: "saved-kpi-val",
            text: `${sum.reclaimable_disk_gib || 0} GiB`,
          }),
        ]),
        el("div", { className: "saved-kpi-tile" }, [
          el("span", { className: "saved-kpi-label", text: "Est. Savings / Mo" }),
          el("strong", {
            className: "saved-kpi-val",
            text: `$${sum.est_monthly_savings_usd || 0}`,
          }),
        ]),
      ]),
      el("div", { className: "callout callout-info", text: res.safety_note || "" })
    );
    (res.gcs_tier_recommendations || []).forEach((tr) => {
      box.append(
        el("div", { className: "callout callout-warn" }, [
          el("strong", { text: `GCS Tiering (${tr.sid} ${tr.tier}): ` }),
          el("span", { text: tr.detail }),
        ])
      );
    });
    const cands = res.prune_candidates || [];
    if (cands.length) {
      cands.slice(0, 8).forEach((c) => {
        box.append(
          el("div", { className: "aihub-skill-card" }, [
            el("div", { className: "aihub-skill-head" }, [
              el("strong", { className: "mono", text: c.name }),
              el("span", {
                className: "badge badge-neutral",
                text: `${c.age_days}d · ${c.disk_size_gb} GiB · ~$${c.est_monthly_usd}/mo`,
              }),
            ]),
            el("p", {
              className: "aihub-skill-desc",
              text: `${c.category} (${c.source_disk || "disk"}) — ${c.reason}`,
            }),
          ])
        );
      });
    }
  }

  /* ------------------------------------------------------------------ */
  /* Enterprise RBAC: Access & Functional Role Management               */
  /* ------------------------------------------------------------------ */

  async function loadEnterpriseRbac(opts) {
    if (!state.authenticated) {
      return;
    }
    const proj = getActiveAiHubProject();
    const qs = new URLSearchParams();
    if (proj) {
      qs.set("gcp_project_id", proj);
    }
    if (opts && opts.forceSync) {
      qs.set("force_sync", "true");
    }
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    try {
      const [rolesRes, bindRes] = await Promise.all([
        apiRequest(`/api/enterprise/rbac/roles${suffix}`, { method: "GET" }),
        apiRequest(`/api/enterprise/rbac/bindings${suffix}`, { method: "GET" }),
      ]);
      state.aiHub.rbacRoles = Array.isArray(rolesRes.roles) ? rolesRes.roles : [];
      state.aiHub.rbacBindings = Array.isArray(bindRes.bindings)
        ? bindRes.bindings
        : [];
      state.aiHub.rbacSync = bindRes.gcp_iam_sync || rolesRes.gcp_iam_sync || null;
      if (rolesRes.actor_authz) {
        applyActorRbacFromSession(rolesRes.actor_authz);
      }
      renderEnterpriseRbac();
      if (opts && opts.forceSync) {
        showToast("Synced live GCP IAM role bindings.", "ok");
      }
    } catch (_err) {
      // Non-blocking
    }
  }

  function renderEnterpriseRbac() {
    const roles = state.aiHub.rbacRoles || [];
    const bindings = state.aiHub.rbacBindings || [];
    const syncInfo = state.aiHub.rbacSync || {};
    const myRoles = new Set(state.actorRoles || []);
    const isGcpIamMode =
      syncInfo.rbac_source === "gcp_iam" ||
      syncInfo.rbac_source === "gcp_iam_strict" ||
      syncInfo.rbac_source === "hybrid";
    const canWriteDirectly = Boolean(syncInfo.write_through_enabled);

    if ($("aihub-rbac-badge")) {
      $("aihub-rbac-badge").textContent = isGcpIamMode
        ? syncInfo.synced
          ? `GCP IAM · ${bindings.length}`
          : "GCP IAM"
        : `${roles.length || 7} Roles`;
    }

    // 0. Native GCP IAM Sync Status Strip
    const srcBadge = $("rbac-source-badge");
    if (srcBadge) {
      if (isGcpIamMode) {
        srcBadge.textContent = syncInfo.synced
          ? "GCP IAM v3 · LIVE"
          : "GCP IAM · CHECK SA ROLE";
        srcBadge.className = syncInfo.synced ? "badge badge-ok" : "badge badge-warn";
      } else {
        srcBadge.textContent = "LOCAL DEV MODE";
        srcBadge.className = "badge badge-info";
      }
    }
    const iamLink = $("link-rbac-gcp-iam-console");
    if (iamLink) {
      if (syncInfo.console_iam_url) {
        iamLink.href = syncInfo.console_iam_url;
        iamLink.classList.remove("hidden");
      } else {
        iamLink.classList.add("hidden");
      }
    }
    const metaStrip = $("rbac-sync-meta");
    if (metaStrip) {
      metaStrip.replaceChildren();
      if (isGcpIamMode) {
        metaStrip.append(
          el("span", {
            className: "saved-tier-pill",
            text: `Project: ${syncInfo.gcp_project_id || "—"}`,
          }),
          el("span", {
            className: syncInfo.custom_roles_provisioned_count >= 7
              ? "badge badge-ok"
              : "badge badge-warn",
            text: `Custom Roles: ${syncInfo.custom_roles_provisioned_count || 0}/${syncInfo.custom_roles_total || 7} Provisioned`,
          }),
          el("span", {
            className: "saved-tier-pill",
            text: canWriteDirectly
              ? "Mode: GCP IAM Read/Write"
              : "Mode: Read-Only IAM Sync (roles/iam.securityReviewer)",
          }),
          syncInfo.synced_at_utc
            ? el("span", {
                className: "saved-tier-pill",
                text: `Synced: ${syncInfo.synced_at_utc}`,
              })
            : null,
          syncInfo.etag
            ? el("span", {
                className: "saved-tier-pill mono",
                text: `ETag: ${String(syncInfo.etag).slice(0, 12)}`,
              })
            : null,
          syncInfo.error
            ? el("div", {
                className: "callout callout-warn field-span-full",
                text: `GCP IAM Sync Warning: ${syncInfo.error} — Ensure Cloud Run SA has roles/iam.securityReviewer.`,
              })
            : null
        );
      } else {
        metaStrip.append(
          el("span", {
            className: "saved-tier-pill",
            text: "Local Dev RBAC Mode — Set DASHBOARD_RBAC_SOURCE=gcp_iam on Cloud Run to sync live from GCP IAM.",
          })
        );
      }
    }

    // Show/hide direct apply button based on write-through capability
    const saveBtn = $("btn-rbac-save-binding");
    const noteWrap = $("wrap-rbac-note");
    if (saveBtn) {
      saveBtn.classList.toggle("hidden", isGcpIamMode && !canWriteDirectly);
      saveBtn.textContent = isGcpIamMode
        ? "Apply Directly to GCP IAM"
        : "Save Local Role Binding";
    }
    if (noteWrap) {
      noteWrap.classList.toggle("hidden", isGcpIamMode);
    }

    // 1. Role Checkboxes in Grant Binding / Snippet Form
    const checksBox = $("rbac-role-checks");
    if (checksBox && roles.length) {
      const checkedNow = new Set(
        Array.from(
          checksBox.querySelectorAll("[data-rbac-role-cb]:checked")
        ).map((c) => c.value)
      );
      checksBox.replaceChildren();
      roles.forEach((r) => {
        const cb = el("input", {
          type: "checkbox",
          value: r.id,
          "data-rbac-role-cb": r.id,
        });
        if (checkedNow.has(r.id)) {
          cb.checked = true;
        }
        const shortGcp = r.gcp_iam_role_id
          ? r.gcp_iam_role_id.split("/roles/").pop()
          : r.id;
        checksBox.append(
          el("label", { className: "rbac-check-item" }, [
            cb,
            el("span", {}, [
              el("strong", { text: r.name }),
              el("div", {
                className: "cell-sub mono",
                text: `${shortGcp} (${r.id})`,
              }),
            ]),
          ])
        );
      });
    }

    // 2. Role Matrix Cards (7 Native GCP Custom IAM Roles)
    const grid = $("rbac-roles-grid");
    if (grid) {
      grid.replaceChildren();
      roles.forEach((r) => {
        const isMine = myRoles.has(r.id);
        const permsWrap = el("div", { className: "chip-row" });
        (r.permissions || []).slice(0, 12).forEach((p) => {
          permsWrap.append(
            el("span", { className: "saved-tier-pill", text: p })
          );
        });
        grid.append(
          el("div", { className: `rbac-role-card${isMine ? " is-mine" : ""}` }, [
            el("div", { className: "title-row" }, [
              el("strong", { text: r.name }),
              isMine
                ? el("span", { className: "badge badge-ok", text: "ACTIVE FOR YOU" })
                : null,
              isGcpIamMode
                ? el("span", {
                    className: r.gcp_iam_provisioned
                      ? "badge badge-info"
                      : "badge badge-warn",
                    text: r.gcp_iam_provisioned
                      ? "PROVISIONED IN GCP IAM"
                      : "NOT PROVISIONED",
                  })
                : null,
            ]),
            el("div", {
              className: "cell-sub mono",
              text: `${r.gcp_iam_role_id || r.id}`,
            }),
            el("div", {
              className: "cell-sub mono",
              text: `Functional ID: ${r.id} · DB Secret: ${r.db_secret_role || "BACKUP_MONITOR"}`,
            }),
            el("p", { text: r.summary || "" }),
            permsWrap,
          ])
        );
      });
    }

    // 3. Active Role Bindings Table
    const tbody = $("rbac-bindings-tbody");
    if (tbody) {
      tbody.replaceChildren();
      if (!bindings.length) {
        tbody.append(
          el("tr", {}, [
            el("td", {
              colspan: "6",
              className: "empty-cell",
              text: isGcpIamMode
                ? "No mapped GCP IAM bindings found on this project yet. Use the generator above to bind users or Google Groups to sapRecoveryOperator / sapBackupOperator in GCP IAM."
                : "No custom role bindings yet. Use the form above to grant least-privilege roles.",
            }),
          ])
        );
      } else {
        const canManage = hasPermission("rbac.manage");
        bindings.forEach((b) => {
          const st = String(b.status || "active").toLowerCase();
          const stCls =
            st === "active"
              ? "badge badge-ok"
              : st === "expired" || st === "scheduled"
              ? "badge badge-warn"
              : "badge badge-err";
          const isGcpRow = b.source === "gcp_iam";
          const isEnv = String(b.binding_id || "").startsWith("env-");

          let actionEl;
          if (isGcpRow && !canWriteDirectly) {
            const copyRevBtn = el("button", {
              type: "button",
              className: "btn btn-ghost btn-xs",
              text: "Copy Revoke CLI",
            });
            copyRevBtn.addEventListener("click", () => {
              const cond = b.iam_condition;
              const condArg = cond && cond.expression
                ? `--condition='expression=${cond.expression},title=${cond.title || ""},description=${cond.description || ""}'`
                : "--condition=None";
              const cmd = `gcloud projects remove-iam-policy-binding ${b.gcp_project_id || getActiveAiHubProject()} --member="${b.iam_member || `${b.subject_type}:${b.subject}`}" --role="${b.gcp_iam_role || ""}" ${condArg}`;
              if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(cmd).then(
                  () => showToast("Copied gcloud IAM revoke command.", "ok"),
                  () => showToast(cmd, "info")
                );
              } else {
                showToast(cmd, "info");
              }
            });
            actionEl = copyRevBtn;
          } else {
            const revBtn = el("button", {
              type: "button",
              className: "btn btn-ghost btn-xs",
              text: isEnv ? "Env Managed" : "Revoke",
            });
            revBtn.disabled = isEnv || !canManage || st === "revoked";
            if (!revBtn.disabled) {
              revBtn.addEventListener("click", () =>
                revokeRbacBinding(b.binding_id)
              );
            }
            actionEl = revBtn;
          }

          tbody.append(
            el("tr", {}, [
              el("td", {}, [
                el("strong", {
                  className: "mono",
                  text: b.iam_member || b.subject || "",
                }),
                el("div", {
                  className: "cell-sub",
                  text: `${String(b.subject_type || "user").toUpperCase()}${
                    b.note ? ` · ${b.note}` : ""
                  }`,
                }),
              ]),
              el("td", {}, [
                el(
                  "div",
                  { className: "chip-row" },
                  (b.roles || []).map((rn) =>
                    el("span", { className: "badge badge-info", text: rn })
                  )
                ),
                b.gcp_iam_role
                  ? el("div", {
                      className: "cell-sub mono",
                      text: b.gcp_iam_role,
                    })
                  : null,
              ]),
              el("td", {}, [
                el("div", {
                  className: "mono",
                  text: `SIDs: ${(b.sids || ["*"]).join(", ")}`,
                }),
                el("div", {
                  className: "cell-sub mono",
                  text: `Projects: ${(b.projects || ["*"]).join(", ")}`,
                }),
              ]),
              el("td", {}, [
                el("span", { className: stCls, text: st.toUpperCase() }),
                b.expires_at_utc
                  ? el("div", {
                      className: "cell-sub mono",
                      text: `JIT Exp: ${b.expires_at_utc}`,
                    })
                  : null,
              ]),
              el("td", {}, [
                el("div", {
                  className: "mono",
                  text: isGcpRow ? "GCP IAM (v3)" : b.granted_by || "—",
                }),
                el("div", {
                  className: "cell-sub mono",
                  text: b.iam_binding_kind || b.granted_at_utc || "",
                }),
              ]),
              el("td", {}, [actionEl]),
            ])
          );
        });
      }
    }
  }

  async function generateGcpIamSnippet() {
    const btn = $("btn-rbac-generate-iam");
    const subject = ($("rbac-subject") && $("rbac-subject").value.trim()) || "";
    const subjectType =
      ($("rbac-subject-type") && $("rbac-subject-type").value) || "user";
    const sidsRaw = ($("rbac-sids") && $("rbac-sids").value.trim()) || "*";
    const sids = sidsRaw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const expires = ($("rbac-expires") && $("rbac-expires").value.trim()) || "";
    const roles = Array.from(
      document.querySelectorAll("[data-rbac-role-cb]:checked")
    ).map((cb) => cb.value);

    if (!subject || !roles.length) {
      showToast(
        "Enter a principal email/domain and select at least one GCP Custom IAM role.",
        "warn"
      );
      return;
    }
    setBusy(btn, true, "Generating...");
    try {
      const results = await Promise.all(
        roles.map((roleId) =>
          apiRequest("/api/enterprise/rbac/iam-snippet", {
            method: "POST",
            body: {
              gcp_project_id: getActiveAiHubProject(),
              subject_type: subjectType,
              subject,
              role_id: roleId,
              sids: sids.length ? sids : ["*"],
              expires_at_utc: expires,
            },
          })
        )
      );
      const gcloudBlock = results
        .map((r) => (r.snippet ? r.snippet.gcloud_grant : ""))
        .filter(Boolean)
        .join("\n\n");
      const tfBlock = results
        .map((r) => (r.snippet ? r.snippet.terraform_hcl : ""))
        .filter(Boolean)
        .join("\n");

      const makeCopyCard = (title, codeText) => {
        const copyBtn = el("button", {
          type: "button",
          className: "btn btn-ghost btn-xs",
          text: "Copy",
        });
        copyBtn.addEventListener("click", () => {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(codeText).then(
              () => showToast(`Copied ${title}.`, "ok"),
              () => showToast("Clipboard blocked by browser.", "warn")
            );
          }
        });
        return el("div", { className: "rbac-code-card" }, [
          el("div", { className: "rbac-code-head" }, [
            el("strong", { text: title }),
            copyBtn,
          ]),
          el("pre", { className: "rbac-code-pre mono", text: codeText }),
        ]);
      };

      const box = $("rbac-iam-snippet-box");
      if (box) {
        box.classList.remove("hidden");
        box.replaceChildren(
          el("div", { className: "callout callout-info" }, [
            el("strong", {
              text: "Run in Cloud Shell / Terraform — Console auto-syncs from GCP IAM within 30s (or click Sync GCP IAM Now).",
            }),
          ]),
          makeCopyCard("gcloud CLI (Native GCP IAM Grant)", gcloudBlock),
          makeCopyCard("Terraform HCL (google_project_iam_member)", tfBlock)
        );
      }
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  async function saveRbacBinding(event) {
    event.preventDefault();
    const btn = $("btn-rbac-save-binding");
    const subject = ($("rbac-subject") && $("rbac-subject").value.trim()) || "";
    const subjectType =
      ($("rbac-subject-type") && $("rbac-subject-type").value) || "user";
    const sidsRaw = ($("rbac-sids") && $("rbac-sids").value.trim()) || "*";
    const sids = sidsRaw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const expires = ($("rbac-expires") && $("rbac-expires").value.trim()) || "";
    const note = ($("rbac-note") && $("rbac-note").value.trim()) || "";
    const roles = Array.from(
      document.querySelectorAll("[data-rbac-role-cb]:checked")
    ).map((cb) => cb.value);

    if (!subject || !roles.length) {
      showToast("Enter a user/group email and select at least one role.", "warn");
      return;
    }
    setBusy(btn, true, "Saving...");
    try {
      const res = await apiRequest("/api/enterprise/rbac/bindings", {
        method: "POST",
        body: {
          gcp_project_id: getActiveAiHubProject(),
          subject_type: subjectType,
          subject,
          roles,
          projects: [getActiveAiHubProject() || "*"],
          sids: sids.length ? sids : ["*"],
          expires_at_utc: expires,
          note,
        },
      });
      state.aiHub.rbacBindings = res.bindings || [];
      if ($("rbac-subject")) {
        $("rbac-subject").value = "";
      }
      if ($("rbac-note")) {
        $("rbac-note").value = "";
      }
      document
        .querySelectorAll("[data-rbac-role-cb]")
        .forEach((cb) => {
          cb.checked = false;
        });
      renderEnterpriseRbac();
      showToast(`Saved role binding for ${subject} (${roles.join(", ")}).`, "ok");
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  async function revokeRbacBinding(bindingId) {
    try {
      const res = await apiRequest("/api/enterprise/rbac/bindings/revoke", {
        method: "POST",
        body: {
          gcp_project_id: getActiveAiHubProject(),
          binding_id: bindingId,
        },
      });
      state.aiHub.rbacBindings = res.bindings || [];
      renderEnterpriseRbac();
      showToast(`Revoked role binding '${bindingId}'.`, "ok");
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function runRbacPolicyCheck(event) {
    event.preventDefault();
    const btn = $("btn-rbac-check");
    const email = ($("rbac-check-email") && $("rbac-check-email").value.trim()) || "";
    const perm = ($("rbac-check-perm") && $("rbac-check-perm").value) || "restore.execute";
    const sid = ($("rbac-check-sid") && $("rbac-check-sid").value.trim().toUpperCase()) || "";
    if (!email) {
      showToast("Enter a user email to evaluate.", "warn");
      return;
    }
    setBusy(btn, true, "Checking...");
    try {
      const res = await apiRequest("/api/enterprise/rbac/check", {
        method: "POST",
        body: {
          gcp_project_id: getActiveAiHubProject(),
          subject_email: email,
          permission: perm,
          sid,
        },
      });
      const box = $("rbac-check-result");
      const dec = res.decision || {};
      const allowed = Boolean(dec.allowed);
      if (box) {
        box.classList.remove("hidden");
        box.replaceChildren(
          el("div", { className: allowed ? "callout callout-ok" : "callout callout-err" }, [
            el("strong", {
              text: allowed
                ? `ALLOWED — ${email} can execute '${perm}'${sid ? ` on ${sid}` : ""}`
                : `403 DENIED — ${email} CANNOT execute '${perm}'${sid ? ` on ${sid}` : ""}`,
            }),
            el("div", { className: "cell-sub", text: dec.reason || "" }),
            el("div", {
              className: "cell-sub mono",
              text: `Source: ${res.rbac_source || "gcp_iam"} · Actor Roles: ${(dec.actor_roles || []).join(", ") || "none"} · Required Role(s): ${(dec.required_roles || []).join(", ") || "platform_super_admin"}`,
            }),
            dec.matched_gcp_iam_role
              ? el("div", {
                  className: "cell-sub mono",
                  text: `Matched GCP IAM Role: ${dec.matched_gcp_iam_role}`,
                })
              : Array.isArray(dec.required_gcp_iam_roles) &&
                dec.required_gcp_iam_roles.length
              ? el("div", {
                  className: "cell-sub mono",
                  text: `Grant in GCP IAM: ${dec.required_gcp_iam_roles.join(" or ")}`,
                })
              : null,
          ])
        );
      }
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  /* ------------------------------------------------------------------ */
  /* Enterprise Protection Suite (100% Deterministic · 0 LLM Tokens)    */
  /* ------------------------------------------------------------------ */

  function setProtectionSubtab(subtab) {
    const clean = ["vault", "compliance", "hooks"].includes(subtab)
      ? subtab
      : "vault";
    state.protection.activeSubtab = clean;
    if (state.activeTab === "protection") {
      syncUrlToCurrentView();
    }
    document.querySelectorAll("[data-prot-tab]").forEach((btn) => {
      const act = btn.getAttribute("data-prot-tab") === clean;
      btn.classList.toggle("is-active", act);
      btn.setAttribute("aria-selected", act ? "true" : "false");
    });
    ["vault", "compliance", "hooks"].forEach((k) => {
      const pane = $(`prot-view-${k}`);
      if (pane) {
        pane.classList.toggle("hidden", k !== clean);
      }
    });
    if (clean === "vault") {
      loadLegalHolds({ forceSync: false });
    }
    if (clean === "hooks") {
      loadCustomHooks({ forceSync: false });
    }
  }

  async function loadProtectionTemplates() {
    if (!state.authenticated) {
      return;
    }
    try {
      const res = await apiRequest("/api/enterprise/sla-templates", { method: "GET" });
      state.protection.templates = Array.isArray(res.templates) ? res.templates : [];
      renderProtectionTemplates();
    } catch (_err) {
      // Non-blocking
    }
  }

  function applySlaTemplateToWizard(tpl) {
    if (!tpl) {
      return;
    }
    if ($("cfg-strategy") && tpl.recommended_strategy) {
      $("cfg-strategy").value = tpl.recommended_strategy;
      $("cfg-strategy").dispatchEvent(new Event("change"));
    }
    if ($("cfg-daily-ret") && tpl.daily_retention_days !== undefined) {
      $("cfg-daily-ret").value = String(tpl.daily_retention_days);
    }
    if ($("cfg-weekly-ret") && tpl.weekly_retention_weeks !== undefined) {
      $("cfg-weekly-ret").value = String(tpl.weekly_retention_weeks);
    }
    if ($("cfg-monthly-ret") && tpl.monthly_retention_months !== undefined) {
      $("cfg-monthly-ret").value = String(tpl.monthly_retention_months);
    }
    if ($("cfg-log-ret") && tpl.log_retention_days !== undefined) {
      $("cfg-log-ret").value = String(tpl.log_retention_days);
    }
    switchTab("configure");
    showToast(`Applied SLA template '${tpl.name}' to Backup Policy Wizard.`, "ok");
  }

  function renderProtectionTemplates() {
    const grid = $("prot-templates-grid");
    if (!grid) {
      return;
    }
    grid.replaceChildren();
    const list = state.protection.templates || [];
    if (!list.length) {
      grid.append(el("p", { className: "muted-text", text: "No SLA templates loaded." }));
      return;
    }
    list.forEach((tpl) => {
      const applyBtn = el("button", {
        type: "button",
        className: "btn btn-secondary btn-xs",
        text: "Apply to Backup Wizard",
      });
      applyBtn.addEventListener("click", () => applySlaTemplateToWizard(tpl));

      grid.append(
        el("div", { className: "rbac-role-card" }, [
          el("div", { className: "title-row" }, [
            el("strong", { text: tpl.name }),
            el("span", { className: "badge badge-info", text: tpl.tier || "SLA" }),
          ]),
          el("div", {
            className: "cell-sub mono",
            text: `${tpl.strategy_label || tpl.recommended_strategy} · RPO: ${tpl.rpo_log_minutes}m log / ${tpl.rpo_full_hours}h full · RTO: ${tpl.rto_target_minutes}m`,
          }),
          el("div", {
            className: "chip-row",
          }, [
            el("span", { className: "saved-tier-pill", text: `Daily ${tpl.daily_retention_days}d` }),
            el("span", { className: "saved-tier-pill", text: `Weekly ${tpl.weekly_retention_weeks}w` }),
            el("span", { className: "saved-tier-pill", text: `Log ${tpl.log_retention_days}d` }),
            tpl.require_worm_lock
              ? el("span", { className: "badge badge-ok", text: "WORM Lock" })
              : null,
            tpl.require_cross_region_vault
              ? el("span", { className: "badge badge-ok", text: "Cross-Region DR" })
              : null,
          ]),
          el("p", { text: tpl.summary || "" }),
          el("div", { className: "row-actions" }, [applyBtn]),
        ])
      );
    });
  }

  async function runProtectionDriftCheck() {
    const btn = $("btn-prot-check-drift");
    setBusy(btn, true, "Checking...");
    try {
      const res = await apiRequest("/api/enterprise/sla-templates/drift", {
        method: "POST",
        body: { gcp_project_id: getActiveAiHubProject() },
      });
      state.protection.lastDrift = res;
      if ($("prot-drift-meta")) {
        $("prot-drift-meta").textContent = `Policy Compliance: ${res.policy_compliance_pct}% (${res.in_sync_count}/${res.evaluated_count} in sync, ${res.drifted_count} drifted) · Checked ${res.evaluated_at_utc} (0 LLM tokens)`;
      }
      const tbody = $("prot-drift-tbody");
      if (tbody) {
        tbody.replaceChildren();
        const items = res.items || [];
        if (!items.length) {
          tbody.append(
            el("tr", {}, [
              el("td", {
                colspan: "4",
                className: "empty-cell",
                text: "No saved database configurations found in this project yet.",
              }),
            ])
          );
        } else {
          items.forEach((it) => {
            const driftList = (it.drifts || []).map((d) =>
              el("div", {
                className: "cell-sub mono",
                text: `[${d.severity}] ${d.field}: actual=${d.actual} (expected ${d.expected})`,
              })
            );
            tbody.append(
              el("tr", {}, [
                el("td", {}, [
                  el("strong", { className: "mono", text: it.sid }),
                  el("div", { className: "cell-sub", text: it.db_engine }),
                ]),
                el("td", {}, [
                  el("div", { text: it.template_name }),
                  el("div", { className: "cell-sub mono", text: it.template_tier }),
                ]),
                el("td", {}, [
                  el("span", {
                    className: it.in_sync ? "badge badge-ok" : "badge badge-warn",
                    text: it.in_sync ? "IN SYNC" : `${it.drift_count} DRIFT(S)`,
                  }),
                ]),
                el("td", {}, driftList.length ? driftList : [el("span", { className: "muted-text", text: "Matches enterprise SLA template." })]),
              ])
            );
          });
        }
      }
      showToast(`Policy drift check complete (${res.policy_compliance_pct}% compliant · 0 tokens).`, "ok");
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  async function runProtection32110Audit() {
    const btn = $("btn-prot-run-32110");
    setBusy(btn, true, "Evaluating...");
    try {
      const res = await apiRequest("/api/enterprise/32110-audit", {
        method: "POST",
        body: { gcp_project_id: getActiveAiHubProject() },
      });
      state.protection.last32110 = res;
      if ($("prot-32110-badge")) {
        $("prot-32110-badge").textContent = `${res.fleet_32110_score || 0}/100`;
      }
      const box = $("prot-32110-results");
      if (box) {
        box.replaceChildren();
        const sids = res.sids || [];
        if (!sids.length) {
          box.append(el("p", { className: "muted-text", text: "No saved database policies found to score for 3-2-1-1-0 resilience." }));
        } else {
          sids.forEach((s) => {
            const c = s.checks || {};
            const mkPill = (label, ok) =>
              el("span", {
                className: ok ? "badge badge-ok" : "badge badge-err",
                text: `${ok ? "✓" : "✕"} ${label}`,
              });
            box.append(
              el("div", { className: "rbac-role-card" }, [
                el("div", { className: "title-row" }, [
                  el("strong", { className: "mono", text: `${s.sid} · Score ${s.score}/100` }),
                  el("span", {
                    className: s.score === 100 ? "badge badge-ok" : s.score >= 60 ? "badge badge-warn" : "badge badge-err",
                    text: s.grade,
                  }),
                  el("span", { className: "saved-tier-pill mono", text: `Bucket: ${s.bucket}` }),
                ]),
                el("div", { className: "chip-row" }, [
                  mkPill("3 Copies", c.three_copies),
                  mkPill("2 Tiers", c.two_tiers),
                  mkPill("1 Off-Site DR", c.one_offsite_dr),
                  mkPill("1 WORM / Hold", c.one_immutable_worm),
                  mkPill("0 DR Errors", c.zero_unverified_errors),
                ]),
                ...(s.gaps || []).map((g) =>
                  el("div", { className: "cell-sub", text: `Gap: ${g}` })
                ),
              ])
            );
          });
        }
      }
      showToast(`3-2-1-1-0 evaluation complete (Fleet Score: ${res.fleet_32110_score}/100 · 0 tokens).`, "ok");
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  async function askCopilotFix32110Gaps() {
    const data = state.protection.last32110;
    const prompt = data
      ? `Review this deterministic 3-2-1-1-0 resilience scorecard and provide a prioritized step-by-step remediation plan for any gaps (do not re-run tools):\n${JSON.stringify(data)}`
      : "Explain the best GCP architecture to achieve 100% 3-2-1-1-0 SAP HANA backup resilience with cross-region replication and GCS WORM Bucket Lock.";
    switchTab("aihub");
    setAiHubSubtab("copilot");
    await sendAiHubChat(prompt, { modelModeOverride: "fast" });
  }

  async function loadLegalHolds(opts) {
    if (!state.authenticated) {
      return;
    }
    const proj = getActiveAiHubProject();
    const qs = new URLSearchParams();
    if (proj) {
      qs.set("gcp_project_id", proj);
    }
    if (opts && opts.forceSync) {
      qs.set("force_sync", "true");
    }
    try {
      const res = await apiRequest(
        `/api/enterprise/legal-holds${qs.toString() ? `?${qs.toString()}` : ""}`,
        { method: "GET" }
      );
      state.protection.legalHolds = Array.isArray(res.holds) ? res.holds : [];
      renderLegalHolds();
    } catch (_err) {
      // Non-blocking
    }
  }

  function renderLegalHolds() {
    const tbody = $("prot-legal-holds-tbody");
    if (!tbody) {
      return;
    }
    tbody.replaceChildren();
    const holds = state.protection.legalHolds || [];
    if (!holds.length) {
      tbody.append(
        el("tr", {}, [
          el("td", { colspan: "4", className: "empty-cell", text: "No active recovery point legal holds." }),
        ])
      );
      return;
    }
    const canManage = hasPermission("governance.write");
    holds.forEach((h) => {
      const relBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-xs",
        text: "Release",
      });
      relBtn.disabled = !canManage;
      if (canManage) {
        relBtn.addEventListener("click", () => releaseLegalHold(h.hold_id));
      }
      tbody.append(
        el("tr", {}, [
          el("td", {}, [
            el("strong", { className: "mono", text: `${h.sid} · ${h.recovery_point_name}` }),
            el("div", { className: "cell-sub mono", text: h.recovery_point_type }),
          ]),
          el("td", {}, [
            el("div", { text: h.reason }),
            h.case_reference ? el("div", { className: "cell-sub mono", text: `Ref: ${h.case_reference}` }) : null,
          ]),
          el("td", {}, [
            el("div", { className: "mono", text: h.created_by }),
            el("div", { className: "cell-sub mono", text: h.created_at_utc }),
          ]),
          el("td", {}, [relBtn]),
        ])
      );
    });
  }

  async function placeLegalHold(event) {
    event.preventDefault();
    const btn = $("btn-prot-place-hold");
    setBusy(btn, true, "Placing...");
    try {
      const res = await apiRequest("/api/enterprise/legal-holds", {
        method: "POST",
        body: {
          gcp_project_id: getActiveAiHubProject(),
          sid: ($("lh-sid").value || "").trim().toUpperCase(),
          recovery_point_type: $("lh-type").value || "disk_snapshot",
          recovery_point_name: ($("lh-point-name").value || "").trim(),
          case_reference: ($("lh-case-ref").value || "").trim(),
          reason: ($("lh-reason").value || "").trim(),
        },
      });
      state.protection.legalHolds = res.holds || [];
      $("lh-point-name").value = "";
      $("lh-reason").value = "";
      renderLegalHolds();
      showToast("Placed immutable Legal Hold on recovery point.", "ok");
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  async function releaseLegalHold(holdId) {
    try {
      const res = await apiRequest("/api/enterprise/legal-holds/release", {
        method: "POST",
        body: { gcp_project_id: getActiveAiHubProject(), hold_id: holdId },
      });
      state.protection.legalHolds = res.holds || [];
      renderLegalHolds();
      showToast(`Released legal hold '${holdId}'.`, "ok");
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function loadMaintenanceWindows(opts) {
    if (!state.authenticated) {
      return;
    }
    const proj = getActiveAiHubProject();
    const qs = new URLSearchParams();
    if (proj) {
      qs.set("gcp_project_id", proj);
    }
    if (opts && opts.forceSync) {
      qs.set("force_sync", "true");
    }
    try {
      const res = await apiRequest(
        `/api/enterprise/maintenance-windows${qs.toString() ? `?${qs.toString()}` : ""}`,
        { method: "GET" }
      );
      state.protection.maintWindows = Array.isArray(res.windows) ? res.windows : [];
      renderMaintenanceWindows();
    } catch (_err) {
      // Non-blocking
    }
  }

  function renderMaintenanceWindows() {
    const tbody = $("prot-maint-tbody");
    if (!tbody) {
      return;
    }
    tbody.replaceChildren();
    const list = state.protection.maintWindows || [];
    if (!list.length) {
      tbody.append(
        el("tr", {}, [
          el("td", { colspan: "4", className: "empty-cell", text: "No maintenance blackout windows scheduled." }),
        ])
      );
      return;
    }
    const canEdit = hasPermission("config.save");
    list.forEach((w) => {
      const delBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-xs",
        text: "Cancel",
      });
      delBtn.disabled = !canEdit;
      if (canEdit) {
        delBtn.addEventListener("click", () => deleteMaintenanceWindow(w.window_id));
      }
      const st = String(w.status || "scheduled");
      const stCls = st === "active_now" ? "badge badge-warn" : st === "completed" ? "badge badge-neutral" : "badge badge-info";
      tbody.append(
        el("tr", {}, [
          el("td", {}, [
            el("strong", { className: "mono", text: (w.sids || ["*"]).join(", ") }),
            el("div", { className: "cell-sub", text: `${w.reason}${w.change_ticket ? ` · ${w.change_ticket}` : ""}` }),
          ]),
          el("td", {}, [
            el("div", { className: "mono", text: w.start_utc }),
            el("div", { className: "cell-sub mono", text: `to ${w.end_utc}` }),
          ]),
          el("td", {}, [el("span", { className: stCls, text: st.toUpperCase() })]),
          el("td", {}, [delBtn]),
        ])
      );
    });
  }

  async function createMaintenanceWindow(event) {
    event.preventDefault();
    const btn = $("btn-prot-create-maint");
    setBusy(btn, true, "Scheduling...");
    try {
      const sids = ($("mw-sids").value || "*")
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean);
      const res = await apiRequest("/api/enterprise/maintenance-windows", {
        method: "POST",
        body: {
          gcp_project_id: getActiveAiHubProject(),
          sids: sids.length ? sids : ["*"],
          start_utc: ($("mw-start").value || "").trim(),
          end_utc: ($("mw-end").value || "").trim(),
          reason: ($("mw-reason").value || "").trim(),
          change_ticket: ($("mw-ticket").value || "").trim(),
        },
      });
      state.protection.maintWindows = res.windows || [];
      $("mw-reason").value = "";
      renderMaintenanceWindows();
      showToast("Scheduled maintenance blackout window.", "ok");
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  async function deleteMaintenanceWindow(windowId) {
    try {
      const res = await apiRequest("/api/enterprise/maintenance-windows/delete", {
        method: "POST",
        body: { gcp_project_id: getActiveAiHubProject(), window_id: windowId },
      });
      state.protection.maintWindows = res.windows || [];
      renderMaintenanceWindows();
      showToast(`Cancelled maintenance window '${windowId}'.`, "ok");
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function generateAndDownloadCompliancePack() {
    const btn = $("btn-prot-generate-pack");
    setBusy(btn, true, "Generating...");
    try {
      const res = await apiRequest("/api/enterprise/compliance-pack", {
        method: "POST",
        body: { gcp_project_id: getActiveAiHubProject() },
      });
      const blob = new Blob([JSON.stringify(res, null, 2)], {
        type: "application/json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `sap-compliance-evidence-${res.evidence_pack_id || "pack"}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);

      const box = $("prot-pack-preview");
      if (box) {
        const p = res.pack || {};
        box.replaceChildren(
          el("div", { className: "callout callout-ok" }, [
            el("strong", { text: `Downloaded Signed Evidence Pack: ${res.evidence_pack_id}` }),
            el("div", { className: "cell-sub mono", text: `SHA-256: ${res.sha256}` }),
            el("div", {
              className: "cell-sub",
              text: `Policy Compliance: ${(p.policy_drift_summary && p.policy_drift_summary.policy_compliance_pct) ?? 100}% · 3-2-1-1-0 Score: ${(p.resilience_32110 && p.resilience_32110.fleet_32110_score) ?? 0}/100 · Active Legal Holds: ${(p.active_legal_holds || []).length} · 0 LLM Tokens`,
            }),
          ])
        );
      }
      showToast("Generated & downloaded SHA-256 checksummed Compliance Evidence Pack.", "ok");
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  async function loadCustomHooks(opts) {
    if (!state.authenticated) {
      return;
    }
    const proj = getActiveAiHubProject();
    const qs = new URLSearchParams();
    if (proj) {
      qs.set("gcp_project_id", proj);
    }
    if (opts && opts.forceSync) {
      qs.set("force_sync", "true");
    }
    try {
      const res = await apiRequest(
        `/api/enterprise/hooks${qs.toString() ? `?${qs.toString()}` : ""}`,
        { method: "GET" }
      );
      state.protection.hooks = Array.isArray(res.hooks) ? res.hooks : [];
      state.protection.hookBlueprints = Array.isArray(res.blueprints)
        ? res.blueprints
        : [];
      state.protection.hooksLoaded = true;
      renderCustomHooks();
      if (state.activeTab === "restore" && state.restoreWizardStep === 3) {
        renderRestoreHooksPicker();
      }
    } catch (_err) {
      // Non-blocking
    }
  }

  function getHooksForActivity(activity, sid) {
    const act = String(activity || "backup").toLowerCase();
    const sidU = String(sid || "").trim().toUpperCase();
    const all = (state.protection && state.protection.hooks) || [];
    const matching = all.filter((h) => {
      if (h.enabled === false) {
        return false;
      }
      const hAct = String(h.activity || "both").toLowerCase();
      if (hAct !== "both" && hAct !== act) {
        return false;
      }
      const hSid = String(h.sid || "").trim().toUpperCase();
      if (hSid && sidU && hSid !== sidU) {
        return false;
      }
      return true;
    });
    return {
      pre: matching.filter((h) => ["pre", "both"].includes(String(h.phase || "").toLowerCase())),
      post: matching.filter((h) => ["post", "both"].includes(String(h.phase || "").toLowerCase())),
    };
  }

  function buildHookSelectorSection({ activity, sid, selectedPre, selectedPost, onChange }) {
    const actLabel = activity === "restore" ? "Restore" : "Backup";
    const { pre, post } = getHooksForActivity(activity, sid);
    const preSet = new Set(Array.isArray(selectedPre) ? selectedPre : []);
    const postSet = new Set(Array.isArray(selectedPost) ? selectedPost : []);

    const wrap = el("div", { className: "stack-list" });
    if (!pre.length && !post.length) {
      const manageBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-xs",
        text: "Manage / Register Hooks",
      });
      manageBtn.addEventListener("click", () => {
        if ($("confirm-modal") && !$("confirm-modal").classList.contains("hidden")) {
          closeConfirmModal();
        }
        switchTab("protection");
        setProtectionSubtab("hooks");
      });
      wrap.append(
        el("div", { className: "callout callout-info" }, [
          el("span", {
            text: `No approved ${actLabel} hook scripts registered${sid ? ` for ${sid}` : ""} yet. Register allow-listed scripts under Backups -> 3-2-1-1-0, Compliance & Hooks -> 3. Custom Pre/Post Scripts to attach them here. `,
          }),
          manageBtn,
        ])
      );
      return wrap;
    }

    const emit = () => {
      if (typeof onChange === "function") {
        onChange(Array.from(preSet), Array.from(postSet));
      }
    };

    const makePhaseGroup = (title, items, targetSet) => {
      const group = el("div", { className: "stack-list" }, [
        el("strong", { text: title }),
      ]);
      if (!items.length) {
        group.append(
          el("span", { className: "muted-text", text: "None registered for this phase." })
        );
        return group;
      }
      items.forEach((h) => {
        const hid = String(h.hook_id || "");
        const cb = el("input", { type: "checkbox" });
        cb.checked = targetSet.has(hid);
        cb.addEventListener("change", () => {
          if (cb.checked) {
            targetSet.add(hid);
          } else {
            targetSet.delete(hid);
          }
          emit();
        });
        const label = el("label", { className: "check-line" }, [
          cb,
          el("span", {}, [
            el("strong", { text: h.name || hid }),
            el("span", {
              className: "muted-text mono",
              text: ` · ${h.script_path || ""} (${h.run_as_user || "sidadm"}, ${h.timeout_seconds || 300}s${h.abort_on_failure ? ", abort-on-fail" : ""})`,
            }),
          ]),
        ]);
        group.append(label);
      });
      return group;
    };

    wrap.append(
      el("div", { className: "form-grid" }, [
        makePhaseGroup(`Pre-${actLabel} Hook Scripts (Run Before ${actLabel})`, pre, preSet),
        makePhaseGroup(`Post-${actLabel} Hook Scripts (Run After ${actLabel})`, post, postSet),
      ])
    );
    return wrap;
  }

  function renderRestoreHooksPicker() {
    const container = $("res-hooks-picker-wrap");
    if (!container) {
      return;
    }
    const tgtSid =
      ($("res-tgt-sid") && $("res-tgt-sid").value.trim().toUpperCase()) ||
      ($("res-src-sid") && $("res-src-sid").value.trim().toUpperCase()) ||
      "";
    if (!state.protection.hooksLoaded) {
      loadCustomHooks({ forceSync: false });
    }
    container.replaceChildren(
      buildHookSelectorSection({
        activity: "restore",
        sid: tgtSid,
        selectedPre: state.restoreSelectedPreHooks || [],
        selectedPost: state.restoreSelectedPostHooks || [],
        onChange: (preIds, postIds) => {
          state.restoreSelectedPreHooks = preIds;
          state.restoreSelectedPostHooks = postIds;
        },
      })
    );
  }

  function renderCustomHooks() {
    const hooks = state.protection.hooks || [];
    const bps = state.protection.hookBlueprints || [];

    if ($("prot-hooks-badge")) {
      $("prot-hooks-badge").textContent = `${hooks.length} Approved`;
    }

    const bpGrid = $("prot-hook-blueprints");
    if (bpGrid) {
      bpGrid.replaceChildren();
      bps.forEach((bp) => {
        const useBtn = el("button", {
          type: "button",
          className: "btn btn-secondary btn-xs",
          text: "Use Blueprint",
        });
        useBtn.addEventListener("click", () => {
          if ($("hk-name")) $("hk-name").value = bp.name || "";
          if ($("hk-activity")) $("hk-activity").value = bp.activity || "restore";
          if ($("hk-phase")) $("hk-phase").value = bp.phase || "pre";
          if ($("hk-path")) $("hk-path").value = bp.script_path || "";
          if ($("hk-run-as")) $("hk-run-as").value = bp.run_as_user || "sidadm";
          if ($("hk-on-failure")) $("hk-on-failure").value = bp.on_failure || "abort";
          if ($("hk-timeout")) $("hk-timeout").value = String(bp.timeout_seconds || 300);
          if ($("hk-desc")) $("hk-desc").value = bp.description || "";
          showToast(`Loaded blueprint '${bp.name}' into registration form.`, "info");
        });
        bpGrid.append(
          el("div", { className: "rbac-role-card" }, [
            el("div", { className: "title-row" }, [
              el("strong", { text: bp.name }),
              el("span", {
                className: "badge badge-info",
                text: `${String(bp.phase || "pre").toUpperCase()} · ${String(bp.activity || "").toUpperCase()}`,
              }),
            ]),
            el("div", { className: "cell-sub mono", text: bp.script_path }),
            el("p", { text: bp.description || "" }),
            el("div", { className: "row-actions" }, [useBtn]),
          ])
        );
      });
    }

    const tbody = $("prot-hooks-tbody");
    if (!tbody) {
      return;
    }
    tbody.replaceChildren();
    if (!hooks.length) {
      tbody.append(
        el("tr", {}, [
          el("td", {
            colspan: "4",
            className: "empty-cell",
            text: "No custom hook scripts registered yet. Click a starter blueprint above or register your script.",
          }),
        ])
      );
      return;
    }
    const canManage = hasPermission("config.save");
    hooks.forEach((hk) => {
      const previewBtn = el("button", {
        type: "button",
        className: "btn btn-secondary btn-xs",
        text: "Dry-Run",
      });
      previewBtn.addEventListener("click", () => runCustomHookAdhoc(hk, true));

      const revBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-xs",
        text: "Revoke",
      });
      revBtn.disabled = !canManage;
      if (canManage) {
        revBtn.addEventListener("click", () => deleteCustomHook(hk.hook_id));
      }

      tbody.append(
        el("tr", {}, [
          el("td", {}, [
            el("strong", { text: hk.name }),
            el("div", { className: "cell-sub mono", text: hk.script_path }),
          ]),
          el("td", {}, [
            el("span", {
              className: "badge badge-info",
              text: `${String(hk.phase).toUpperCase()} · ${String(hk.activity).toUpperCase()}`,
            }),
            el("div", {
              className: "cell-sub mono",
              text: `SIDs: ${(hk.sids || ["*"]).join(", ")}`,
            }),
          ]),
          el("td", {}, [
            el("div", {
              className: "mono",
              text: `as ${hk.run_as_user} · ${hk.timeout_seconds}s`,
            }),
            el("div", {
              className: "cell-sub mono",
              text: `on_fail: ${hk.on_failure}${hk.sha256 ? " · SHA-256 Pinned" : ""}`,
            }),
          ]),
          el("td", {}, [el("div", { className: "row-actions" }, [previewBtn, revBtn])]),
        ])
      );
    });
  }

  async function saveCustomHook(event) {
    event.preventDefault();
    const btn = $("btn-prot-save-hook");
    setBusy(btn, true, "Saving...");
    try {
      const sids = ($("hk-sids").value || "*")
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean);
      const envRaw = ($("hk-env").value || "").trim();
      const safeEnv = {};
      if (envRaw) {
        envRaw.split(",").forEach((pair) => {
          const idx = pair.indexOf("=");
          if (idx > 0) {
            const k = pair.slice(0, idx).trim();
            const v = pair.slice(idx + 1).trim();
            if (k) {
              safeEnv[k] = v;
            }
          }
        });
      }
      const res = await apiRequest("/api/enterprise/hooks", {
        method: "POST",
        body: {
          gcp_project_id: getActiveAiHubProject(),
          name: ($("hk-name").value || "").trim(),
          activity: $("hk-activity").value || "restore",
          phase: $("hk-phase").value || "pre",
          script_path: ($("hk-path").value || "").trim(),
          sha256: ($("hk-sha256").value || "").trim(),
          run_as_user: $("hk-run-as").value || "sidadm",
          on_failure: $("hk-on-failure").value || "abort",
          timeout_seconds: Number($("hk-timeout").value || 300),
          sids: sids.length ? sids : ["*"],
          safe_env: safeEnv,
          description: ($("hk-desc").value || "").trim(),
        },
      });
      state.protection.hooks = res.hooks || [];
      renderCustomHooks();
      showToast(`Registered approved Zero-SSH script '${res.hook && res.hook.name}'.`, "ok");
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  async function deleteCustomHook(hookId) {
    try {
      const res = await apiRequest("/api/enterprise/hooks/delete", {
        method: "POST",
        body: { gcp_project_id: getActiveAiHubProject(), hook_id: hookId },
      });
      state.protection.hooks = res.hooks || [];
      renderCustomHooks();
      showToast(`Revoked custom hook '${hookId}'.`, "ok");
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function runCustomHookAdhoc(hk, dryRun) {
    const sid =
      ($("aihub-sid-filter") && $("aihub-sid-filter").value.trim().toUpperCase()) ||
      (state.savedConfigs && state.savedConfigs[0] && state.savedConfigs[0].sid) ||
      "PRD";
    const act = hk.activity === "both" ? "backup" : hk.activity;
    try {
      const res = await apiRequest("/api/enterprise/hooks/run", {
        method: "POST",
        body: {
          gcp_project_id: getActiveAiHubProject(),
          sid,
          activity: act,
          phase: hk.phase,
          hook_id: hk.hook_id,
          dry_run: Boolean(dryRun),
          user_confirmed: !dryRun,
        },
      });
      const box = $("prot-hook-run-output");
      if (box) {
        box.classList.remove("hidden");
        const execBtn = dryRun
          ? el("button", {
              type: "button",
              className: "btn btn-primary btn-xs",
              text: `Dispatch Live via Zero-SSH Pub/Sub (${sid})`,
            })
          : null;
        if (execBtn) {
          execBtn.addEventListener("click", () => runCustomHookAdhoc(hk, false));
        }
        box.replaceChildren(
          el("div", { className: "callout callout-info" }, [
            el("strong", {
              text: `${dryRun ? "Dry-Run Preview" : "Dispatched via Zero-SSH Pub/Sub"}: ${hk.name} (${sid})`,
            }),
            el("div", {
              className: "cell-sub mono",
              text: `Script: ${hk.script_path} · as ${hk.run_as_user} · timeout=${hk.timeout_seconds}s · on_failure=${hk.on_failure}`,
            }),
            execBtn ? el("div", { className: "row-actions" }, [execBtn]) : null,
          ])
        );
      }
      showToast(res.message || `Hook '${hk.name}' ${dryRun ? "previewed" : "dispatched"}.`, "ok");
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  function syncUrlToCurrentView() {
    if (!window.history || !window.history.replaceState) {
      return;
    }
    const qs = new URLSearchParams(window.location.search);
    qs.set("tab", state.activeTab || "overview");
    if (state.activeTab === "aihub" && state.aiHub && state.aiHub.activeSubtab) {
      qs.set("sub", state.aiHub.activeSubtab);
    } else if (
      state.activeTab === "protection" &&
      state.protection &&
      state.protection.activeSubtab
    ) {
      qs.set("sub", state.protection.activeSubtab);
    } else if (state.activeTab === "configure" && state.configureSubtab) {
      qs.set("sub", state.configureSubtab);
    } else if (
      state.activeTab === "rca" &&
      state.rcaWorkbench &&
      state.rcaWorkbench.workspaceMode
    ) {
      qs.set("sub", state.rcaWorkbench.workspaceMode);
    } else {
      qs.delete("sub");
    }
    qs.delete("audit");
    window.history.replaceState(null, "", `?${qs.toString()}`);
  }

  function switchTab(tabName) {
    state.activeTab = tabName;
    syncUrlToCurrentView();
    syncApprovalsAutoPoll();
    setMobileSidebarOpen(false);
    const isBackupsGroup = ["status", "configure", "protection"].includes(tabName);
    const segBar = $("backups-unified-nav");
    if (segBar) {
      segBar.classList.toggle("hidden", !isBackupsGroup);
    }
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      const isRailBackups = btn.id === "tab-status";
      const active = isRailBackups ? isBackupsGroup : btn.dataset.tab === tabName;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    ["overview", "aihub", "protection", "configure", "status", "restore", "rca"].forEach((name) => {
      const panel = $(`panel-${name}`);
      if (panel) {
        panel.classList.toggle("hidden", name !== tabName);
      }
    });
    updateEnterpriseHeader(tabName);
    if (tabName === "overview") {
      renderExecutiveOverview();
    }
    if (tabName === "protection" && state.authenticated) {
      if (!state.protection.templates.length) {
        loadProtectionTemplates();
      }
      loadLegalHolds({ forceSync: false });
    }
    if (tabName === "aihub" && state.authenticated) {
      if (!state.aiHub.skills.length) {
        loadEnterpriseSkills();
      }
      if (!state.aiHub.governancePolicy) {
        loadEnterpriseGovernance();
      }
      loadEnterpriseAiFinops({ forceSync: false });
    }
    if (tabName === "status" && state.authenticated && !state.statusInFlight) {
      if (!$("st-project").value.trim() && state.savedConfigs.length > 0) {
        $("st-project").value = state.savedConfigs[0].gcp_project_id || "";
      }
      if (!state.lastStatus && $("st-project").value.trim()) {
        refreshBackupStatus({ silent: true });
      }
    }
    if (tabName === "restore" && state.authenticated) {
      if (state.restoreViewMode === "archived_detail") {
        setRestoreViewMode("setup");
      }
      if (!state.restoreSourceManuallyPicked) {
        syncRestoreDefaultsFromSavedConfig();
      }
      renderRestoreSavedSystemPicks();
      if (state.restoreWizardStep === 3 && state.restoreBackupSource === "disk_snapshot") {
        loadProjectSnapshots({ autoSelectLatest: true });
      }
      loadRestoreArchives({ silent: true });
    }
    if (tabName === "rca" && state.authenticated) {
      const stProj = $("st-project").value.trim();
      if (stProj && !$("rca-project").value.trim()) {
        $("rca-project").value = stProj;
      }
      if (!state.lastRcaScan && !state.rcaInFlight) {
        scanFailedBackupsRca({ silent: true });
      }
      if (!state.rcaWorkbench.archivesLoaded) {
        loadRcaArchives({ silent: true });
      }
    }
    updateAutoRefreshLabels();
  }

  /* ------------------------------------------------------------------ */
  /* Accessible Custom Confirmation Modal                               */
  /* ------------------------------------------------------------------ */

  function openConfirmModal(config) {
    const overlay = $("confirm-modal");
    const titleEl = $("modal-title");
    const bodyEl = $("modal-body");
    const checksEl = $("modal-checks");
    const confirmBtn = $("btn-modal-confirm");

    titleEl.textContent = config.title || "Confirm Action";
    bodyEl.replaceChildren();
    (config.paragraphs || []).forEach((item) => {
      if (typeof item === "string") {
        bodyEl.append(el("p", { text: item }));
      } else if (item instanceof Node) {
        bodyEl.append(item);
      }
    });

    checksEl.replaceChildren();
    const checkInputs = [];
    (config.checks || []).forEach((chk, idx) => {
      const input = el("input", { type: "checkbox", id: `modal-chk-${idx}` });
      if (chk.defaultChecked) {
        input.checked = true;
      }
      checkInputs.push({ key: chk.key, input, required: Boolean(chk.required) });
      checksEl.append(
        el("label", { className: "modal-check-row" }, [
          input,
          el("span", { text: chk.label }),
        ])
      );
    });

    let typedInput = null;
    const typedCfg = config.typedConfirm || null;
    if (typedCfg && typedCfg.expected) {
      typedInput = el("input", {
        type: "text",
        id: "modal-typed-confirm",
        placeholder: typedCfg.placeholder || `Type ${typedCfg.expected} to confirm`,
        autocomplete: "off",
        spellcheck: "false",
      });
      checksEl.append(
        el("label", { className: "field" }, [
          el("span", { text: typedCfg.label || `Type ${typedCfg.expected} to confirm:` }),
          typedInput,
        ])
      );
    }

    const syncDisabled = () => {
      const checksOk = checkInputs.every((c) => !c.required || c.input.checked);
      const typedOk =
        !typedInput ||
        typedInput.value.trim().toUpperCase() ===
          String(typedCfg.expected || "").trim().toUpperCase();
      confirmBtn.disabled = !(checksOk && typedOk);
    };
    checkInputs.forEach((c) => c.input.addEventListener("change", syncDisabled));
    if (typedInput) {
      typedInput.addEventListener("input", syncDisabled);
    }
    syncDisabled();

    confirmBtn.textContent = config.confirmLabel || "Confirm & Execute";
    confirmBtn.className = config.danger ? "btn btn-danger" : "btn btn-primary";

    state.modalAction = async () => {
      const values = {};
      checkInputs.forEach((c) => {
        values[c.key] = c.input.checked;
      });
      if (typedInput && typedCfg) {
        values[typedCfg.key || "typed_confirm"] = typedInput.value.trim().toUpperCase();
      }
      closeConfirmModal();
      if (typeof config.onConfirm === "function") {
        await config.onConfirm(values);
      }
    };

    overlay.classList.remove("hidden");
  }

  function closeConfirmModal() {
    $("confirm-modal").classList.add("hidden");
    state.modalAction = null;
  }

  /* ------------------------------------------------------------------ */
  /* Cloud Logging Console Audit Trail Slide-Over Drawer                */
  /* ------------------------------------------------------------------ */

  function openAuditDrawer() {
    const backdrop = $("audit-backdrop");
    const drawer = $("audit-drawer");
    const btn = $("btn-audit-open");
    if (!backdrop || !drawer) {
      return;
    }
    backdrop.classList.remove("hidden");
    drawer.classList.remove("hidden");
    if (btn) {
      btn.setAttribute("aria-expanded", "true");
    }
    loadAuditLogs();
  }

  function closeAuditDrawer() {
    const backdrop = $("audit-backdrop");
    const drawer = $("audit-drawer");
    const btn = $("btn-audit-open");
    if (backdrop) {
      backdrop.classList.add("hidden");
    }
    if (drawer) {
      drawer.classList.add("hidden");
    }
    if (btn) {
      btn.setAttribute("aria-expanded", "false");
    }
  }

  function renderAuditEvents(res) {
    const list = $("audit-log-list");
    const meta = $("audit-drawer-meta");
    const link = $("link-audit-cloud-logging");
    if (!list) {
      return;
    }
    list.replaceChildren();

    const sourceLabel =
      res.source === "cloud_logging"
        ? "Cloud Logging (live)"
        : "In-Memory Buffer (local fallback)";
    if (meta) {
      meta.textContent = `Log: ${res.log_name || "sap_backup_console_audit"} · Source: ${sourceLabel} · ${res.count || 0} event(s)`;
    }
    if (link) {
      const url = String(res.cloud_logging_url || "");
      if (url.startsWith("https://console.cloud.google.com/")) {
        link.setAttribute("href", url);
        link.classList.remove("hidden");
      } else {
        link.setAttribute("href", "#");
        link.classList.add("hidden");
      }
    }

    const events = Array.isArray(res.events) ? res.events : [];
    if (!events.length) {
      list.append(
        el("p", {
          className: "muted-text",
          text: "No audit events match the selected filter and time window.",
        })
      );
      return;
    }

    events.forEach((ev) => {
      const actor = ev.actor || {};
      const action = ev.action || {};
      const target = ev.target || {};
      const outcome = ev.outcome || {};
      const reqCtx = ev.request_context || {};

      const outcomeRes = String(outcome.result || "UNKNOWN").toUpperCase();
      const sev = String(ev.severity || "INFO").toUpperCase();
      const tone =
        outcomeRes === "DENIED" ||
        outcomeRes === "BLOCKED" ||
        outcomeRes === "FAILED" ||
        outcomeRes === "ERROR" ||
        sev === "ERROR"
          ? "err"
          : outcomeRes === "APPROVAL_REQUIRED" ||
            outcomeRes === "VALIDATION_ERROR" ||
            outcomeRes === "REJECTED" ||
            sev === "WARNING"
          ? "warn"
          : outcomeRes === "SUCCESS"
          ? "ok"
          : "info";

      const cardClass =
        tone === "err"
          ? "audit-card is-err"
          : tone === "warn"
          ? "audit-card is-warn"
          : "audit-card";

      const targetBits = [];
      if (target.sid) {
        targetBits.push(`SID ${target.sid}`);
      }
      if (target.database) {
        targetBits.push(`DB ${target.database}`);
      }
      if (target.vm_hostname) {
        targetBits.push(`VM ${target.vm_hostname}`);
      }
      if (target.execution_mode) {
        targetBits.push(`Mode ${target.execution_mode}`);
      }
      if (target.plan_hash) {
        targetBits.push(`Plan ${target.plan_hash}`);
      }
      if (target.restore_job_id) {
        targetBits.push(`Restore ${target.restore_job_id}`);
      }
      if (target.pubsub_message_id) {
        targetBits.push(`Pub/Sub ${target.pubsub_message_id}`);
      }

      const detailText = outcome.error
        ? `Error: ${outcome.error}`
        : outcome.summary || `${action.http_method || ""} ${action.http_path || ""}`.trim();

      const actorLine = `${actor.email || "anonymous"} (${String(actor.role || "unknown").toUpperCase()} · ${actor.auth_mode || "unknown"})`;

      list.append(
        el("div", { className: cardClass }, [
          el("div", { className: "audit-card-head" }, [
            el("div", { className: "audit-card-meta" }, [
              el("strong", {
                className: "mono",
                text: action.name || action.http_path || "console.action",
              }),
              statusBadge(action.category || "GENERAL", "neutral"),
              action.is_mutating ? statusBadge("MUTATING", "warn") : null,
            ]),
            el("div", { className: "audit-card-meta" }, [
              statusBadge(`${outcomeRes} (${outcome.http_status || ""})`, tone),
            ]),
          ]),
          el("div", { className: "audit-card-meta" }, [
            el("span", { text: `User: ${actorLine}` }),
            el("span", {
              className: "mono",
              text: ev.timestamp_utc || "",
            }),
            typeof reqCtx.duration_ms === "number"
              ? el("span", { className: "mono", text: `${reqCtx.duration_ms}ms` })
              : null,
          ]),
          targetBits.length
            ? el("div", {
                className: "audit-card-meta mono",
                text: targetBits.join(" · "),
              })
            : null,
          detailText
            ? el("div", { className: "audit-card-detail", text: detailText })
            : null,
          el("div", {
            className: "audit-card-meta mono",
            text: `Audit ID: ${ev.audit_id || "—"} · Session: ${actor.session_id_hash || "—"}`,
          }),
        ])
      );
    });
  }

  async function loadAuditLogs() {
    const list = $("audit-log-list");
    const refreshBtn = $("btn-audit-refresh");
    if (!state.authenticated || !list) {
      return;
    }
    const project =
      ($("st-project") && $("st-project").value.trim()) ||
      ($("cfg-project") && $("cfg-project").value.trim()) ||
      state.defaultProjectId ||
      "";
    const category = ($("audit-filter-category") && $("audit-filter-category").value) || "";
    const sid = ($("audit-filter-sid") && $("audit-filter-sid").value.trim().toUpperCase()) || "";
    const hours = ($("audit-filter-hours") && $("audit-filter-hours").value) || "24";

    const params = new URLSearchParams();
    if (project) {
      params.set("gcp_project_id", project);
    }
    if (category) {
      params.set("category", category);
    }
    if (sid) {
      params.set("sid", sid);
    }
    params.set("lookback_hours", hours);
    params.set("limit", "50");

    setBusy(refreshBtn, true, "Loading...");
    list.replaceChildren(
      el("p", { className: "muted-text", text: "Querying Cloud Logging console audit trail..." })
    );
    try {
      const res = await apiRequest(`/api/audit/logs?${params.toString()}`, {
        method: "GET",
      });
      renderAuditEvents(res);
    } catch (err) {
      list.replaceChildren(
        el("div", { className: "callout callout-err", text: err.message })
      );
    } finally {
      setBusy(refreshBtn, false);
    }
  }

  /* ------------------------------------------------------------------ */
  /* TAB 1: Configure & Update Database Backup                          */
  /* ------------------------------------------------------------------ */

  async function loadProfiles() {
    try {
      const res = await apiRequest("/api/fleet/profiles", { method: "GET" });
      state.profiles = res.profiles || [];
    } catch (_err) {
      state.profiles = [];
    }
  }

  async function loadSavedConfigs(opts) {
    const forceSync = Boolean(opts && opts.forceSync);
    const proj =
      ($("cfg-project") && $("cfg-project").value.trim()) ||
      ($("st-project") && $("st-project").value.trim()) ||
      state.defaultProjectId ||
      "";
    const qs = new URLSearchParams();
    if (proj) {
      qs.set("gcp_project_id", proj);
    }
    if (forceSync) {
      qs.set("force_sync", "true");
    }
    try {
      const suffix = qs.toString() ? `?${qs.toString()}` : "";
      const res = await apiRequest(`/api/configs${suffix}`, { method: "GET" });
      state.savedConfigs = res.configs || [];
      renderSavedConfigs();
      renderRestoreSavedSystemPicks();
      renderExecutiveOverview();
      if (!state.cfgSubtabUserChosen) {
        setConfigureSubtab(state.savedConfigs.length > 0 ? "saved" : "wizard", {
          userTriggered: false,
        });
      }
    } catch (_err) {
      state.savedConfigs = [];
      renderSavedConfigs();
    }
  }

  const DB_ENGINE_LABELS = {
    hana: "SAP HANA",
    maxdb: "SAP MaxDB",
    ase: "SAP ASE",
    oracle: "Oracle",
    db2: "IBM Db2",
    mssql: "SQL Server",
  };

  const BACKUP_STRATEGY_SHORT = {
    backint_full_and_log: "Option A · Backint Full + Log",
    daily_snapshot_and_backint_log: "Option B · Disk Snapshot + Log",
    hybrid_weekly_backint_daily_snapshot_log: "Option C · Hybrid Backint + Snapshot",
    native_disk_gcs_purge: "Option D · Native Disk -> GCS -> Purge",
  };

  function savedConfigKey(rec) {
    if (!rec) {
      return "";
    }
    if (rec.config_id) {
      return String(rec.config_id);
    }
    const cfg = rec.config || {};
    const eng = String(rec.db_engine || cfg.db_engine || "hana").toLowerCase();
    const sid = String(rec.sid || cfg.sid || "").toUpperCase();
    const proj = String(rec.gcp_project_id || cfg.gcp_project_id || "");
    return `${proj}::${eng}::${sid}`;
  }

  function setConfigureSubtab(subtab, opts) {
    const clean = subtab === "wizard" ? "wizard" : "saved";
    state.cfgSubtab = clean;
    if (!opts || opts.userTriggered !== false) {
      state.cfgSubtabUserChosen = true;
    }
    const savedBtn = $("btn-cfg-subtab-saved");
    const wizBtn = $("btn-cfg-subtab-wizard");
    const savedCard = $("saved-configs-card");
    const wizCard = $("card-configure-wizard");
    const applyCard = $("card-apply-results");
    if (savedBtn) {
      savedBtn.classList.toggle("is-active", clean === "saved");
      savedBtn.setAttribute("aria-selected", clean === "saved" ? "true" : "false");
    }
    if (wizBtn) {
      wizBtn.classList.toggle("is-active", clean === "wizard");
      wizBtn.setAttribute("aria-selected", clean === "wizard" ? "true" : "false");
    }
    if (savedCard) {
      savedCard.classList.toggle("hidden", clean !== "saved");
    }
    if (wizCard) {
      wizCard.classList.toggle("hidden", clean !== "wizard");
    }
    if (applyCard && clean === "saved") {
      applyCard.classList.add("hidden");
    }
  }

  function normalizeSavedStatusBucket(rawStatus) {
    const st = String(rawStatus || "saved").toLowerCase();
    if (st === "applied" || st === "live_apply_completed") {
      return "applied";
    }
    if (st === "previewed") {
      return "previewed";
    }
    return "saved";
  }

  function getFilteredSavedConfigs() {
    const f = state.savedFilter;
    const q = String(f.search || "").trim().toLowerCase();
    return (state.savedConfigs || []).filter((rec) => {
      const cfg = rec.config || {};
      const eng = String(rec.db_engine || cfg.db_engine || "hana").toLowerCase();
      if (f.engine !== "all" && eng !== f.engine) {
        return false;
      }
      if (f.project !== "all" && String(rec.gcp_project_id || "") !== f.project) {
        return false;
      }
      if (f.status !== "all" && normalizeSavedStatusBucket(rec.status) !== f.status) {
        return false;
      }
      if (q) {
        const hay = [
          rec.sid,
          rec.gcp_project_id,
          eng,
          DB_ENGINE_LABELS[eng] || "",
          cfg.vm_hostname,
          cfg.secondary_vm_hostname,
          cfg.bucket_name,
          ...(rec.all_target_buckets || []),
          cfg.backup_strategy,
          BACKUP_STRATEGY_SHORT[cfg.backup_strategy] || "",
          cfg.staging_dir,
          rec.status,
          rec.saved_by,
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) {
          return false;
        }
      }
      return true;
    });
  }

  function cloneConfigIntoWizard(rec) {
    loadConfigIntoForm(rec);
    state.editingKey = "";
    $("cfg-sid").value = "";
    $("cfg-primary-vm").value = "";
    $("cfg-secondary-vm").value = "";
    $("cfg-topology-summary").textContent =
      "Cloned policy — enter the new SAP SID / DB Identifier and target VM(s)";
    $("cfg-form-heading").textContent =
      `Add New Database (Cloned from ${rec.sid})`;
    $("cfg-edit-badge").classList.add("hidden");
    if ($("cfg-subtab-edit-pill")) {
      $("cfg-subtab-edit-pill").classList.add("hidden");
    }
    $("btn-validate-plan").textContent = "Validate & Preview Backup Plan";
    setConfigureSubtab("wizard");
    setWizardStep(1);
    if ($("cfg-sid")) {
      $("cfg-sid").focus();
    }
    showToast(
      `Cloned backup policy from ${rec.sid}. Enter the new database SID & VM to add another database.`,
      "ok"
    );
  }

  function exportSelectedSavedConfigsJson() {
    const sel = state.savedFilter.selectedKeys;
    const chosen = (state.savedConfigs || []).filter((r) => sel.has(savedConfigKey(r)));
    if (!chosen.length) {
      showToast("Select at least one saved database configuration first.", "warn");
      return;
    }
    const blob = new Blob([JSON.stringify({ saved_configs: chosen }, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `sap-backup-configs-${chosen.length}db.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast(`Exported ${chosen.length} database configuration(s) as JSON.`, "ok");
  }

  function confirmBulkDeleteSavedConfigs() {
    const sel = state.savedFilter.selectedKeys;
    const chosen = (state.savedConfigs || []).filter((r) => sel.has(savedConfigKey(r)));
    if (!chosen.length) {
      return;
    }
    const labels = chosen
      .map((r) => {
        const eng = String(
          r.db_engine || (r.config && r.config.db_engine) || "hana"
        ).toUpperCase();
        return `${r.sid} (${eng})`;
      })
      .join(", ");
    openConfirmModal({
      title: `Delete ${chosen.length} Saved Database Configuration(s)`,
      confirmLabel: `Delete ${chosen.length} Configuration(s)`,
      paragraphs: [
        `Remove ${chosen.length} saved database configuration(s): ${labels}.`,
        "Writes tombstones to Cloud Logging so they stay removed; does not delete live GCS backups or Cloud Scheduler jobs.",
      ],
      checks: [],
      onConfirm: async () => {
        try {
          const res = await apiRequest("/api/configs/bulk-delete", {
            method: "POST",
            body: {
              items: chosen.map((r) => ({
                gcp_project_id: r.gcp_project_id,
                sid: r.sid,
                db_engine: String(
                  r.db_engine || (r.config && r.config.db_engine) || "hana"
                ).toLowerCase(),
              })),
            },
          });
          state.savedConfigs = res.saved_configs || [];
          state.savedFilter.selectedKeys.clear();
          if (state.editingKey && sel.has(state.editingKey)) {
            state.editingKey = "";
          }
          renderSavedConfigs();
          showToast(`Deleted ${chosen.length} saved database configuration(s).`, "ok");
        } catch (err) {
          showToast(err.message, "err");
        }
      },
    });
  }

  function renderSavedConfigs() {
    const all = state.savedConfigs || [];
    const box = $("saved-configs-list");
    const cnt = $("saved-configs-count");
    const filtMeta = $("saved-configs-filtered-meta");
    if (cnt) {
      cnt.textContent = String(all.length);
    }

    // Prune stale selected keys
    const validKeySet = new Set(all.map((r) => savedConfigKey(r)));
    Array.from(state.savedFilter.selectedKeys).forEach((k) => {
      if (!validKeySet.has(k)) {
        state.savedFilter.selectedKeys.delete(k);
      }
    });

    // Update KPI Summary Strip
    const appliedCnt = all.filter(
      (r) => normalizeSavedStatusBucket(r.status) === "applied"
    ).length;
    const draftCnt = all.length - appliedCnt;
    const engineCounts = {};
    const distinctProjects = new Set();
    all.forEach((r) => {
      const eng = String(
        r.db_engine || (r.config && r.config.db_engine) || "hana"
      ).toLowerCase();
      engineCounts[eng] = (engineCounts[eng] || 0) + 1;
      if (r.gcp_project_id) {
        distinctProjects.add(String(r.gcp_project_id));
      }
    });
    const coveredEngines = Object.keys(engineCounts);
    if ($("saved-kpi-total")) {
      $("saved-kpi-total").textContent = String(all.length);
    }
    if ($("saved-kpi-applied")) {
      $("saved-kpi-applied").textContent = String(appliedCnt);
    }
    if ($("saved-kpi-drafts")) {
      $("saved-kpi-drafts").textContent = String(draftCnt);
    }
    if ($("saved-kpi-engines")) {
      $("saved-kpi-engines").textContent = coveredEngines.length
        ? coveredEngines.map((e) => DB_ENGINE_LABELS[e] || e.toUpperCase()).join(", ")
        : "—";
    }

    // Sync Project Filter options dynamically
    const projSel = $("saved-project-filter");
    if (projSel) {
      const curProj = state.savedFilter.project || "all";
      const sortedProjs = Array.from(distinctProjects).sort();
      projSel.replaceChildren(
        el("option", { value: "all", text: `All Projects (${sortedProjs.length || 0})` }),
        ...sortedProjs.map((p) => el("option", { value: p, text: p }))
      );
      if (curProj !== "all" && !distinctProjects.has(curProj)) {
        state.savedFilter.project = "all";
      }
      projSel.value = state.savedFilter.project;
    }

    // Render Database Engine Filter Chips
    const chipWrap = $("saved-engine-chips");
    if (chipWrap) {
      chipWrap.replaceChildren();
      const chipOrder = ["all", "hana", "oracle", "db2", "ase", "maxdb", "mssql"];
      chipOrder.forEach((engKey) => {
        const count = engKey === "all" ? all.length : engineCounts[engKey] || 0;
        if (engKey !== "all" && count === 0 && state.savedFilter.engine !== engKey) {
          return;
        }
        const label = engKey === "all" ? "All Engines" : DB_ENGINE_LABELS[engKey] || engKey;
        const chip = el(
          "button",
          {
            type: "button",
            className:
              "saved-engine-chip" + (state.savedFilter.engine === engKey ? " is-active" : ""),
          },
          [
            el("span", { text: label }),
            el("span", { className: "saved-engine-chip-cnt", text: String(count) }),
          ]
        );
        chip.addEventListener("click", () => {
          state.savedFilter.engine = engKey;
          renderSavedConfigs();
        });
        chipWrap.append(chip);
      });
    }

    const filtered = getFilteredSavedConfigs();
    if (filtMeta) {
      filtMeta.textContent =
        filtered.length === all.length
          ? `${all.length} database${all.length === 1 ? "" : "s"}`
          : `${filtered.length} of ${all.length} databases`;
    }

    // Bulk action bar visibility
    const bulkBar = $("saved-bulk-bar");
    const bulkCnt = $("saved-bulk-count");
    const selSize = state.savedFilter.selectedKeys.size;
    if (bulkBar) {
      bulkBar.classList.toggle("hidden", selSize === 0);
    }
    if (bulkCnt) {
      bulkCnt.textContent = `${selSize} database${selSize === 1 ? "" : "s"} selected`;
    }

    box.replaceChildren();
    if (!all.length) {
      const addFirstBtn = el("button", {
        type: "button",
        className: "btn btn-primary btn-sm",
        text: "+ Configure First Database",
      });
      addFirstBtn.addEventListener("click", () => {
        resetConfigForm();
        setConfigureSubtab("wizard");
      });
      box.append(
        el("div", { className: "saved-empty-state" }, [
          el("strong", { text: "No saved database configurations yet" }),
          el("p", {
            className: "muted-text",
            text: "Use the 4-step Configuration Wizard to onboard one or more databases across SAP HANA, Oracle, IBM Db2, SAP ASE, SAP MaxDB, or SQL Server.",
          }),
          addFirstBtn,
        ])
      );
      return;
    }

    if (!filtered.length) {
      const clearFiltBtn = el("button", {
        type: "button",
        className: "btn btn-secondary btn-sm",
        text: "Clear Filters",
      });
      clearFiltBtn.addEventListener("click", () => {
        state.savedFilter.search = "";
        state.savedFilter.engine = "all";
        state.savedFilter.status = "all";
        state.savedFilter.project = "all";
        if ($("saved-search-input")) {
          $("saved-search-input").value = "";
        }
        if ($("saved-status-filter")) {
          $("saved-status-filter").value = "all";
        }
        if ($("saved-project-filter")) {
          $("saved-project-filter").value = "all";
        }
        renderSavedConfigs();
      });
      box.append(
        el("div", { className: "saved-empty-state" }, [
          el("strong", { text: "No databases match the active filters" }),
          el("p", {
            className: "muted-text",
            text: `Showing 0 of ${all.length} saved database configurations.`,
          }),
          clearFiltBtn,
        ])
      );
      return;
    }

    // Build Multi-Database Table
    const allFilteredSelected =
      filtered.length > 0 &&
      filtered.every((r) => state.savedFilter.selectedKeys.has(savedConfigKey(r)));
    const selectAllCb = el("input", {
      type: "checkbox",
      id: "saved-select-all",
      "aria-label": "Select all visible database configurations",
    });
    selectAllCb.checked = allFilteredSelected;
    selectAllCb.addEventListener("change", () => {
      filtered.forEach((r) => {
        const k = savedConfigKey(r);
        if (selectAllCb.checked) {
          state.savedFilter.selectedKeys.add(k);
        } else {
          state.savedFilter.selectedKeys.delete(k);
        }
      });
      renderSavedConfigs();
    });

    const thead = el("thead", {}, [
      el("tr", {}, [
        el("th", { className: "saved-check-col" }, [selectAllCb]),
        el("th", { text: "Database / SID" }),
        el("th", { text: "Hosts & Topology" }),
        el("th", { text: "Backup Strategy" }),
        el("th", { text: "Schedules & Retention" }),
        el("th", { text: "Target GCS Bucket(s)" }),
        el("th", { text: "Status & Updated" }),
        el("th", { text: "Actions" }),
      ]),
    ]);

    const tbody = el("tbody", {}, []);
    filtered.forEach((rec) => {
      const key = savedConfigKey(rec);
      const cfg = rec.config || {};
      const engCode = String(rec.db_engine || cfg.db_engine || "hana").toLowerCase();
      const engLabel = DB_ENGINE_LABELS[engCode] || engCode.toUpperCase();
      const strategyCode = String(cfg.backup_strategy || "backint_full_and_log");
      const strategyLabel = BACKUP_STRATEGY_SHORT[strategyCode] || strategyCode;
      const isOptD = strategyCode === "native_disk_gcs_purge";
      const isHa = Boolean(cfg.secondary_vm_hostname);

      const rowCb = el("input", {
        type: "checkbox",
        "aria-label": `Select ${rec.sid} (${engLabel})`,
      });
      rowCb.checked = state.savedFilter.selectedKeys.has(key);
      rowCb.addEventListener("change", () => {
        if (rowCb.checked) {
          state.savedFilter.selectedKeys.add(key);
        } else {
          state.savedFilter.selectedKeys.delete(key);
        }
        renderSavedConfigs();
      });

      const tierPills = [];
      if (cfg.daily_schedule_cron && Number(cfg.daily_full_retention_count || 0) > 0) {
        tierPills.push(`Daily ${cfg.daily_full_retention_count}d`);
      }
      if (cfg.weekly_schedule_cron && Number(cfg.weekly_full_retention_count || 0) > 0) {
        tierPills.push(`Weekly ${cfg.weekly_full_retention_count}w`);
      }
      if (cfg.monthly_schedule_cron && Number(cfg.monthly_full_retention_count || 0) > 0) {
        tierPills.push(`Monthly ${cfg.monthly_full_retention_count}m`);
      }
      if (cfg.log_retention_days && !isOptD) {
        tierPills.push(`Log ${cfg.log_retention_days}d`);
      }

      const bucketsList = (
        rec.all_target_buckets || (cfg.bucket_name ? [cfg.bucket_name] : [])
      )
        .filter(Boolean)
        .map((b) => "gs://" + String(b).replace(/^gs:\/\//, ""));

      const backupNowBtn = el("button", {
        type: "button",
        className: "btn btn-primary btn-xs",
        text: "Backup Now",
      });
      backupNowBtn.addEventListener("click", () => {
        if (rec.gcp_project_id) {
          $("st-project").value = rec.gcp_project_id;
        }
        openTriggerModal(rec.sid, "ALL", {
          gcp_project_id: rec.gcp_project_id,
          database_type: engLabel,
          engine_id: engCode,
          tenants: Array.isArray(rec.tenants) ? rec.tenants : [],
        });
      });

      const viewStatusBtn = el("button", {
        type: "button",
        className: "btn btn-secondary btn-xs",
        text: "Status",
      });
      viewStatusBtn.addEventListener("click", () => {
        if (rec.gcp_project_id) {
          $("st-project").value = rec.gcp_project_id;
        }
        if ($("st-sid-filter")) {
          $("st-sid-filter").value = "";
        }
        switchTab("status");
        refreshBackupStatus({ silent: false });
      });

      const editBtn = el("button", {
        type: "button",
        className: "btn btn-secondary btn-xs",
        text: "Edit",
      });
      editBtn.addEventListener("click", () => {
        loadConfigIntoForm(rec);
        setConfigureSubtab("wizard");
        setWizardStep(4);
        showToast(
          `Loaded saved configuration for ${rec.sid} (${engLabel}). Review or jump to any step to update.`,
          "ok"
        );
      });

      const cloneBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-xs",
        text: "Clone",
      });
      cloneBtn.addEventListener("click", () => cloneConfigIntoWizard(rec));

      const delBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-xs",
        text: "Delete",
      });
      delBtn.addEventListener("click", () => {
        openConfirmModal({
          title: `Delete Saved Configuration (${rec.sid} · ${engLabel})`,
          confirmLabel: "Delete Configuration",
          paragraphs: [
            `Remove saved configuration for ${rec.sid} (${engLabel}, project ${rec.gcp_project_id}) from Saved Configurations.`,
            "Persists a tombstone in Cloud Logging; does not delete live GCS backups or Cloud Scheduler jobs.",
          ],
          checks: [],
          onConfirm: async () => {
            try {
              const res = await apiRequest("/api/configs/delete", {
                method: "POST",
                body: {
                  gcp_project_id: rec.gcp_project_id,
                  sid: rec.sid,
                  db_engine: engCode,
                },
              });
              state.savedConfigs = res.saved_configs || [];
              state.savedFilter.selectedKeys.delete(key);
              if (state.editingKey === key) {
                state.editingKey = "";
              }
              renderSavedConfigs();
              showToast(`Deleted saved configuration for ${rec.sid} (${engLabel}).`, "ok");
            } catch (err) {
              showToast(err.message, "err");
            }
          },
        });
      });

      const tr = el(
        "tr",
        { className: state.editingKey === key ? "is-editing-row" : "" },
        [
          el("td", { className: "saved-check-col" }, [rowCb]),
          el("td", {}, [
            el("div", { className: "saved-db-cell-main" }, [
              el("div", { className: "saved-db-sid-row" }, [
                el("span", { className: "saved-db-sid mono", text: rec.sid }),
                statusBadge(engLabel, engCode === "hana" ? "info" : "neutral"),
              ]),
              el("div", { className: "cell-sub mono", text: rec.gcp_project_id || "—" }),
              Array.isArray(rec.tenants) && rec.tenants.length
                ? el("div", {
                    className: "cell-sub mono",
                    text: `DBs: ${rec.tenants.join(", ")}`,
                  })
                : null,
            ]),
          ]),
          el("td", {}, [
            el("div", { className: "saved-db-cell-main" }, [
              el("div", { className: "saved-db-sid-row" }, [
                el("span", { className: "mono", text: cfg.vm_hostname || "auto-resolve" }),
                statusBadge(isHa ? "HA" : "Standalone", isHa ? "ok" : "neutral"),
              ]),
              isHa
                ? el("div", {
                    className: "cell-sub mono",
                    text: `Secondary: ${cfg.secondary_vm_hostname}`,
                  })
                : null,
            ]),
          ]),
          el("td", {}, [
            el("div", { className: "saved-db-cell-main" }, [
              statusBadge(strategyLabel, isOptD ? "info" : "neutral"),
              isOptD
                ? el("div", {
                    className: "cell-sub mono",
                    text: `Disk: ${cfg.staging_dir || "/backup"} · keep ${cfg.disk_retention_count ?? 1} · <${cfg.max_disk_usage_pct || 85}%`,
                  })
                : null,
            ]),
          ]),
          el("td", {}, [
            el("div", { className: "saved-db-cell-main" }, [
              el(
                "div",
                { className: "saved-tier-pills" },
                tierPills.length
                  ? tierPills.map((t) =>
                      el("span", { className: "saved-tier-pill", text: t })
                    )
                  : [el("span", { className: "cell-sub", text: "Custom schedule" })]
              ),
              el("div", {
                className: "cell-sub",
                text: `TZ: ${cfg.timezone || "UTC"}`,
              }),
            ]),
          ]),
          el("td", {}, [
            el("div", { className: "saved-db-cell-main" }, [
              bucketsList.length
                ? el("span", { className: "mono", text: bucketsList[0] })
                : el("span", { className: "cell-sub", text: "Not set yet" }),
              bucketsList.length > 1
                ? el("div", {
                    className: "cell-sub mono",
                    text: `+${bucketsList.length - 1} more (${bucketsList.slice(1).join(", ")})`,
                  })
                : null,
            ]),
          ]),
          el("td", {}, [
            el("div", { className: "saved-db-cell-main" }, [
              statusBadge(rec.status || "saved", classifyTone(rec.status)),
              el("div", { className: "cell-sub mono", text: rec.updated_at_utc || "—" }),
            ]),
          ]),
          el("td", { className: "saved-actions-cell" }, [
            el("div", { className: "row-actions" }, [
              backupNowBtn,
              viewStatusBtn,
              editBtn,
              cloneBtn,
              delBtn,
            ]),
          ]),
        ]
      );
      tbody.append(tr);
    });

    box.append(el("table", { className: "saved-db-table" }, [thead, tbody]));
  }

  const WEEKDAY_NAMES = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
  ];

  function ordinalDay(n) {
    const num = Number(n) || 1;
    const mod100 = num % 100;
    if (mod100 >= 11 && mod100 <= 13) {
      return `${num}th`;
    }
    const mod10 = num % 10;
    if (mod10 === 1) return `${num}st`;
    if (mod10 === 2) return `${num}n` + "d";
    if (mod10 === 3) return `${num}rd`;
    return `${num}th`;
  }

  function parseTimeHHMM(val, fallbackHour, fallbackMin) {
    const m = /^(\d{1,2}):(\d{2})$/.exec(String(val || "").trim());
    if (!m) {
      return { hour: fallbackHour, min: fallbackMin };
    }
    const h = Math.max(0, Math.min(23, Number(m[1])));
    const mn = Math.max(0, Math.min(59, Number(m[2])));
    return { hour: h, min: mn };
  }

  function formatHHMM(hour, min) {
    return `${String(hour).padStart(2, "0")}:${String(min).padStart(2, "0")}`;
  }

  function syncHumanSchedulesToCron() {
    const dailyTime = $("cfg-daily-time") ? $("cfg-daily-time").value : "02:00";
    const dt = parseTimeHHMM(dailyTime, 2, 0);
    const dailyCron = `${dt.min} ${dt.hour} * * *`;
    if ($("cfg-daily-cron")) {
      $("cfg-daily-cron").value = dailyCron;
    }
    if ($("cfg-daily-cron-preview")) {
      $("cfg-daily-cron-preview").textContent =
        `Every day at ${formatHHMM(dt.hour, dt.min)} · Cron: ${dailyCron}`;
    }

    const weeklyDay = $("cfg-weekly-day") ? $("cfg-weekly-day").value : "0";
    const dow = Math.max(0, Math.min(6, Number(weeklyDay) || 0));
    const weeklyTime = $("cfg-weekly-time") ? $("cfg-weekly-time").value : "01:00";
    const wt = parseTimeHHMM(weeklyTime, 1, 0);
    const weeklyCron = `${wt.min} ${wt.hour} * * ${dow}`;
    if ($("cfg-weekly-cron")) {
      $("cfg-weekly-cron").value = weeklyCron;
    }
    if ($("cfg-weekly-cron-preview")) {
      $("cfg-weekly-cron-preview").textContent =
        `Every ${WEEKDAY_NAMES[dow]} at ${formatHHMM(wt.hour, wt.min)} · Cron: ${weeklyCron}`;
    }

    const monthlyDay = $("cfg-monthly-day") ? $("cfg-monthly-day").value : "1";
    const dom = Math.max(1, Math.min(28, Number(monthlyDay) || 1));
    const monthlyTime = $("cfg-monthly-time") ? $("cfg-monthly-time").value : "01:00";
    const mt = parseTimeHHMM(monthlyTime, 1, 0);
    const monthlyCron = `${mt.min} ${mt.hour} ${dom} * *`;
    if ($("cfg-monthly-cron")) {
      $("cfg-monthly-cron").value = monthlyCron;
    }
    if ($("cfg-monthly-cron-preview")) {
      $("cfg-monthly-cron-preview").textContent =
        `${ordinalDay(dom)} of every month at ${formatHHMM(mt.hour, mt.min)} · Cron: ${monthlyCron}`;
    }
  }

  function applyCronToHumanInputs(tier, cronExpr) {
    const parts = String(cronExpr || "").trim().split(/\s+/);
    const min = parts.length === 5 && /^\d+$/.test(parts[0]) ? Math.min(59, Math.max(0, Number(parts[0]))) : 0;
    const hour = parts.length === 5 && /^\d+$/.test(parts[1]) ? Math.min(23, Math.max(0, Number(parts[1]))) : tier === "daily" ? 2 : 1;
    const hhmm = formatHHMM(hour, min);
    if (tier === "daily") {
      if ($("cfg-daily-time")) $("cfg-daily-time").value = hhmm;
    } else if (tier === "weekly") {
      let dow = 0;
      if (parts.length === 5 && /^\d+$/.test(parts[4])) {
        dow = Number(parts[4]) % 7;
      }
      if ($("cfg-weekly-day")) $("cfg-weekly-day").value = String(dow);
      if ($("cfg-weekly-time")) $("cfg-weekly-time").value = hhmm;
    } else if (tier === "monthly") {
      let dom = 1;
      if (parts.length === 5 && /^\d+$/.test(parts[2])) {
        dom = Math.min(28, Math.max(1, Number(parts[2])));
      }
      if ($("cfg-monthly-day")) $("cfg-monthly-day").value = String(dom);
      if ($("cfg-monthly-time")) $("cfg-monthly-time").value = hhmm;
    }
    syncHumanSchedulesToCron();
  }

  function syncTierControls() {
    const dailyOn = $("tier-daily-enabled").checked;
    $("tier-card-daily").classList.toggle("is-disabled", !dailyOn);
    if ($("cfg-daily-time")) $("cfg-daily-time").disabled = !dailyOn;
    $("cfg-daily-cron").disabled = !dailyOn;
    $("cfg-daily-ret").disabled = !dailyOn;

    const weeklyOn = $("tier-weekly-enabled").checked;
    const weeklyDiff = $("cfg-weekly-bkt-mode").value === "different";
    $("tier-card-weekly").classList.toggle("is-disabled", !weeklyOn);
    if ($("cfg-weekly-day")) $("cfg-weekly-day").disabled = !weeklyOn;
    if ($("cfg-weekly-time")) $("cfg-weekly-time").disabled = !weeklyOn;
    $("cfg-weekly-cron").disabled = !weeklyOn;
    $("cfg-weekly-ret").disabled = !weeklyOn;
    $("cfg-weekly-bkt-mode").disabled = !weeklyOn;
    $("cfg-weekly-class").disabled = !weeklyOn;
    $("wrap-weekly-bkt").classList.toggle("hidden", !weeklyOn || !weeklyDiff);
    $("cfg-weekly-bkt").disabled = !weeklyOn || !weeklyDiff;
    $("badge-weekly-bkt").textContent = !weeklyOn
      ? "Disabled"
      : weeklyDiff
      ? "Different Bucket"
      : "Same Bucket";

    const monthlyOn = $("tier-monthly-enabled").checked;
    const monthlyDiff = $("cfg-monthly-bkt-mode").value === "different";
    $("tier-card-monthly").classList.toggle("is-disabled", !monthlyOn);
    if ($("cfg-monthly-day")) $("cfg-monthly-day").disabled = !monthlyOn;
    if ($("cfg-monthly-time")) $("cfg-monthly-time").disabled = !monthlyOn;
    $("cfg-monthly-cron").disabled = !monthlyOn;
    $("cfg-monthly-ret").disabled = !monthlyOn;
    $("cfg-monthly-bkt-mode").disabled = !monthlyOn;
    $("cfg-monthly-class").disabled = !monthlyOn;
    $("wrap-monthly-bkt").classList.toggle("hidden", !monthlyOn || !monthlyDiff);
    $("cfg-monthly-bkt").disabled = !monthlyOn || !monthlyDiff;
    $("badge-monthly-bkt").textContent = !monthlyOn
      ? "Disabled"
      : monthlyDiff
      ? "Different Bucket"
      : "Same Bucket";

    syncHumanSchedulesToCron();
  }

  function syncStrategyAndEngineControls(opts) {
    const userInitiated = Boolean(opts && opts.userInitiated);
    const engEl = $("cfg-db-engine");
    const stratEl = $("cfg-strategy");
    const wrapNative = $("wrap-native-disk-policy");
    if (!stratEl) {
      return;
    }
    const eng = engEl ? String(engEl.value || "hana").toLowerCase() : "hana";
    const nonHana = eng !== "hana";
    Array.from(stratEl.options || []).forEach((opt) => {
      if (opt.value !== "native_disk_gcs_purge") {
        opt.disabled = nonHana;
      }
    });
    if (nonHana && stratEl.value !== "native_disk_gcs_purge") {
      stratEl.value = "native_disk_gcs_purge";
    }
    const strategy = stratEl.value;
    const isOptB = strategy === "hybrid_weekly_backint_daily_snapshot_log";
    const isOptC = strategy === "daily_snapshot_and_backint_log";
    const isOptD = strategy === "native_disk_gcs_purge";

    if (wrapNative) {
      wrapNative.classList.toggle("hidden", !isOptD);
    }
    const stgInp = $("cfg-staging-dir");
    const retInp = $("cfg-disk-retention-count");
    const pctInp = $("cfg-max-disk-usage-pct");
    if (stgInp) stgInp.disabled = !isOptD;
    if (retInp) retInp.disabled = !isOptD;
    if (pctInp) pctInp.disabled = !isOptD;

    // Update Step 3 Tier labels, storage badges, and required toggles to match the selected option
    if ($("label-daily-policy")) {
      $("label-daily-policy").textContent =
        isOptB || isOptC
          ? "Daily Policy (HANA Disk Snapshot)"
          : isOptD
          ? "Daily Policy (Native SQL -> GCS)"
          : "Daily Policy (Backint Full)";
    }
    if ($("badge-daily-bkt")) {
      $("badge-daily-bkt").textContent =
        isOptB || isOptC ? "Compute Disk Snapshot" : "Primary Bucket";
    }
    if ($("hint-daily-policy")) {
      $("hint-daily-policy").textContent = isOptB
        ? "Option B runs daily HANA Disk Snapshots (hanadiskbackup) alongside weekly Backint full backups."
        : isOptC
        ? "Option C runs daily HANA Disk Snapshots (hanadiskbackup) with continuous Backint log backups."
        : isOptD
        ? "Option D runs native DB SQL backup to staging disk -> checksum-verified GCS copy -> old disk purge."
        : "Option A runs daily Backint full backups to the primary GCS bucket.";
    }
    if ($("label-weekly-policy")) {
      $("label-weekly-policy").textContent = isOptD
        ? "Weekly Policy (Native SQL -> GCS)"
        : isOptC
        ? "Weekly Policy (Optional Backint)"
        : "Weekly Policy (Backint Full)";
    }
    if ($("label-monthly-policy")) {
      $("label-monthly-policy").textContent = isOptD
        ? "Monthly Policy (Native SQL -> GCS)"
        : "Monthly Policy (Backint Full)";
    }

    if (userInitiated) {
      if (isOptB) {
        if ($("tier-daily-enabled")) $("tier-daily-enabled").checked = true;
        if ($("tier-weekly-enabled")) $("tier-weekly-enabled").checked = true;
        if ($("cfg-daily-ret") && Number($("cfg-daily-ret").value) < 1) {
          $("cfg-daily-ret").value = "14";
        }
        if ($("cfg-weekly-ret") && Number($("cfg-weekly-ret").value) < 1) {
          $("cfg-weekly-ret").value = "4";
        }
      } else if (isOptC) {
        if ($("tier-daily-enabled")) $("tier-daily-enabled").checked = true;
        if ($("cfg-daily-ret") && Number($("cfg-daily-ret").value) < 1) {
          $("cfg-daily-ret").value = "14";
        }
      }
      syncTierControls();
      renderWizardReviewSummary();
    }

    // Sync visual Step 2 Strategy Cards with #cfg-strategy and #cfg-db-engine
    document.querySelectorAll(".wizard-strategy-card").forEach((card) => {
      const cardStrat = card.getAttribute("data-strategy") || "";
      const blocked = nonHana && cardStrat !== "native_disk_gcs_purge";
      card.disabled = blocked;
      card.classList.toggle("is-active", cardStrat === stratEl.value);
    });
  }

  function syncRestoreDefaultsFromSavedConfig(sidHint, projectHint) {
    const configs = state.savedConfigs || [];
    if (!configs.length) {
      return;
    }
    const sidClean = String(
      sidHint || ($("res-src-sid") && $("res-src-sid").value) || ""
    )
      .trim()
      .toUpperCase();
    const projClean = String(
      projectHint ||
        ($("res-src-project") && $("res-src-project").value) ||
        ($("st-project") && $("st-project").value) ||
        ""
    ).trim();
    const rec =
      configs.find(
        (c) =>
          (!projClean || c.gcp_project_id === projClean) &&
          (!sidClean || c.sid === sidClean)
      ) || configs[0];
    if (!rec) {
      return;
    }
    const cfg = rec.config || {};
    const strategy = String(cfg.backup_strategy || "backint_full_and_log");
    const targetSrc =
      strategy === "hybrid_weekly_backint_daily_snapshot_log" ||
      strategy === "daily_snapshot_and_backint_log"
        ? "disk_snapshot"
        : "backint";
    // Never silently override the user's Backint vs Disk Snapshot selection from saved backup strategy.
    return;
  }

  function collectConfigureFormPayload() {
    syncHumanSchedulesToCron();
    const dailyOn = $("tier-daily-enabled").checked;
    const weeklyOn = $("tier-weekly-enabled").checked;
    const monthlyOn = $("tier-monthly-enabled").checked;
    const weeklyBkt =
      weeklyOn && $("cfg-weekly-bkt-mode").value === "different"
        ? cleanBucket($("cfg-weekly-bkt").value)
        : "";
    const monthlyBkt =
      monthlyOn && $("cfg-monthly-bkt-mode").value === "different"
        ? cleanBucket($("cfg-monthly-bkt").value)
        : "";
    return {
      gcp_project_id: $("cfg-project").value.trim(),
      sid: $("cfg-sid").value.trim().toUpperCase(),
      vm_hostname: $("cfg-primary-vm").value.trim(),
      secondary_vm_hostname: $("cfg-secondary-vm").value.trim(),
      bucket_name: cleanBucket($("cfg-bucket").value),
      db_engine: $("cfg-db-engine") ? $("cfg-db-engine").value : "hana",
      backup_strategy: $("cfg-strategy").value,
      staging_dir: ($("cfg-staging-dir") && $("cfg-staging-dir").value.trim()) || "/backup",
      disk_retention_count: $("cfg-disk-retention-count")
        ? Number($("cfg-disk-retention-count").value)
        : 1,
      max_disk_usage_pct: $("cfg-max-disk-usage-pct")
        ? Number($("cfg-max-disk-usage-pct").value)
        : 85,
      daily_schedule_cron: dailyOn ? $("cfg-daily-cron").value.trim() : "",
      daily_full_retention_count: dailyOn ? Number($("cfg-daily-ret").value) : 0,
      weekly_schedule_cron: weeklyOn ? $("cfg-weekly-cron").value.trim() : "",
      weekly_full_retention_count: weeklyOn ? Number($("cfg-weekly-ret").value) : 0,
      weekly_bucket_name: weeklyBkt,
      weekly_storage_class: weeklyOn ? $("cfg-weekly-class").value : "",
      monthly_schedule_cron: monthlyOn ? $("cfg-monthly-cron").value.trim() : "",
      monthly_full_retention_count: monthlyOn
        ? Number($("cfg-monthly-ret").value)
        : 0,
      monthly_bucket_name: monthlyBkt,
      monthly_storage_class: monthlyOn ? $("cfg-monthly-class").value : "",
      log_retention_days: Number($("cfg-log-ret").value) || 30,
      timezone: $("cfg-timezone").value.trim() || "UTC",
      scheduler_target: $("cfg-scheduler-target").value,
      alert_notification_channel: $("cfg-alert-channel").value.trim(),
      hdbuserstore_key: $("cfg-userstore").value.trim(),
      folder_prefix: $("cfg-prefix").value.trim(),
      create_bucket_if_missing: $("cfg-create-bucket").checked,
      bucket_location: $("cfg-bucket-loc").value.trim() || state.defaultRegion || "US",
      bucket_storage_class: $("cfg-bucket-class").value,
    };
  }

  function validateWizardStep(stepNum) {
    const p = collectConfigureFormPayload();
    if (stepNum === 1) {
      if (!p.gcp_project_id || !/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(p.gcp_project_id)) {
        showToast("Enter a valid GCP Project ID in Step 1 before continuing.", "warn");
        if ($("cfg-project")) $("cfg-project").focus();
        return false;
      }
      if (!p.sid || !/^[A-Za-z][A-Za-z0-9]{2}$/.test(p.sid)) {
        showToast("Enter a 3-character SAP SID / DB Identifier (e.g. HA7, PRD) in Step 1.", "warn");
        if ($("cfg-sid")) $("cfg-sid").focus();
        return false;
      }
    }
    if (stepNum === 2) {
      if (!p.bucket_name) {
        showToast("Enter a Primary GCS Bucket name (without gs://) in Step 2.", "warn");
        if ($("cfg-bucket")) $("cfg-bucket").focus();
        return false;
      }
      if (p.backup_strategy === "native_disk_gcs_purge" && !p.staging_dir.startsWith("/")) {
        showToast("Enter an absolute Local Disk Staging Directory (e.g. /backup) for Option D.", "warn");
        if ($("cfg-staging-dir")) $("cfg-staging-dir").focus();
        return false;
      }
    }
    if (stepNum === 3) {
      if (!p.daily_schedule_cron && !p.weekly_schedule_cron && !p.monthly_schedule_cron) {
        showToast("Enable at least one schedule tier (Daily, Weekly, or Monthly) in Step 3.", "warn");
        return false;
      }
      if (!p.log_retention_days || p.log_retention_days < 1) {
        showToast("Enter a valid Log Retention Days value (>= 1) in Step 3.", "warn");
        if ($("cfg-log-ret")) $("cfg-log-ret").focus();
        return false;
      }
    }
    return true;
  }

  function renderWizardReviewSummary() {
    const box = $("cfg-wizard-review-summary");
    if (!box) {
      return;
    }
    const p = collectConfigureFormPayload();
    const engineLabels = {
      hana: "SAP HANA",
      maxdb: "SAP MaxDB",
      ase: "SAP ASE (Sybase)",
      oracle: "Oracle Database",
      db2: "IBM Db2",
      mssql: "Microsoft SQL Server",
    };
    const stratLabels = {
      backint_full_and_log: "Option A: GCS Backint Full + Log",
      hybrid_weekly_backint_daily_snapshot_log: "Option B: Hybrid Backint + Snapshot",
      daily_snapshot_and_backint_log: "Option C: Daily Disk Snapshot + Log",
      native_disk_gcs_purge: "Option D: Native SQL Disk -> GCS -> Purge",
    };

    const makeCard = (title, stepToEdit, rows) => {
      const editJump = el("button", {
        type: "button",
        className: "btn btn-ghost btn-xs",
        text: "Edit",
      });
      editJump.addEventListener("click", () => setWizardStep(stepToEdit));
      return el("div", { className: "wizard-review-card" }, [
        el("div", { className: "wizard-review-card-head" }, [
          el("strong", { text: title }),
          editJump,
        ]),
        ...rows.map(([k, v]) =>
          el("div", { className: "wizard-review-row" }, [
            el("span", { text: k }),
            el("strong", { className: "mono", text: String(v || "—") }),
          ])
        ),
      ]);
    };

    const tiersDesc = [];
    if (p.daily_schedule_cron) {
      tiersDesc.push(`Daily (${p.daily_full_retention_count}d)`);
    }
    if (p.weekly_schedule_cron) {
      tiersDesc.push(`Weekly (${p.weekly_full_retention_count}w)`);
    }
    if (p.monthly_schedule_cron) {
      tiersDesc.push(`Monthly (${p.monthly_full_retention_count}m)`);
    }

    const storageRows = [
      ["Strategy", stratLabels[p.backup_strategy] || p.backup_strategy],
      ["Primary Bucket", p.bucket_name ? `gs://${p.bucket_name}` : "Not set"],
      ["Storage Class", `${p.bucket_storage_class} (${p.bucket_location || "US"})`],
    ];
    if (p.backup_strategy === "native_disk_gcs_purge") {
      storageRows.push([
        "Local Disk Staging",
        `${p.staging_dir} (keep ${p.disk_retention_count}, max ${p.max_disk_usage_pct}%)`,
      ]);
    }

    box.replaceChildren(
      makeCard("1. Target System", 1, [
        ["GCP Project", p.gcp_project_id || "Not set"],
        ["Database Type", engineLabels[p.db_engine] || p.db_engine],
        ["SAP SID / ID", p.sid || "Not set"],
        ["VM Host(s)", `${p.vm_hostname || "Auto-resolve"}${p.secondary_vm_hostname ? ` / ${p.secondary_vm_hostname}` : ""}`],
      ]),
      makeCard("2. Strategy & Storage", 2, storageRows),
      makeCard("3. Schedules & Alerts", 3, [
        ["Enabled Tiers", tiersDesc.join(", ") || "None"],
        ["Log Retention", `${p.log_retention_days} days (${p.timezone})`],
        ["Trigger Target", p.scheduler_target === "pubsub" ? "Pub/Sub Zero-SSH" : "HTTP Cloud Run"],
        ["Alert Channel", p.alert_notification_channel || "None configured"],
      ])
    );
  }

  async function loadProjectBuckets(projectId) {
    const proj = String(
      projectId || ($("cfg-project") && $("cfg-project").value) || state.defaultProjectId || ""
    ).trim();
    if (!proj || !state.authenticated) {
      return;
    }
    if (Array.isArray(state.projectBucketsByProject[proj])) {
      renderProjectBucketQuickPicks(state.projectBucketsByProject[proj]);
      return;
    }
    try {
      const res = await apiRequest(
        `/api/storage/buckets?gcp_project_id=${encodeURIComponent(proj)}`,
        { method: "GET" }
      );
      const buckets = Array.isArray(res.buckets) ? res.buckets : [];
      state.projectBucketsByProject[proj] = buckets;
      renderProjectBucketQuickPicks(buckets);
    } catch (_err) {
      // Non-blocking helper; manual entry still works
    }
  }

  function renderProjectBucketQuickPicks(buckets) {
    const dl = $("cfg-project-buckets-list");
    const wrap = $("cfg-project-buckets-wrap");
    const chips = $("cfg-project-buckets-chips");
    if (dl) {
      dl.replaceChildren(
        ...(buckets || []).map((b) => el("option", { value: b.name }))
      );
    }
    if (!wrap || !chips) {
      return;
    }
    chips.replaceChildren();
    const list = (buckets || []).slice(0, 12);
    list.forEach((b) => {
      const btn = el("button", {
        type: "button",
        className: "chip-btn",
        text: `gs://${b.name}${b.location ? ` (${b.location})` : ""}`,
      });
      btn.addEventListener("click", () => {
        if ($("cfg-bucket")) {
          $("cfg-bucket").value = b.name;
        }
        if (b.location && $("cfg-bucket-loc")) {
          $("cfg-bucket-loc").value = b.location;
        }
        if (b.storage_class && $("cfg-bucket-class")) {
          const validCls = ["STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"];
          const up = String(b.storage_class).toUpperCase();
          if (validCls.includes(up)) {
            $("cfg-bucket-class").value = up;
          }
        }
        showToast(`Selected existing bucket gs://${b.name}.`, "ok");
      });
      chips.append(btn);
    });
    wrap.classList.toggle("hidden", list.length === 0);
  }

  function setWizardStep(stepNum, opts) {
    const target = Math.max(1, Math.min(4, Number(stepNum) || 1));
    if (opts && opts.validateBeforeAdvance && target > state.wizardStep) {
      for (let s = state.wizardStep; s < target; s += 1) {
        if (!validateWizardStep(s)) {
          return;
        }
      }
    }
    state.wizardStep = target;
    for (let s = 1; s <= 4; s += 1) {
      const panel = $(`cfg-wizard-step-${s}`);
      if (panel) {
        panel.classList.toggle("hidden", s !== target);
      }
    }
    document.querySelectorAll("#cfg-wizard-stepper .wizard-step-btn").forEach((btn) => {
      const s = Number(btn.getAttribute("data-wiz-step")) || 1;
      btn.classList.toggle("is-active", s === target);
      btn.classList.toggle("is-complete", s < target);
      if (s === target) {
        btn.setAttribute("aria-current", "step");
      } else {
        btn.removeAttribute("aria-current");
      }
    });
    if (target === 2) {
      loadProjectBuckets();
    }
    if (target === 4) {
      renderWizardReviewSummary();
    }
  }

  function syncBackupStatusFromPayload(backupStatus, projectHint) {
    const proj =
      String(
        (backupStatus && backupStatus.gcp_project_id) || projectHint || ""
      ).trim();
    if (proj && $("st-project")) {
      $("st-project").value = proj;
    }
    if (
      backupStatus &&
      backupStatus.status === "success" &&
      Array.isArray(backupStatus.databases) &&
      backupStatus.databases.length > 0
    ) {
      state.lastStatus = backupStatus;
      renderBackupStatus(backupStatus);
      populateRestoreCatalogPicks(backupStatus.databases);
    }
  }

  async function saveConfigExplicitly(opts) {
    const addAnother = Boolean(opts && opts.addAnother);
    if (!validateWizardStep(1)) {
      setWizardStep(1);
      return;
    }
    const payload = collectConfigureFormPayload();
    const btns = Array.from(document.querySelectorAll(".btn-save-config-trigger"));
    btns.forEach((b) => setBusy(b, true, "Saving & Discovering DBs..."));
    hideToast();
    try {
      const res = await apiRequest("/api/configs/save", {
        method: "POST",
        body: payload,
      });
      if (Array.isArray(res.saved_configs)) {
        state.savedConfigs = res.saved_configs;
        state.editingKey = `${payload.gcp_project_id}::${payload.db_engine || "hana"}::${payload.sid}`;
        renderSavedConfigs();
      }
      if (res.backup_status) {
        syncBackupStatusFromPayload(res.backup_status, payload.gcp_project_id);
      }
      state.restoreSourceManuallyPicked = false;
      syncRestoreDefaultsFromSavedConfig(payload.sid, payload.gcp_project_id);
      const dbsFound = Array.isArray(res.discovered_databases)
        ? res.discovered_databases
        : [];
      const dbSummary = dbsFound.length
        ? ` · Identified ${dbsFound.length} DB(s): ${dbsFound.join(", ")} and synced to Backup Status tab (ready for ad-hoc backup)`
        : "";
      if (addAnother) {
        resetConfigForm();
        setConfigureSubtab("wizard");
        setWizardStep(1);
        if ($("cfg-sid")) {
          $("cfg-sid").value = "";
          $("cfg-sid").focus();
        }
        showToast(
          `Saved ${payload.sid}${dbSummary}. Ready to configure the next database.`,
          "ok"
        );
      } else {
        setConfigureSubtab("saved");
        showToast(
          `Saved ${payload.sid} (${DB_ENGINE_LABELS[payload.db_engine] || payload.db_engine})${dbSummary}.`,
          "ok"
        );
      }
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      btns.forEach((b) => setBusy(b, false));
    }
  }

  function loadConfigIntoForm(rec) {
    const cfg = rec.config || {};
    const engCode = String(rec.db_engine || cfg.db_engine || "hana").toLowerCase();
    state.editingKey = savedConfigKey(rec);
    $("cfg-form-heading").textContent =
      `Update Database Backup — ${rec.sid} (${DB_ENGINE_LABELS[engCode] || engCode.toUpperCase()})`;
    $("cfg-edit-badge").classList.remove("hidden");
    if ($("cfg-subtab-edit-pill")) {
      $("cfg-subtab-edit-pill").textContent = `Editing: ${rec.sid}`;
      $("cfg-subtab-edit-pill").classList.remove("hidden");
    }
    $("btn-validate-plan").textContent = "Validate & Preview Update";

    $("cfg-project").value = rec.gcp_project_id || cfg.gcp_project_id || "";
    if ($("cfg-db-engine")) {
      $("cfg-db-engine").value = engCode;
    }
    $("cfg-sid").value = rec.sid || cfg.sid || "";
    $("cfg-primary-vm").value = cfg.vm_hostname || "";
    $("cfg-secondary-vm").value = cfg.secondary_vm_hostname || "";
    $("cfg-userstore").value = cfg.hdbuserstore_key || "";
    $("cfg-topology-summary").textContent = (rec.tenants || []).length
      ? `${rec.sid} · DBs: ${rec.tenants.join(", ")}`
      : `${rec.sid} · Loaded from saved configuration`;

    $("cfg-strategy").value = cfg.backup_strategy || "backint_full_and_log";
    if ($("cfg-staging-dir")) {
      $("cfg-staging-dir").value = cfg.staging_dir || "/backup";
    }
    if ($("cfg-disk-retention-count")) {
      $("cfg-disk-retention-count").value = String(
        cfg.disk_retention_count !== undefined ? cfg.disk_retention_count : 1
      );
    }
    if ($("cfg-max-disk-usage-pct")) {
      $("cfg-max-disk-usage-pct").value = String(cfg.max_disk_usage_pct || 85);
    }
    $("cfg-bucket").value = cfg.bucket_name || "";
    $("cfg-prefix").value = cfg.folder_prefix || "";
    $("cfg-bucket-loc").value = cfg.bucket_location || state.defaultRegion || "US";
    $("cfg-bucket-class").value = cfg.bucket_storage_class || "STANDARD";

    const hasDaily = Boolean(cfg.daily_schedule_cron && cfg.daily_full_retention_count > 0);
    $("tier-daily-enabled").checked = hasDaily;
    applyCronToHumanInputs("daily", cfg.daily_schedule_cron || "0 2 * * *");
    $("cfg-daily-ret").value = String(cfg.daily_full_retention_count || 14);

    const hasWeekly = Boolean(cfg.weekly_schedule_cron && cfg.weekly_full_retention_count > 0);
    $("tier-weekly-enabled").checked = hasWeekly;
    applyCronToHumanInputs("weekly", cfg.weekly_schedule_cron || "0 1 * * 0");
    $("cfg-weekly-ret").value = String(cfg.weekly_full_retention_count || 4);
    const diffWeekly = Boolean(
      cfg.weekly_bucket_name && cfg.weekly_bucket_name !== cfg.bucket_name
    );
    $("cfg-weekly-bkt-mode").value = diffWeekly ? "different" : "same";
    $("cfg-weekly-bkt").value = diffWeekly ? cfg.weekly_bucket_name : "";
    $("cfg-weekly-class").value = cfg.weekly_storage_class || "";

    const hasMonthly = Boolean(cfg.monthly_schedule_cron && cfg.monthly_full_retention_count > 0);
    $("tier-monthly-enabled").checked = hasMonthly;
    applyCronToHumanInputs("monthly", cfg.monthly_schedule_cron || "0 1 1 * *");
    $("cfg-monthly-ret").value = String(cfg.monthly_full_retention_count || 12);
    const diffMonthly = Boolean(
      cfg.monthly_bucket_name && cfg.monthly_bucket_name !== cfg.bucket_name
    );
    $("cfg-monthly-bkt-mode").value = diffMonthly ? "different" : "same";
    $("cfg-monthly-bkt").value = diffMonthly ? cfg.monthly_bucket_name : "";
    $("cfg-monthly-class").value = cfg.monthly_storage_class || "";

    $("cfg-log-ret").value = String(cfg.log_retention_days || 30);
    $("cfg-timezone").value = cfg.timezone || "UTC";
    $("cfg-scheduler-target").value =
      String(cfg.scheduler_target || "").startsWith("https://")
        ? "http_cloud_run"
        : "pubsub";
    $("cfg-alert-channel").value = cfg.alert_notification_channel || "";
    $("cfg-create-bucket").checked = Boolean(cfg.create_bucket_if_missing);

    syncStrategyAndEngineControls();
    syncTierControls();
    renderSavedConfigs();
    $("form-configure").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function resetConfigForm() {
    state.editingKey = "";
    $("cfg-form-heading").textContent = "Database Backup Configuration Wizard";
    $("cfg-edit-badge").classList.add("hidden");
    if ($("cfg-subtab-edit-pill")) {
      $("cfg-subtab-edit-pill").classList.add("hidden");
    }
    $("btn-validate-plan").textContent = "Validate & Preview Backup Plan";
    $("cfg-preset").value = "";
    if ($("cfg-db-engine")) {
      $("cfg-db-engine").value = "hana";
    }
    $("cfg-strategy").value = "backint_full_and_log";
    if ($("cfg-staging-dir")) {
      $("cfg-staging-dir").value = "/backup";
    }
    if ($("cfg-disk-retention-count")) {
      $("cfg-disk-retention-count").value = "1";
    }
    if ($("cfg-max-disk-usage-pct")) {
      $("cfg-max-disk-usage-pct").value = "85";
    }
    $("cfg-primary-vm").value = "";
    $("cfg-secondary-vm").value = "";
    $("cfg-prefix").value = "";
    $("cfg-topology-summary").textContent = "Not resolved yet (auto-resolves on Validate)";
    $("tier-daily-enabled").checked = true;
    applyCronToHumanInputs("daily", "0 2 * * *");
    $("cfg-daily-ret").value = "14";
    $("tier-weekly-enabled").checked = true;
    applyCronToHumanInputs("weekly", "0 1 * * 0");
    $("cfg-weekly-ret").value = "4";
    $("cfg-weekly-bkt-mode").value = "same";
    $("cfg-weekly-bkt").value = "";
    $("cfg-weekly-class").value = "";
    $("tier-monthly-enabled").checked = false;
    applyCronToHumanInputs("monthly", "0 1 1 * *");
    $("cfg-monthly-ret").value = "12";
    $("cfg-monthly-bkt-mode").value = "same";
    $("cfg-monthly-bkt").value = "";
    $("cfg-monthly-class").value = "";
    $("cfg-log-ret").value = "30";
    $("cfg-timezone").value = "UTC";
    $("cfg-create-bucket").checked = false;
    $("plan-review-box").classList.add("hidden");
    $("card-apply-results").classList.add("hidden");
    syncStrategyAndEngineControls();
    syncTierControls();
    renderSavedConfigs();
    setWizardStep(1);
  }

  function applyPreset(profileId) {
    if (!profileId) {
      return;
    }
    const found = (state.profiles || []).find((p) => p.profile_id === profileId);
    const fallback = {
      prod_gold: {
        backup_strategy: "backint_full_and_log",
        daily_schedule_cron: "0 2 * * *",
        weekly_schedule_cron: "0 1 * * 0",
        monthly_schedule_cron: "",
        daily_full_retention_count: 14,
        weekly_full_retention_count: 4,
        monthly_full_retention_count: 0,
        log_retention_days: 30,
        weekly_storage_class: "",
        monthly_storage_class: "",
      },
      prod_compliance_tiered: {
        backup_strategy: "backint_full_and_log",
        daily_schedule_cron: "0 2 * * *",
        weekly_schedule_cron: "0 1 * * 0",
        monthly_schedule_cron: "0 1 1 * *",
        daily_full_retention_count: 14,
        weekly_full_retention_count: 4,
        monthly_full_retention_count: 12,
        log_retention_days: 30,
        weekly_storage_class: "NEARLINE",
        monthly_storage_class: "COLDLINE",
      },
      prod_fast_rto_hybrid: {
        backup_strategy: "hybrid_weekly_backint_daily_snapshot_log",
        daily_schedule_cron: "0 2 * * *",
        weekly_schedule_cron: "0 1 * * 0",
        monthly_schedule_cron: "",
        daily_full_retention_count: 14,
        weekly_full_retention_count: 4,
        monthly_full_retention_count: 0,
        log_retention_days: 30,
        weekly_storage_class: "",
        monthly_storage_class: "",
      },
      nonprod_silver: {
        backup_strategy: "daily_snapshot_and_backint_log",
        daily_schedule_cron: "0 3 * * *",
        weekly_schedule_cron: "",
        monthly_schedule_cron: "",
        daily_full_retention_count: 7,
        weekly_full_retention_count: 0,
        monthly_full_retention_count: 0,
        log_retention_days: 14,
        weekly_storage_class: "",
        monthly_storage_class: "",
      },
      all_db_native_disk_gcs: {
        backup_strategy: "native_disk_gcs_purge",
        daily_schedule_cron: "0 2 * * *",
        weekly_schedule_cron: "0 1 * * 0",
        monthly_schedule_cron: "",
        daily_full_retention_count: 14,
        weekly_full_retention_count: 4,
        monthly_full_retention_count: 0,
        log_retention_days: 30,
        weekly_storage_class: "",
        monthly_storage_class: "",
        staging_dir: "/backup",
        disk_retention_count: 1,
        max_disk_usage_pct: 85,
      },
    }[profileId];
    const p = found || fallback;
    if (!p) {
      return;
    }

    if ($("cfg-db-engine") && p.backup_strategy !== "native_disk_gcs_purge") {
      $("cfg-db-engine").value = "hana";
    }
    $("cfg-strategy").value = p.backup_strategy;
    if ($("cfg-staging-dir") && p.staging_dir) {
      $("cfg-staging-dir").value = p.staging_dir;
    }
    if ($("cfg-disk-retention-count") && p.disk_retention_count !== undefined) {
      $("cfg-disk-retention-count").value = String(p.disk_retention_count);
    }
    if ($("cfg-max-disk-usage-pct") && p.max_disk_usage_pct !== undefined) {
      $("cfg-max-disk-usage-pct").value = String(p.max_disk_usage_pct);
    }
    $("tier-daily-enabled").checked = Boolean(
      p.daily_schedule_cron && p.daily_full_retention_count > 0
    );
    applyCronToHumanInputs("daily", p.daily_schedule_cron || "0 2 * * *");
    $("cfg-daily-ret").value = String(p.daily_full_retention_count || 14);

    $("tier-weekly-enabled").checked = Boolean(
      p.weekly_schedule_cron && p.weekly_full_retention_count > 0
    );
    applyCronToHumanInputs("weekly", p.weekly_schedule_cron || "0 1 * * 0");
    $("cfg-weekly-ret").value = String(p.weekly_full_retention_count || 4);
    $("cfg-weekly-class").value = p.weekly_storage_class || "";

    $("tier-monthly-enabled").checked = Boolean(
      p.monthly_schedule_cron && p.monthly_full_retention_count > 0
    );
    applyCronToHumanInputs("monthly", p.monthly_schedule_cron || "0 1 1 * *");
    $("cfg-monthly-ret").value = String(p.monthly_full_retention_count || 12);
    $("cfg-monthly-class").value = p.monthly_storage_class || "";

    $("cfg-log-ret").value = String(p.log_retention_days || 30);
    syncStrategyAndEngineControls();
    syncTierControls();
    showToast(`Applied '${profileId}' preset defaults.`, "ok");
  }

  async function autoFindVmsBySid() {
    const project = $("cfg-project").value.trim();
    const sid = $("cfg-sid").value.trim().toUpperCase();
    const btn = $("btn-find-vms");
    if (!project || !sid) {
      showToast("Enter GCP Project ID and 3-character SAP SID first.", "warn");
      return;
    }
    setBusy(btn, true, "Finding VMs...");
    hideToast();
    try {
      const res = await apiRequest("/api/fleet/resolve-sid", {
        method: "POST",
        body: {
          gcp_project_id: project,
          sid,
          force_refresh: false,
          dry_run: false,
        },
      });
      if (res.status !== "success" || !res.topology) {
        showToast(res.error || `Could not find VMs for SID ${sid}.`, "err");
        return;
      }
      const topo = res.topology;
      $("cfg-primary-vm").value = topo.primary_node || "";
      const sec = (topo.secondary_nodes || [])[0];
      $("cfg-secondary-vm").value = sec && sec.hostname ? sec.hostname : "";
      if (
        (topo.discovered_userstore_keys || []).length > 0 &&
        !$("cfg-userstore").value.trim()
      ) {
        $("cfg-userstore").value = topo.discovered_userstore_keys[0];
      }
      $("cfg-topology-summary").textContent = `${topo.sid} (${topo.deployment_type}) · Primary: ${topo.primary_node} (${topo.primary_zone}) · DBs: ${(topo.tenants || []).join(", ")}`;
      showToast(
        `Resolved SID ${sid} -> Primary VM: ${topo.primary_node} (${topo.primary_zone}) [${res.resolution_tier}].`,
        "ok"
      );
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  async function validateAndPreviewPlan(event) {
    event.preventDefault();
    for (let s = 1; s <= 3; s += 1) {
      if (!validateWizardStep(s)) {
        setWizardStep(s);
        return;
      }
    }
    setWizardStep(4);
    const btn = $("btn-validate-plan");
    setBusy(btn, true, "Validating & Planning...");
    hideToast();

    const payload = collectConfigureFormPayload();

    try {
      const res = await apiRequest("/api/backup/db/configure-plan", {
        method: "POST",
        body: {
          ...payload,
          dry_run: false,
        },
      });

      const box = $("plan-review-box");
      box.replaceChildren();
      box.classList.remove("hidden");

      if (res.status !== "success") {
        box.append(
          el("div", {
            className: "callout callout-err",
            text: res.error || "Configuration validation failed.",
          })
        );
        showToast(res.error || "Validation error.", "err");
        return;
      }

      if (res.topology) {
        const topo = res.topology;
        $("cfg-primary-vm").value = topo.primary_node || $("cfg-primary-vm").value;
        const sec = (topo.secondary_nodes || [])[0];
        if (sec && sec.hostname) {
          $("cfg-secondary-vm").value = sec.hostname;
        }
        $("cfg-topology-summary").textContent = `${topo.sid} (${topo.deployment_type}) · Primary: ${topo.primary_node} (${topo.primary_zone}) · DBs: ${(topo.tenants || []).join(", ")}`;
      }

      state.lastPlanRes = res;
      if (Array.isArray(res.saved_configs)) {
        state.savedConfigs = res.saved_configs;
        const planEng = (res.plan && res.plan.config && res.plan.config.db_engine) || "hana";
        state.editingKey = `${res.plan.gcp_project_id}::${planEng}::${res.sid}`;
        renderSavedConfigs();
      }
      if (res.backup_status) {
        syncBackupStatusFromPayload(res.backup_status, res.plan && res.plan.gcp_project_id);
      }
      state.restoreSourceManuallyPicked = false;
      syncRestoreDefaultsFromSavedConfig(res.sid, res.plan && res.plan.gcp_project_id);
      renderPlanReview(res);
      showToast(
        res.is_update
          ? `Validated configuration update for SID ${res.sid} (${(res.changes || []).length} field(s) changed).`
          : `Validated backup plan for SID ${res.sid} (hash: ${res.plan_hash.slice(0, 12)}...).`,
        "ok"
      );
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  function renderPlanReview(res) {
    const box = $("plan-review-box");
    box.replaceChildren();
    box.classList.remove("hidden");

    const hooksPlan = res.custom_hooks_plan || null;
    if (
      hooksPlan &&
      ((Array.isArray(hooksPlan.pre_hooks) && hooksPlan.pre_hooks.length) ||
        (Array.isArray(hooksPlan.post_hooks) && hooksPlan.post_hooks.length))
    ) {
      const preNames = (hooksPlan.pre_hooks || []).map((h) => h.name || h.hook_id);
      const postNames = (hooksPlan.post_hooks || []).map((h) => h.name || h.hook_id);
      const parts = [];
      if (preNames.length) {
        parts.push(`Pre-Backup (runs BEFORE backup): ${preNames.join(", ")}`);
      }
      if (postNames.length) {
        parts.push(`Post-Backup (runs AFTER backup): ${postNames.join(", ")}`);
      }
      box.append(
        el("div", { className: "callout callout-info" }, [
          el("strong", { text: "Attached Zero-SSH Custom Hook Scripts: " }),
          el("span", { text: parts.join(" · ") }),
        ])
      );
    }

    const plan = res.plan || {};
    const ret = plan.retention_summary || {};
    const topo = plan.topology_summary || {};
    const bplan = plan.bucket_creation_plan || {};
    const routing = plan.tier_bucket_routing || {};
    const jobs = plan.cloud_scheduler_jobs || [];
    const changes = res.changes || [];
    const alertChannel = (plan.config && plan.config.alert_notification_channel) || "";

    const applyBtn = el("button", {
      type: "button",
      className: "btn btn-primary",
      text: res.is_update
        ? "Approve & Apply Updated Configuration"
        : "Approve & Apply Configuration",
    });
    applyBtn.addEventListener("click", () => openApplyModal(res));

    // Optional Update Diff Table when modifying an existing saved config
    let diffSection = null;
    if (res.is_update) {
      if (changes.length > 0) {
        const diffRows = changes.map((ch) => {
          const isAlert = ch.field === "alert_notification_channel";
          return el("tr", null, [
            el("td", { className: "mono cell-primary", text: ch.field }),
            el("td", {
              className: "mono",
              text: isAlert ? maskEmail(ch.before) : String(ch.before ?? "—") || "—",
            }),
            el("td", {
              className: "mono",
              text: isAlert ? maskEmail(ch.after) : String(ch.after ?? "—") || "—",
            }),
          ]);
        });
        diffSection = el("div", { className: "stack-list" }, [
          el("strong", { text: `Configuration Changes (${changes.length})` }),
          el("div", { className: "table-wrap" }, [
            el("table", { className: "data-table" }, [
              el("thead", null, [
                el("tr", null, [
                  el("th", { text: "Setting" }),
                  el("th", { text: "Previous Value" }),
                  el("th", { text: "Updated Value" }),
                ]),
              ]),
              el("tbody", null, diffRows),
            ]),
          ]),
        ]);
      } else {
        diffSection = el("div", {
          className: "callout callout-info",
          text: "No setting changes detected vs. the previously saved configuration for this SID.",
        });
      }
    }

    // Tier Schedule, Retention & Bucket Routing Table
    const tierRows = ["daily", "weekly", "monthly", "log", "catalog"]
      .filter((k) => routing[k])
      .map((k) => {
        const t = routing[k];
        const on = Boolean(t.enabled);
        const sep = t.bucket_mode === "separate_bucket";
        return el("tr", null, [
          el("td", null, [
            el("span", { className: "cell-primary", text: k.toUpperCase() }),
            " ",
            statusBadge(on ? "Enabled" : "Off", on ? "ok" : "neutral"),
          ]),
          el("td", { className: "mono", text: on ? t.schedule_cron || "—" : "Not scheduled" }),
          el("td", { text: on ? `${t.retention_count} (${t.retention_days}d)` : "—" }),
          el("td", null, [
            el("div", {
              className: "mono",
              text: on
                ? t.bucket_name && !t.bucket_name.startsWith("(")
                  ? `gs://${t.bucket_name}/${t.prefix || ""}`
                  : t.bucket_name || "—"
                : "—",
            }),
            on
              ? statusBadge(
                  sep ? "Different Bucket" : "Same Bucket",
                  sep ? "info" : "neutral"
                )
              : null,
          ]),
          el("td", { className: "mono", text: on ? t.storage_class || "STANDARD" : "—" }),
        ]);
      });

    const routingTable = el("div", { className: "table-wrap" }, [
      el("table", { className: "data-table" }, [
        el("thead", null, [
          el("tr", null, [
            el("th", { text: "Tier" }),
            el("th", { text: "Schedule" }),
            el("th", { text: "Retention" }),
            el("th", { text: "Destination Bucket & Prefix" }),
            el("th", { text: "Storage Class" }),
          ]),
        ]),
        el("tbody", null, tierRows),
      ]),
    ]);

    const jobCards = jobs.map((j) =>
      el("div", { className: "info-row-card" }, [
        el("div", { className: "info-row-top" }, [
          el("span", { className: "cell-primary mono", text: j.job_name || "job" }),
          statusBadge((j.payload && j.payload.backup_kind) || "scheduled", "info"),
        ]),
        el("div", {
          className: "cell-sub mono",
          text: `Cron: ${j.schedule} (${j.time_zone}) · Bucket: gs://${(j.payload && j.payload.bucket_name) || plan.bucket_name}`,
        }),
      ])
    );

    const nativePlan = plan.native_disk_gcs_plan || null;
    let nativePlanSection = null;
    if (nativePlan && nativePlan.enabled) {
      const s1 = nativePlan.step_1_prechecks_and_purge || {};
      const s2 = nativePlan.step_2_native_sql_backup || {};
      const s3 = nativePlan.step_3_gcs_copy_and_purge || {};
      nativePlanSection = el("div", { className: "info-row-card" }, [
        el("div", { className: "info-row-top" }, [
          el("strong", {
            text: `Option D: Universal 3-Step Native SQL Disk -> GCS -> Purge (${nativePlan.database_type_label || nativePlan.db_engine || "ALL DB"})`,
          }),
          statusBadge(
            `Disk Keep: ${nativePlan.disk_retention_count ?? 1} · Max ${nativePlan.max_disk_usage_pct || 85}%`,
            "info"
          ),
        ]),
        el("div", {
          className: "cell-sub mono",
          text: `Staging Dir: ${nativePlan.sid_staging_path || nativePlan.staging_dir || "/backup"} · GCS Prefix: ${nativePlan.gcs_destination_prefix || ""}`,
        }),
        el("div", { className: "stack-list" }, [
          el("strong", { text: s1.title || "Action 1: Pre-Checks & Old Disk Purge" }),
          el(
            "ul",
            null,
            (s1.checks || []).map((c) => el("li", { text: String(c) }))
          ),
          el("strong", { text: s2.title || "Action 2: Native SQL Database Backup" }),
          el("pre", {
            className: "code-block",
            text: (s2.commands || []).join("\n"),
          }),
          el("strong", { text: s3.title || "Action 3: Copy to GCS & Enforce Disk Retention" }),
          el(
            "ul",
            null,
            (s3.actions || []).map((a) => el("li", { text: String(a) }))
          ),
        ]),
      ]);
    }

    const diskSnapPlan = plan.disk_snapshot_retention || null;
    let diskSnapPlanSection = null;
    if (
      diskSnapPlan &&
      diskSnapPlan.enabled &&
      Array.isArray(diskSnapPlan.step_by_step_backup_guide)
    ) {
      diskSnapPlanSection = el("div", { className: "info-row-card" }, [
        el("div", { className: "info-row-top" }, [
          el("strong", {
            text: `Agent for SAP Disk Snapshot Backup Guide (hanadiskbackup — Disk: ${(diskSnapPlan.source_disks || []).join(", ") || "auto"})`,
          }),
          statusBadge(`Retain ${diskSnapPlan.retention_count || 0}d`, "info"),
        ]),
        el(
          "div",
          { className: "stack-list" },
          diskSnapPlan.step_by_step_backup_guide.map((stepObj) =>
            el("div", { className: "stack-list" }, [
              el("strong", {
                text: `Step ${stepObj.step}: ${stepObj.title || ""}`,
              }),
              el("pre", {
                className: "code-block",
                text: (stepObj.commands || []).join("\n"),
              }),
            ])
          )
        ),
      ]);
    }

    const compUpdates = Array.isArray(res.component_updates)
      ? res.component_updates
      : [];
    let componentUpdatesSection = null;
    if (compUpdates.length) {
      componentUpdatesSection = el("div", { className: "info-row-card" }, [
        el("div", { className: "info-row-top" }, [
          el("strong", {
            text: "Components Synchronized by This Backup Policy",
          }),
          statusBadge(`${compUpdates.length} component(s)`, "info"),
        ]),
        el(
          "div",
          { className: "stack-list" },
          compUpdates.map((item) =>
            el("div", { className: "cell-sub" }, [
              statusBadge(item.component || "Component", "neutral"),
              ` ${item.detail || ""}`,
            ])
          )
        ),
      ]);
    }

    box.append(
      ...[
        el("div", { className: "info-row-top" }, [
          el("strong", {
            text: `${res.is_update ? "Updated" : "Validated"} Backup Plan — SID ${res.sid}`,
          }),
          statusBadge(`plan_hash: ${res.plan_hash}`, "info"),
        ]),
        diffSection,
        componentUpdatesSection,
        nativePlanSection,
        diskSnapPlanSection,
        ret.pitr_coverage_note
          ? el("div", { className: "callout callout-info", text: ret.pitr_coverage_note })
          : null,
        el("div", { className: "kv-grid" }, [
          el("div", { className: "kv-item" }, [
            el("span", { className: "kv-key", text: "Active Primary & Policy" }),
            el("span", {
              className: "kv-val mono",
              text: `${topo.active_primary_node} (${topo.primary_zone}) · ${topo.backup_trigger_node_policy}`,
            }),
          ]),
          el("div", { className: "kv-item" }, [
            el("span", { className: "kv-key", text: "Databases Covered" }),
            el("span", {
              className: "kv-val mono",
              text: ((plan.discovered_databases && plan.discovered_databases.tenants) || []).join(", "),
            }),
          ]),
          el("div", { className: "kv-item" }, [
            el("span", { className: "kv-key", text: "Alert Channel (Masked)" }),
            el("span", { className: "kv-val", text: maskEmail(alertChannel) }),
          ]),
        ]),
        bplan.create_required
          ? el("div", {
              className: "callout callout-warn",
              text: `Missing bucket(s) will be created on confirmation: ${(bplan.missing_buckets || [bplan.bucket_name]).map((b) => "gs://" + b).join(", ")}`,
            })
          : null,
        routingTable,
        ...jobCards,
        el("div", { className: "form-actions" }, [applyBtn]),
      ].filter(Boolean)
    );
  }

  function openApplyModal(planRes) {
    const plan = planRes.plan || {};
    const bplan = plan.bucket_creation_plan || {};
    const needsBucket = Boolean(bplan.create_required);
    const checks = [
      {
        key: "user_confirmed",
        label: `I approve applying backup plan ${planRes.plan_hash} for SID ${planRes.sid} to GCP and the SAP HANA VMs.`,
        required: true,
        defaultChecked: false,
      },
    ];
    if (needsBucket) {
      checks.push({
        key: "bucket_creation_confirmed",
        label: `I explicitly approve creating missing GCS bucket(s): ${(bplan.missing_buckets || [plan.bucket_name]).map((b) => "gs://" + b).join(", ")}.`,
        required: true,
        defaultChecked: false,
      });
    }

    openConfirmModal({
      title: `Confirm ${planRes.is_update ? "Configuration Update" : "Backup Setup"} (${planRes.sid})`,
      confirmLabel: "Apply Configuration",
      paragraphs: [
        `SID: ${planRes.sid} · Plan Hash: ${planRes.plan_hash}`,
        "Idempotently applies GCS lifecycle policies across all target buckets, Backint tier JSONs + global.ini + sequential runner on HANA VMs, Pub/Sub listener + Cloud Scheduler jobs, and Cloud Monitoring alerts.",
      ],
      checks,
      onConfirm: async (vals) => {
        await executeApply(planRes.sid, planRes.plan_hash, vals);
      },
    });
  }

  async function executeApply(sid, planHash, vals) {
    const card = $("card-apply-results");
    const box = $("apply-result-box");
    card.classList.remove("hidden");
    box.replaceChildren(
      el("p", { className: "muted-text", text: "Applying backup configuration..." })
    );
    try {
      const res = await apiRequest("/api/backup/db/apply", {
        method: "POST",
        body: {
          sid,
          plan_hash: planHash,
          dry_run: false,
          user_confirmed: Boolean(vals.user_confirmed),
          bucket_creation_confirmed: Boolean(vals.bucket_creation_confirmed),
        },
      });
      if (Array.isArray(res.saved_configs)) {
        state.savedConfigs = res.saved_configs;
        renderSavedConfigs();
      }
      if (res.backup_status) {
        syncBackupStatusFromPayload(res.backup_status, $("cfg-project").value.trim());
      }
      state.restoreSourceManuallyPicked = false;
      syncRestoreDefaultsFromSavedConfig(sid, $("cfg-project").value.trim());
      box.replaceChildren(
        el("div", { className: "info-row-top" }, [
          el("strong", { text: `Apply Status — SID ${sid}` }),
          statusBadge(res.status || "unknown", classifyTone(res.status)),
        ])
      );
      if (res.error) {
        box.append(el("div", { className: "callout callout-err", text: res.error }));
      }
      if (res.steps && typeof res.steps === "object") {
        Object.entries(res.steps).forEach(([stepKey, stepVal]) => {
          const st =
            (stepVal && typeof stepVal === "object" && stepVal.status) || "completed";
          box.append(
            el("div", { className: "info-row-card" }, [
              el("div", { className: "info-row-top" }, [
                el("span", { className: "cell-primary mono", text: stepKey }),
                statusBadge(String(st), classifyTone(st)),
              ]),
              el("pre", {
                className: "code-block",
                text: JSON.stringify(stepVal, null, 2).slice(0, 1200),
              }),
            ])
          );
        });
      }
      card.scrollIntoView({ behavior: "smooth", block: "start" });
      showToast(
        `Apply finished for ${sid}: ${res.status}`,
        classifyTone(res.status) === "err" ? "err" : "ok"
      );
    } catch (err) {
      box.replaceChildren(el("div", { className: "callout callout-err", text: err.message }));
      showToast(err.message, "err");
    }
  }

  /* ------------------------------------------------------------------ */
  /* TAB 2: Backup Status (All Databases) + On-Demand Trigger           */
  /* ------------------------------------------------------------------ */

  async function refreshBackupStatus(opts) {
    const silent = Boolean(opts && opts.silent);
    if (state.statusInFlight) {
      return;
    }
    const project = $("st-project").value.trim();
    if (!project) {
      if (!silent) {
        showToast("Enter a GCP Project ID to refresh backup status.", "warn");
      }
      return;
    }
    state.statusInFlight = true;
    const btn = $("btn-refresh-status");
    setBusy(btn, true, "Refreshing...");
    updateAutoRefreshLabels();
    if (!silent) {
      hideToast();
    }
    try {
      const data = await apiRequest("/api/status/databases", {
        method: "POST",
        body: {
          gcp_project_id: project,
          vm_hostname: $("st-vm").value.trim(),
          secondary_vm_hostname: "",
          sid_filter: $("st-sid-filter").value.trim().toUpperCase(),
          hdbuserstore_key: $("st-userstore").value.trim(),
          dry_run: false,
        },
      });
      if (data.status === "error" || data.status === "not_found") {
        showToast(data.error || "Failed to load backup status.", "err");
        return;
      }
      state.lastStatus = data;
      renderBackupStatus(data);
      populateRestoreCatalogPicks(data.databases || []);
      renderExecutiveOverview();
      if (!silent) {
        showToast(
          `Loaded backup status for ${(data.databases || []).length} database(s) across ${(data.discovered_sids || []).length} SID(s).`,
          "ok"
        );
      }
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      state.statusInFlight = false;
      state.autoRefresh.statusRemaining = state.autoRefresh.statusSeconds;
      setBusy(btn, false);
      updateAutoRefreshLabels();
    }
  }

  function renderBackupStatus(data) {
    const sids = data.discovered_sids || [];
    const dbs = data.databases || [];

    const elapsedStr = formatElapsedMs(data.refresh_elapsed_ms);
    const pathLabel = data.fast_path_used
      ? "Live In-DB SQL · 30d Window"
      : "Live Discovery + In-DB SQL · 30d Window";
    $("status-checked-at").textContent =
      `Last checked: ${data.checked_at_utc || "now"}${elapsedStr ? ` · ${elapsedStr}` : ""} (${pathLabel})`;

    syncNotificationsFromBackupStatus(data);

    $("kpi-sids").textContent = String(sids.length);
    $("kpi-sids-meta").textContent = sids.length
      ? sids.map((s) => `${s.sid} (${s.deployment_type || "HA"})`).join(", ")
      : "No SIDs found";

    const sysDbCount = dbs.filter((d) => d.role === "SYSTEMDB").length;
    const tenantCount = dbs.filter((d) => d.role === "TENANT").length;
    const standaloneDbCount = dbs.length - sysDbCount - tenantCount;
    $("kpi-dbs").textContent = String(dbs.length);
    const dbBreakdown = [];
    if (sysDbCount > 0) dbBreakdown.push(`${sysDbCount} SYSTEMDB`);
    if (tenantCount > 0) dbBreakdown.push(`${tenantCount} Tenant DB(s)`);
    if (standaloneDbCount > 0) dbBreakdown.push(`${standaloneDbCount} Database(s)`);
    $("kpi-dbs-meta").textContent = dbBreakdown.length
      ? dbBreakdown.join(" + ")
      : "SYSTEMDB + all tenant DBs";

    const healthy = sids.filter((s) => s.cluster_health === "HEALTHY").length;
    $("kpi-health").textContent = sids.length ? `${healthy}/${sids.length} Healthy` : "—";
    $("kpi-health-meta").textContent = sids.length
      ? sids.map((s) => `${s.sid}: ${s.primary_node || "unresolved"}`).join(", ")
      : "HSR active primary status";

    const fullFailCount = dbs.filter((d) => Boolean(d.last_full_failed_utc)).length;
    const logFailCount = dbs.filter((d) => Boolean(d.last_log_failed_utc)).length;
    const anyFailDbs = dbs.filter(
      (d) => Boolean(d.last_full_failed_utc || d.last_log_failed_utc)
    ).length;
    $("kpi-failures").textContent = dbs.length ? String(anyFailDbs) : "—";
    $("kpi-failures-meta").textContent =
      anyFailDbs > 0
        ? `${fullFailCount} full · ${logFailCount} log (see Tab 4 Failure RCA)`
        : "Zero full or log failures recorded";

    $("btn-trigger-all").disabled = sids.length === 0;

    // All-Databases Table
    const tbody = $("db-status-tbody");
    tbody.replaceChildren();
    if (!dbs.length) {
      tbody.append(
        el("tr", null, [
          el("td", {
            colspan: "8",
            className: "empty-cell",
            text: "No databases found.",
          }),
        ])
      );
    } else {
      dbs.forEach((row) => {
        const backupBtn = el("button", {
          type: "button",
          className: "btn btn-secondary btn-sm",
          text: "Backup Now",
        });
        backupBtn.addEventListener("click", () =>
          openTriggerModal(row.sid, row.database, row)
        );

        const editCfgBtn = el("button", {
          type: "button",
          className: "btn btn-ghost btn-sm",
          text: "Edit Config",
        });
        editCfgBtn.addEventListener("click", () => {
          const proj = data.gcp_project_id || $("st-project").value.trim();
          const saved = state.savedConfigs.find(
            (c) => c.gcp_project_id === proj && c.sid === row.sid
          );
          if (saved) {
            loadConfigIntoForm(saved);
          } else {
            resetConfigForm();
            $("cfg-project").value = proj;
            $("cfg-sid").value = row.sid;
            $("cfg-primary-vm").value = row.primary_node || "";
          }
          switchTab("configure");
        });

        const dbRoleLabel =
          row.role === "SYSTEMDB"
            ? "SYSTEMDB"
            : row.role === "DATABASE"
            ? "Database"
            : "Tenant DB";
        const destSub = row.configured_bucket
          ? `Dest: ${row.destination || "BACKINT"} · gs://${String(row.configured_bucket).replace(/^gs:\/\//, "")}`
          : `Dest: ${row.destination || "BACKINT"}`;
        const stratShort = row.configured_strategy
          ? BACKUP_STRATEGY_SHORT[row.configured_strategy] || row.configured_strategy
          : "";
        tbody.append(
          el("tr", null, [
            el("td", null, [
              el("div", {
                className: "cell-primary mono",
                text: `${row.sid} / ${row.database}`,
              }),
              el("div", {
                className: "cell-sub",
                text: destSub,
              }),
              stratShort
                ? el("div", { className: "cell-sub" }, [
                    statusBadge(stratShort, "info"),
                  ])
                : null,
            ]),
            el("td", null, [
              el("div", {
                className: "cell-primary",
                text: row.database_type || "SAP HANA",
              }),
              el("div", { className: "cell-sub" }, [
                statusBadge(
                  dbRoleLabel,
                  row.role === "SYSTEMDB" ? "info" : "neutral"
                ),
              ]),
            ]),
            el("td", null, [
              el("div", { className: "cell-primary mono", text: row.primary_node || "—" }),
              el("div", { className: "cell-sub" }, [
                `${row.primary_zone || "—"} · `,
                statusBadge(row.cluster_health || "UNKNOWN", classifyTone(row.cluster_health)),
              ]),
            ]),
            el("td", null, [
              row.running_backup_state
                ? el("div", { className: "in-progress-banner" }, [
                    el("span", {
                      className: "badge badge-running",
                      text: `IN PROGRESS (${row.running_backup_state})`,
                    }),
                    el("div", {
                      className: "cell-sub mono",
                      text: `Started: ${row.running_backup_start_utc || "now"} UTC`,
                    }),
                  ])
                : null,
              el("div", null, [
                statusBadge(row.last_full_state || "unknown", classifyTone(row.last_full_state)),
              ]),
              el("div", { className: "cell-sub", text: row.last_full_type || "—" }),
              el("div", {
                className: "cell-sub mono",
                text: row.last_full_start_utc || "None recorded",
              }),
            ]),
            el("td", null, [
              el("div", null, [
                statusBadge(row.last_log_state || "unknown", classifyTone(row.last_log_state)),
              ]),
              el("div", {
                className: "cell-sub mono",
                text: row.last_log_time_utc || "None recorded",
              }),
            ]),
            el("td", null, [
              row.last_full_failed_utc
                ? el("div", null, [
                    statusBadge(
                      row.full_backup_actively_failing
                        ? "ACTIVE FAILURE"
                        : row.last_full_failed_state || "failed (30d)",
                      row.full_backup_actively_failing ? "err" : "warn"
                    ),
                  ])
                : el("div", null, [statusBadge("No Failures (30d)", "ok")]),
              row.last_full_failed_type
                ? el("div", { className: "cell-sub", text: row.last_full_failed_type })
                : null,
              el("div", {
                className: "cell-sub mono",
                text: row.last_full_failed_utc || "None in last 30 days",
              }),
            ]),
            el("td", null, [
              row.last_log_failed_utc
                ? el("div", null, [
                    statusBadge(
                      row.log_backup_actively_failing
                        ? "ACTIVE FAILURE"
                        : row.last_log_failed_state || "failed (30d)",
                      row.log_backup_actively_failing ? "err" : "warn"
                    ),
                  ])
                : el("div", null, [statusBadge("No Failures (30d)", "ok")]),
              el("div", {
                className: "cell-sub mono",
                text: row.last_log_failed_utc || "None in last 30 days",
              }),
            ]),
            el("td", null, [
              el(
                "div",
                { className: "row-actions" },
                [
                  backupBtn,
                  editCfgBtn,
                  row.last_full_failed_utc || row.last_log_failed_utc
                    ? (() => {
                        const rcaBtn = el("button", {
                          type: "button",
                          className: "btn btn-ghost btn-sm",
                          text: "View RCA",
                        });
                        rcaBtn.addEventListener("click", () => {
                          $("rca-project").value =
                            data.gcp_project_id || $("st-project").value.trim();
                          $("rca-sid-filter").value = row.sid;
                          state.lastRcaScan = null;
                          switchTab("rca");
                        });
                        return rcaBtn;
                      })()
                    : null,
                ]
              ),
            ]),
          ])
        );
      });
    }
  }

  function _inferEngineCodeFromDisplay(dbTypeStr) {
    const low = String(dbTypeStr || "").toLowerCase();
    if (low.includes("maxdb")) return "maxdb";
    if (low.includes("ase") || low.includes("sybase")) return "ase";
    if (low.includes("oracle")) return "oracle";
    if (low.includes("db2")) return "db2";
    if (low.includes("sql server") || low.includes("mssql")) return "mssql";
    return "hana";
  }

  function openTriggerModal(sid, targetDatabases, rowObj) {
    const matchingSavedAny = (state.savedConfigs || []).find(
      (c) => c.sid === sid
    );
    const project = String(
      (rowObj && rowObj.gcp_project_id) ||
        ($("st-project") && $("st-project").value.trim()) ||
        ($("cfg-project") && $("cfg-project").value.trim()) ||
        (matchingSavedAny && matchingSavedAny.gcp_project_id) ||
        ""
    ).trim();
    if (!project) {
      showToast("Enter a GCP Project ID before triggering an ad-hoc backup.", "warn");
      return;
    }
    if ($("st-project") && !$("st-project").value.trim()) {
      $("st-project").value = project;
    }
    const isZeroSsh = Boolean(
      state.securityPosture && state.securityPosture.iap_ssh_blocked
    );
    const execModeText = isZeroSsh
      ? "Zero-SSH Cloud Pub/Sub + Secret Manager (active PRIMARY verified live)"
      : "LIVE via IAP SSH (checks live HSR PRIMARY right before triggering)";

    const savedRec =
      (state.savedConfigs || []).find(
        (c) => c.gcp_project_id === project && c.sid === sid
      ) || matchingSavedAny;
    const savedCfg = (savedRec && savedRec.config) || {};
    const inferredEngine =
      (rowObj && rowObj.engine_id) ||
      savedCfg.db_engine ||
      (rowObj && rowObj.database_type
        ? _inferEngineCodeFromDisplay(rowObj.database_type)
        : "hana");
    const isNonHana = inferredEngine !== "hana";
    const defaultBtype =
      isNonHana || savedCfg.backup_strategy === "native_disk_gcs_purge"
        ? "native_disk_gcs_purge"
        : savedCfg.backup_strategy === "hybrid_weekly_backint_daily_snapshot_log" ||
          savedCfg.backup_strategy === "daily_snapshot_and_backint_log"
        ? "hana_disk_snapshot"
        : "backint_full";
    const activePolicyText = savedCfg.backup_strategy
      ? ` · Active Policy: ${BACKUP_STRATEGY_SHORT[savedCfg.backup_strategy] || savedCfg.backup_strategy}`
      : "";

    // Gather all discovered databases for this SID (e.g., SYSTEMDB + tenant DBs for HANA)
    const statusRowsForSid = (
      (state.lastStatus && state.lastStatus.databases) ||
      []
    )
      .filter((r) => String(r.sid || "").toUpperCase() === String(sid || "").toUpperCase())
      .map((r) => String(r.database || "").toUpperCase())
      .filter(Boolean);
    const knownDbs = Array.from(
      new Set([
        ...statusRowsForSid,
        ...((rowObj && Array.isArray(rowObj.tenants) && rowObj.tenants) || []),
        ...((savedRec && Array.isArray(savedRec.tenants) && savedRec.tenants) || []),
        ...(targetDatabases && targetDatabases !== "ALL" ? [targetDatabases] : []),
      ].map((d) => String(d || "").trim().toUpperCase()).filter(Boolean))
    );
    if (!knownDbs.length) {
      knownDbs.push(isNonHana ? sid : "SYSTEMDB", ...(isNonHana ? [] : [sid]));
    }
    const targetDbOptions = [];
    if (knownDbs.length > 1) {
      targetDbOptions.push(
        el("option", {
          value: "ALL",
          text: `ALL Databases (${knownDbs.join(" -> ")})`,
        })
      );
    }
    knownDbs.forEach((dbN) => {
      targetDbOptions.push(
        el("option", {
          value: dbN,
          text:
            dbN === "SYSTEMDB"
              ? "SYSTEMDB (HANA System Database)"
              : isNonHana
              ? `${dbN} (${DB_ENGINE_LABELS[inferredEngine] || inferredEngine.toUpperCase()})`
              : `${dbN} (Tenant Database)`,
        })
      );
    });
    const targetDbSelect = el(
      "select",
      { id: "modal-trigger-target-db" },
      targetDbOptions
    );
    const initialTarget =
      targetDatabases &&
      Array.from(targetDbSelect.options).some((o) => o.value === targetDatabases)
        ? targetDatabases
        : targetDbSelect.options[0]
        ? targetDbSelect.options[0].value
        : targetDatabases || "ALL";
    targetDbSelect.value = initialTarget;

    const btypeSelect = el("select", { id: "modal-trigger-backup-type" }, [
      el("option", {
        value: "backint_full",
        text: "Option A: GCS Backint Full Backup (SAP HANA)",
      }),
      el("option", {
        value: "backint_log",
        text: "Backint Log Backup / Reclaim (SAP HANA)",
      }),
      el("option", {
        value: "hana_disk_snapshot",
        text: "Option B/C: HANA Application-Consistent Disk Snapshot (SAP HANA)",
      }),
      el("option", {
        value: "native_disk_gcs_purge",
        text: "Option D: Native SQL Disk Backup -> Copy to GCS -> Purge Old Disk Backups (All DB Types)",
      }),
    ]);
    btypeSelect.value = defaultBtype;

    const engSelect = el("select", { id: "modal-trigger-db-engine" }, [
      el("option", { value: "hana", text: "SAP HANA" }),
      el("option", { value: "maxdb", text: "SAP MaxDB" }),
      el("option", { value: "ase", text: "SAP ASE (Sybase)" }),
      el("option", { value: "oracle", text: "Oracle Database" }),
      el("option", { value: "db2", text: "IBM Db2" }),
      el("option", { value: "mssql", text: "Microsoft SQL Server" }),
    ]);
    engSelect.value = inferredEngine;

    const bucketInp = el("input", {
      type: "text",
      id: "modal-trigger-bucket",
      value: savedCfg.bucket_name || "",
      placeholder: "Auto from saved config / VM parameters.json",
      autocomplete: "off",
      spellcheck: "false",
    });
    const stagingInp = el("input", {
      type: "text",
      id: "modal-trigger-staging-dir",
      value: savedCfg.staging_dir || "/backup",
      placeholder: "/backup",
      autocomplete: "off",
      spellcheck: "false",
    });
    const keepInp = el("input", {
      type: "number",
      id: "modal-trigger-disk-keep",
      value: String(
        savedCfg.disk_retention_count !== undefined
          ? savedCfg.disk_retention_count
          : 1
      ),
      min: "0",
      max: "30",
    });
    const maxPctInp = el("input", {
      type: "number",
      id: "modal-trigger-max-pct",
      value: String(savedCfg.max_disk_usage_pct || 85),
      min: "50",
      max: "95",
    });

    const optDBox = el("div", { className: "stack-list" }, [
      el("div", {
        className: "callout callout-info",
        text: "Option D Actions: (1) Pre-check local disk space & GCS reachability + proactively purge old verified disk backups exceeding cap -> (2) Trigger native SQL backup to disk -> (3) Stream-copy & checksum-verify to GCS bucket + enforce disk retention.",
      }),
      el("div", { className: "form-grid" }, [
        el("label", { className: "field" }, [
          el("span", { text: "Database Type" }),
          engSelect,
        ]),
        el("label", { className: "field" }, [
          el("span", { text: "Target GCS Bucket" }),
          bucketInp,
        ]),
        el("label", { className: "field" }, [
          el("span", { text: "Local Disk Staging Path" }),
          stagingInp,
        ]),
        el("label", { className: "field" }, [
          el("span", { text: "Max Verified Backups on Disk (0 = Immediate Purge)" }),
          keepInp,
        ]),
        el("label", { className: "field" }, [
          el("span", { text: "Disk Space Pre-Check Max Usage (%)" }),
          maxPctInp,
        ]),
      ]),
    ]);

    const syncModalOptD = () => {
      const nonHanaChosen = engSelect.value !== "hana";
      Array.from(btypeSelect.options).forEach((opt) => {
        if (opt.value !== "native_disk_gcs_purge") {
          opt.disabled = nonHanaChosen;
        }
      });
      if (nonHanaChosen && btypeSelect.value !== "native_disk_gcs_purge") {
        btypeSelect.value = "native_disk_gcs_purge";
      }
      optDBox.classList.toggle("hidden", btypeSelect.value !== "native_disk_gcs_purge");
    };
    btypeSelect.addEventListener("change", syncModalOptD);
    engSelect.addEventListener("change", syncModalOptD);
    syncModalOptD();

    const selectedBackupPreHooks = Array.isArray(savedCfg.pre_hook_ids)
      ? [...savedCfg.pre_hook_ids]
      : [];
    const selectedBackupPostHooks = Array.isArray(savedCfg.post_hook_ids)
      ? [...savedCfg.post_hook_ids]
      : [];
    const hooksWrap = el("div", { className: "stack-list" });
    const renderBackupModalHooks = () => {
      hooksWrap.replaceChildren(
        el("span", {
          className: "muted-text",
          text: "Optional Pre-Backup / Post-Backup Hook Scripts (Zero-SSH):",
        }),
        buildHookSelectorSection({
          activity: "backup",
          sid,
          selectedPre: selectedBackupPreHooks,
          selectedPost: selectedBackupPostHooks,
          onChange: (preIds, postIds) => {
            selectedBackupPreHooks.splice(0, selectedBackupPreHooks.length, ...preIds);
            selectedBackupPostHooks.splice(0, selectedBackupPostHooks.length, ...postIds);
          },
        })
      );
    };
    renderBackupModalHooks();
    if (!state.protection.hooksLoaded) {
      loadCustomHooks({ forceSync: false }).then(renderBackupModalHooks);
    }

    const selectorWrap = el("div", { className: "stack-list" }, [
      el("label", { className: "field" }, [
        el("span", { text: "Target Database(s) *" }),
        targetDbSelect,
      ]),
      el("label", { className: "field" }, [
        el("span", { text: "Ad-Hoc Backup Type *" }),
        btypeSelect,
      ]),
      optDBox,
      hooksWrap,
    ]);

    openConfirmModal({
      title: `Trigger Ad-Hoc Backup (${sid})`,
      confirmLabel: "Run Backup Now",
      paragraphs: [
        `SID: ${sid} · Project: ${project}${activePolicyText} · Execution: ${execModeText}`,
        selectorWrap,
      ],
      checks: [
        {
          key: "confirmed",
          label: `I confirm triggering an ad-hoc backup for ${sid} in project ${project}.`,
          required: true,
        },
      ],
      onConfirm: async (vals) => {
        const chosenType = btypeSelect.value;
        const chosenEngine = engSelect.value || "hana";
        const chosenTargetDbs = targetDbSelect.value || targetDatabases || "ALL";
        if (state.activeTab !== "status") {
          switchTab("status");
        }
        const card = $("card-trigger-output");
        const outBox = $("trigger-output-container");
        card.classList.remove("hidden");
        card.scrollIntoView({ behavior: "smooth", block: "start" });
        outBox.replaceChildren(
          el("p", {
            className: "muted-text",
            text:
              chosenType === "native_disk_gcs_purge"
                ? "Dispatching Option D (Pre-Checks & Old Disk Purge -> Native SQL Disk Backup -> Copy to GCS)..."
                : "Verifying active PRIMARY via HSR and executing ad-hoc backup...",
          })
        );
        try {
          const reqBody = {
            gcp_project_id: project,
            sid,
            target_databases: chosenTargetDbs,
            backup_type: chosenType,
            hdbuserstore_key: $("st-userstore").value.trim(),
            db_engine: chosenEngine,
            dry_run: false,
            user_confirmed: Boolean(vals.confirmed),
            pre_hook_ids: selectedBackupPreHooks,
            post_hook_ids: selectedBackupPostHooks,
          };
          if (chosenType === "native_disk_gcs_purge") {
            reqBody.bucket_name = cleanBucket(bucketInp.value);
            reqBody.staging_dir = stagingInp.value.trim() || "/backup";
            reqBody.disk_retention_count = Math.max(
              0,
              Math.min(30, Number(keepInp.value) || 0)
            );
            reqBody.max_disk_usage_pct = Math.max(
              50,
              Math.min(95, Number(maxPctInp.value) || 85)
            );
          }
          const res = await apiRequest("/api/backup/db/trigger", {
            method: "POST",
            body: reqBody,
          });
          renderExecutionOutput(
            chosenType === "native_disk_gcs_purge"
              ? "Option D: Native Disk -> GCS -> Purge Backup"
              : "On-Demand Backup",
            res,
            "card-trigger-output",
            "trigger-output-container"
          );
          if (classifyTone(res.status) === "err") {
            pushNotification({
              dedupeKey: `trigger_fail:${sid}:${chosenTargetDbs}:${Date.now()}`,
              severity: "CRITICAL",
              title: `On-Demand Backup Failed — ${sid} (${chosenTargetDbs})`,
              message:
                res.error ||
                `Trigger returned status '${res.status}'. Open Failure RCA for logs & Gemini AI Pilot.`,
              sid,
              database: chosenTargetDbs,
            });
          }
          showToast(
            `Backup trigger status: ${res.status}`,
            classifyTone(res.status) === "err" ? "err" : "ok"
          );
        } catch (err) {
          outBox.replaceChildren(
            el("div", { className: "callout callout-err", text: err.message })
          );
          showToast(err.message, "err");
        }
      },
    });
  }

  function formatBytesGiB(bytesVal) {
    const n = Number(bytesVal || 0);
    if (!n || n <= 0) {
      return "";
    }
    if (n >= 1024 ** 3) {
      return `${(n / 1024 ** 3).toFixed(2)} GiB`;
    }
    return `${(n / 1024 ** 2).toFixed(1)} MiB`;
  }

  function pollZeroSshBackupJob({
    project,
    sid,
    messageId,
    action,
    backupType,
    targetList,
    targetCsv,
    sinceUtc,
    dispatchedAtMs,
    boxEl,
    topBadgeEl,
  }) {
    const token = ++state.activeJobPollToken;
    const maxAttempts = 300;
    let attempt = 0;
    let runningRefreshTriggered = false;
    let finalizedFollowupDone = false;

    function resolveBackupKindLabels(job) {
      const effAction = String((job && job.action) || action || "").toLowerCase();
      const effType = String((job && job.entry_type) || backupType || "").toLowerCase();
      if (
        effAction === "run_hana_disk_snapshot" ||
        effType === "hana_disk_snapshot" ||
        effType.includes("snapshot")
      ) {
        return {
          kind: "disk_snapshot",
          noun: "HANA Disk Snapshot",
          runningPhase: "Running Agent for SAP hanadiskbackup (creating HANA & GCE disk snapshot)...",
          donePhase: "HANA Disk Snapshot completed successfully",
          doneDetail: "Completed HANA Disk Snapshot (hanadiskbackup) via Secret Manager.",
          streamDetail: "Streaming live hanadiskbackup progress and HANA backup.log from Cloud Logging...",
        };
      }
      if (effAction === "run_backint_log" || effType === "backint_log" || effType.includes("log")) {
        return {
          kind: "backint_log",
          noun: "Backint Log Backup",
          runningPhase: "Executing Backint log backup...",
          donePhase: "Backint log backup finished successfully",
          doneDetail: "Completed Backint log backup via Secret Manager.",
          streamDetail: "Streaming live progress and HANA backup.log / backint.log from Cloud Logging...",
        };
      }
      if (effAction.startsWith("run_native_") || effType === "native_disk_gcs_purge") {
        return {
          kind: "option_d",
          noun: "Native Disk -> GCS Backup",
          runningPhase: "Executing Native SQL Disk -> GCS -> Purge backup...",
          donePhase: "Native SQL backup uploaded & CRC32C-verified in GCS",
          doneDetail: "Completed Option D Native Disk -> GCS -> Purge backup.",
          streamDetail: "Streaming live VM worker execution steps from Cloud Logging...",
        };
      }
      return {
        kind: "backint_full",
        noun: "Backint Data Backup",
        runningPhase: "Executing Backint data backup...",
        donePhase: "SAVE DATA finished successfully",
        doneDetail: "Completed Backint data backup via Secret Manager.",
        streamDetail: "Streaming live progress and HANA backup.log / backint.log from Cloud Logging...",
      };
    }

    function renderLiveBox({
      toneClass,
      headline,
      subline,
      detailText,
      progressPct,
      progressClass,
      phaseText,
      bytesDone,
      bytesTotal,
      backupId,
      ebids,
      gcsObjects,
      workerLogLines,
      logSources,
      backupLogLines,
      backintLogLines,
    }) {
      boxEl.className = `callout ${toneClass}`;
      const children = [
        el("div", { className: "cell-primary", text: headline }),
        el("div", { className: "cell-sub mono", text: subline }),
      ];
      if (detailText) {
        children.push(el("div", { className: "cell-sub", text: detailText }));
      }
      if (progressPct !== null && progressPct !== undefined) {
        const pctClamped = Math.max(0, Math.min(100, Number(progressPct) || 0));
        const bytesLabel =
          bytesTotal > 0
            ? `${formatBytesGiB(bytesDone)} / ${formatBytesGiB(bytesTotal)}`
            : "";
        const progEl = el("progress", {
          className: `job-progress-native${progressClass ? ` ${progressClass}` : ""}`,
        });
        progEl.max = 100;
        progEl.value = pctClamped;
        children.push(
          el("div", { className: "job-progress-wrap" }, [
            el("div", { className: "job-progress-meta" }, [
              el("span", {
                text: phaseText || (pctClamped >= 100 ? "Completed" : "Streaming backup data..."),
              }),
              el("span", {
                className: "mono",
                text: bytesLabel ? `${pctClamped}% · ${bytesLabel}` : `${pctClamped}%`,
              }),
            ]),
            progEl,
          ])
        );
      }
      if (backupId || (Array.isArray(ebids) && ebids.length)) {
        const idParts = [];
        if (backupId) {
          idParts.push(`Backup ID: ${backupId}`);
        }
        if (Array.isArray(ebids) && ebids.length) {
          idParts.push(`EBID(s): ${ebids.join(", ")}`);
        }
        children.push(
          el("div", { className: "cell-sub mono", text: idParts.join(" · ") })
        );
      }
      if (Array.isArray(gcsObjects) && gcsObjects.length) {
        children.push(
          el("div", {
            className: "cell-sub mono",
            text: `Verified GCS Object(s): ${gcsObjects.slice(0, 5).join(", ")}${gcsObjects.length > 5 ? ` (+${gcsObjects.length - 5} more)` : ""}`,
          })
        );
      }
      if (Array.isArray(workerLogLines) && workerLogLines.length) {
        const wkPre = el("pre", {
          className: "job-log-pre",
          text: workerLogLines.join("\n"),
        });
        children.push(
          el("div", { className: "job-log-section" }, [
            el("div", { className: "job-log-header" }, [
              el("span", { text: `VM Worker Execution Steps (${workerLogLines.length} lines)` }),
              el("span", { className: "mono", text: "sap_backup_jobs" }),
            ]),
            wkPre,
          ])
        );
        requestAnimationFrame(() => {
          wkPre.scrollTop = wkPre.scrollHeight;
        });
      }
      if (Array.isArray(backupLogLines) && backupLogLines.length) {
        const srcText =
          Array.isArray(logSources) && logSources.length
            ? logSources.join(", ")
            : "Cloud Logging (sap_hana_backup_log)";
        const preEl = el("pre", {
          className: "job-log-pre",
          text: backupLogLines.join("\n"),
        });
        children.push(
          el("div", { className: "job-log-section" }, [
            el("div", { className: "job-log-header" }, [
              el("span", { text: `Live HANA backup.log (${backupLogLines.length} lines)` }),
              el("span", { className: "mono", text: srcText }),
            ]),
            preEl,
          ])
        );
        requestAnimationFrame(() => {
          preEl.scrollTop = preEl.scrollHeight;
        });
      }
      if (Array.isArray(backintLogLines) && backintLogLines.length) {
        const biPre = el("pre", {
          className: "job-log-pre",
          text: backintLogLines.join("\n"),
        });
        children.push(
          el("div", { className: "job-log-section" }, [
            el("div", { className: "job-log-header" }, [
              el("span", { text: `Live HANA backint.log (${backintLogLines.length} lines)` }),
              el("span", { className: "mono", text: "sap_hana_backint_log" }),
            ]),
            biPre,
          ])
        );
        requestAnimationFrame(() => {
          biPre.scrollTop = biPre.scrollHeight;
        });
      }
      boxEl.replaceChildren(...children);
    }

    async function tick() {
      if (token !== state.activeJobPollToken || !document.body.contains(boxEl)) {
        return;
      }
      attempt += 1;
      try {
        const res = await apiRequest("/api/backup/jobs", {
          method: "POST",
          body: {
            gcp_project_id: project,
            sid,
            message_id: messageId,
            since_utc: sinceUtc,
            target_databases: targetCsv,
            include_live_logs: true,
            lookback_minutes: 15,
            limit: 15,
          },
        });
        if (token !== state.activeJobPollToken) {
          return;
        }
        let job = res.matched_job || null;
        if (!job && Array.isArray(res.jobs)) {
          job =
            res.jobs.find((j) => {
              const tsMs = Date.parse(j.timestamp || "");
              return !Number.isNaN(tsMs) && tsMs >= dispatchedAtMs - 10000;
            }) || null;
        }
        const logs = res.live_logs || {};
        const backupLines = Array.isArray(logs.backup_log_lines) ? logs.backup_log_lines : [];
        const backintLines = Array.isArray(logs.backint_log_lines) ? logs.backint_log_lines : [];
        const jobPct =
          job && job.progress_pct !== null && job.progress_pct !== undefined
            ? Number(job.progress_pct)
            : null;
        const logPct =
          logs.progress_pct !== null && logs.progress_pct !== undefined
            ? Number(logs.progress_pct)
            : null;
        const labels = resolveBackupKindLabels(job);
        const livePct =
          labels.kind === "disk_snapshot" || labels.kind === "option_d"
            ? (jobPct !== null ? jobPct : logPct)
            : (logPct !== null ? logPct : jobPct);

        const st = job ? String(job.state || "").toLowerCase() : "";
        const hostLabel =
          job && job.vm_hostname
            ? `${job.vm_hostname}${job.zone ? ` (${job.zone})` : ""}`
            : "active PRIMARY";

        if (st === "successful") {
          if (topBadgeEl) {
            topBadgeEl.className = "badge badge-ok";
            topBadgeEl.textContent = "completed · 100%";
          }
          renderLiveBox({
            toneClass: "callout-ok",
            headline: `${labels.noun} Completed Successfully on ${hostLabel} — ${job.database || targetList}`,
            subline: `Start: ${job.start_time_utc || "—"} UTC · End: ${job.end_time_utc || "—"} UTC · Message ID: ${messageId}`,
            detailText: job.message || labels.doneDetail,
            progressPct: 100,
            progressClass: "is-done",
            phaseText:
              (labels.kind === "disk_snapshot" || labels.kind === "option_d"
                ? (job && job.current_phase) || logs.current_phase
                : logs.current_phase || (job && job.current_phase)) ||
              labels.donePhase,
            bytesDone: logs.bytes_done || 0,
            bytesTotal: logs.bytes_total || 0,
            backupId: logs.backup_id || "",
            ebids: logs.ebids || [],
            gcsObjects: (job && job.gcs_objects) || [],
            workerLogLines: (job && job.log_excerpt) || [],
            logSources: logs.log_sources || [],
            backupLogLines: backupLines,
            backintLogLines: labels.kind === "disk_snapshot" ? [] : backintLines,
          });
          if (!finalizedFollowupDone) {
            finalizedFollowupDone = true;
            pushNotification({
              dedupeKey: `vm_job_ok:${sid}:${messageId}`,
              severity: "SUCCESS",
              isActive: false,
              alertBanner: false,
              desktopNotify: true,
              title: `${labels.noun} Succeeded — ${sid} / ${job.database || targetList}`,
              message:
                job.message ||
                `Completed ${labels.noun} on ${hostLabel} (${job.start_time_utc || "—"} → ${job.end_time_utc || "—"} UTC).`,
              sid,
              database: job.database || targetList,
            });
            showToast(`${labels.noun} completed for ${sid} (${job.database || targetList})`, "ok");
            refreshBackupStatus({ silent: true });
            // One trailing poll after 2.5s so final Ops Agent SAVE DATA / EBID lines are captured
            if (!logs.log_completed && labels.kind !== "disk_snapshot") {
              window.setTimeout(tick, 2500);
            }
          }
          return;
        }

        if (st === "failed" || st === "skipped_secondary") {
          if (topBadgeEl) {
            topBadgeEl.className = "badge badge-err";
            topBadgeEl.textContent = st;
          }
          renderLiveBox({
            toneClass: "callout-err",
            headline: `${labels.noun} Failed on ${hostLabel} — ${job.database || targetList} (${st})`,
            subline: `Time: ${job.end_time_utc || job.start_time_utc || "—"} UTC · Message ID: ${messageId}`,
            detailText: job.message || "Backup execution failed on VM worker.",
            progressPct: livePct !== null ? livePct : 100,
            progressClass: "is-err",
            phaseText: (job && job.current_phase) || logs.current_phase || "Failed",
            bytesDone: logs.bytes_done || 0,
            bytesTotal: logs.bytes_total || 0,
            backupId: logs.backup_id || "",
            ebids: logs.ebids || [],
            gcsObjects: (job && job.gcs_objects) || [],
            workerLogLines: (job && job.log_excerpt) || [],
            logSources: logs.log_sources || [],
            backupLogLines: backupLines,
            backintLogLines: labels.kind === "disk_snapshot" ? [] : backintLines,
          });
          pushNotification({
            dedupeKey: `vm_job_fail:${sid}:${messageId}`,
            severity: "CRITICAL",
            title: `${labels.noun} Failed — ${sid} (${job.database || targetList})`,
            message: job.message || "VM worker reported backup failure.",
            sid,
            database: job.database || targetList,
          });
          showToast(`${labels.noun} failed on ${hostLabel}: see error details`, "err");
          return;
        }

        if (st === "running" || backupLines.length > 0 || backintLines.length > 0) {
          const pctShow = livePct !== null ? livePct : 10;
          if (topBadgeEl) {
            topBadgeEl.className = "badge badge-running";
            topBadgeEl.textContent = `IN PROGRESS · ${pctShow}%`;
          }
          if (!runningRefreshTriggered) {
            runningRefreshTriggered = true;
            refreshBackupStatus({ silent: true });
          }
          const runningPhaseText =
            labels.kind === "disk_snapshot" || labels.kind === "option_d"
              ? (job && job.current_phase) || logs.current_phase || labels.runningPhase
              : logs.current_phase || (job && job.current_phase) || labels.runningPhase;
          renderLiveBox({
            toneClass: "callout-info",
            headline: `${labels.noun} In Progress on ${hostLabel} — ${(job && job.database) || targetList}`,
            subline: `Started: ${(job && job.start_time_utc) || "just now"} UTC · Message ID: ${messageId}`,
            detailText: (job && job.message) || labels.streamDetail,
            progressPct: pctShow,
            progressClass: "",
            phaseText: runningPhaseText,
            bytesDone: logs.bytes_done || 0,
            bytesTotal: logs.bytes_total || 0,
            backupId: logs.backup_id || "",
            ebids: logs.ebids || [],
            gcsObjects: (job && job.gcs_objects) || [],
            workerLogLines: (job && job.log_excerpt) || [],
            logSources: logs.log_sources || [],
            backupLogLines: backupLines,
            backintLogLines: labels.kind === "disk_snapshot" ? [] : backintLines,
          });
        }
      } catch (_err) {
        // Keep polling transiently if a single status check blips
      }
      if (attempt < maxAttempts && token === state.activeJobPollToken) {
        window.setTimeout(tick, 2000);
      } else if (token === state.activeJobPollToken) {
        boxEl.append(
          el("div", {
            className: "cell-sub",
            text: "Still running or waiting for worker — click Refresh in Tab 2 to verify M_BACKUP_CATALOG.",
          })
        );
      }
    }

    window.setTimeout(tick, 600);
  }

  function renderExecutionOutput(title, data, cardId, containerId) {
    const card = $(cardId);
    const outBox = $(containerId);
    if (card) {
      card.classList.remove("hidden");
    }
    outBox.replaceChildren();
    const topBadgeEl = statusBadge(
      data.status || "unknown",
      classifyTone(data.status)
    );
    outBox.append(
      el("div", { className: "info-row-top" }, [
        el("strong", { text: `${title} — ${data.sid || ""}` }),
        topBadgeEl,
      ])
    );
    if (data.target_primary_node) {
      const targetLine = el("div", { className: "info-row-top" }, [
        el("span", {
          className: "cell-sub mono",
          text: `Verified Active PRIMARY: ${data.target_primary_node}${data.zone ? ` (${data.zone})` : ""}`,
        }),
        data.live_primary_verified
          ? statusBadge("Live HSR Verified", "ok")
          : null,
      ]);
      outBox.append(targetLine);
    }
    if (data.failover_detected) {
      outBox.append(
        el("div", {
          className: "callout callout-warn",
          text: `HA failover detected: primary moved from ${data.previous_primary_node || "previous node"} to ${data.target_primary_node}. Backup automatically routed to the live active PRIMARY.`,
        })
      );
    }
    if (
      data.custom_hooks_plan &&
      ((Array.isArray(data.custom_hooks_plan.pre_hooks) &&
        data.custom_hooks_plan.pre_hooks.length) ||
        (Array.isArray(data.custom_hooks_plan.post_hooks) &&
          data.custom_hooks_plan.post_hooks.length))
    ) {
      const preNames = (data.custom_hooks_plan.pre_hooks || []).map(
        (h) => h.name || h.hook_id
      );
      const postNames = (data.custom_hooks_plan.post_hooks || []).map(
        (h) => h.name || h.hook_id
      );
      const hParts = [];
      if (preNames.length) {
        hParts.push(`Pre-Backup: ${preNames.join(", ")}`);
      }
      if (postNames.length) {
        hParts.push(`Post-Backup: ${postNames.join(", ")}`);
      }
      outBox.append(
        el("div", { className: "callout callout-info" }, [
          el("strong", { text: "Attached Custom Hook Scripts: " }),
          el("span", { text: hParts.join(" · ") }),
        ])
      );
    }
    if (data.error) {
      outBox.append(el("div", { className: "callout callout-err", text: data.error }));
    }
    if (
      data.status === "dispatched_zero_ssh_pubsub" ||
      data.status === "dispatched_zero_inbound_pubsub"
    ) {
      const targetArr = Array.isArray(data.target_databases)
        ? data.target_databases
        : [];
      const targetList = targetArr.length ? targetArr.join(" → ") : "ALL";
      const targetCsv = targetArr.length ? targetArr.join(",") : "ALL";
      const sinceUtc = new Date(Date.now() - 4000).toISOString();
      const isSnapDispatch =
        String(data.action || "").toLowerCase() === "run_hana_disk_snapshot" ||
        String(data.backup_type || "").toLowerCase() === "hana_disk_snapshot";
      const liveBox = el("div", { className: "callout callout-info" }, [
        el("div", {
          className: "cell-primary",
          text: `Zero-SSH backup trigger published to Cloud Pub/Sub (${data.action || data.backup_type || "backup"}).`,
        }),
        el("div", {
          className: "cell-sub mono",
          text: `Databases: ${targetList} · Secret: ${data.password_secret_name || "Secret Manager"} · Message ID: ${data.message_id || "queued"}`,
        }),
        el("div", {
          className: "cell-sub",
          text: isSnapDispatch
            ? "Waiting for outbound VM worker on the active PRIMARY — streaming live hanadiskbackup progress & HANA backup.log every 2s..."
            : "Waiting for outbound VM worker on the active PRIMARY — streaming live progress & HANA backup.log / backint.log every 2s...",
        }),
      ]);
      outBox.append(liveBox);
      const proj =
        (data.topic && data.topic.split("/")[1]) ||
        $("st-project").value.trim() ||
        state.defaultProjectId;
      if (proj && data.sid && data.message_id) {
        pollZeroSshBackupJob({
          project: proj,
          sid: data.sid,
          messageId: data.message_id,
          action: data.action || "",
          backupType: data.backup_type || "",
          targetList,
          targetCsv,
          sinceUtc,
          dispatchedAtMs: Date.now(),
          boxEl: liveBox,
          topBadgeEl,
        });
      }
    }
    const runs = data.database_results || data.planned_database_commands || [];
    runs.forEach((run) => {
      outBox.append(
        el("div", { className: "info-row-card" }, [
          el("div", { className: "info-row-top" }, [
            el("span", {
              className: "cell-primary mono",
              text: `#${run.order || 1} ${run.database}${run.wait_for_database ? ` (after ${run.wait_for_database})` : ""}`,
            }),
            statusBadge(run.status || "planned", classifyTone(run.status || "info")),
          ]),
          run.sql ? el("div", { className: "cell-sub mono", text: run.sql }) : null,
          run.stderr ? el("pre", { className: "code-block", text: run.stderr }) : null,
        ])
      );
    });
  }

  /* ------------------------------------------------------------------ */
  /* TAB 4: Automated Failed Backup Detection & Side-by-Side RCA        */
  /* ------------------------------------------------------------------ */

  function rcaFailureDedupeKey(item) {
    if (!item) {
      return "";
    }
    const tsKey =
      normalizeAlertTimestamp(item.start_time_utc || item.backup_id) || "recent";
    return `backup_fail:${item.sid || ""}:${item.database || ""}:${tsKey}`;
  }

  function isRcaItemDismissed(item) {
    if (!item) {
      return false;
    }
    const failed = (state.lastRcaScan && state.lastRcaScan.failed_backups) || [];
    if (failed.length && state.dismissedAlertKeys.has(rcaSynthesisDismissKey(failed))) {
      return true;
    }
    const key = rcaFailureDedupeKey(item);
    if (key && state.dismissedAlertKeys.has(key)) {
      return true;
    }
    const altTs = normalizeAlertTimestamp(item.start_time_utc || item.backup_id) || "recent run";
    const altKey = `backup_fail:${item.sid || ""}:${item.database || ""}:${altTs}`;
    if (state.dismissedAlertKeys.has(altKey)) {
      return true;
    }
    const notif = state.notifications.find(
      (n) => n.dedupeKey === key || n.dedupeKey === altKey
    );
    return Boolean(notif && (notif.read || notif.dismissed));
  }

  function dismissRcaItemAlerts(items) {
    const keys = [];
    (items || []).forEach((item) => {
      const k = rcaFailureDedupeKey(item);
      if (k) {
        keys.push(k);
        state.dismissedAlertKeys.add(k);
      }
      state.notifications.forEach((n) => {
        if (n.dedupeKey === k || (n.sid === item.sid && n.database === item.database)) {
          n.read = true;
          n.dismissed = true;
          if (n.dedupeKey && !keys.includes(n.dedupeKey)) {
            keys.push(n.dedupeKey);
            state.dismissedAlertKeys.add(n.dedupeKey);
          }
        }
      });
    });
    if (keys.length) {
      persistDismissedAlerts(keys);
    }
    renderNotifications();
    renderFailureAlertStrip();
    syncRcaTabBadgeFromState();
  }

  function syncRcaTabBadgeFromState() {
    const failed = (state.lastRcaScan && state.lastRcaScan.failed_backups) || [];
    if (state.lastRcaScan) {
      if (failed.length && state.dismissedAlertKeys.has(rcaSynthesisDismissKey(failed))) {
        updateRcaTabBadge(0, 0);
        return;
      }
      const unreadItems = failed.filter((it) => !isRcaItemDismissed(it));
      const unreadActive = unreadItems.filter((it) => Boolean(it.is_latest_failed)).length;
      updateRcaTabBadge(unreadItems.length, unreadActive);
      return;
    }
    const unreadNotifs = state.notifications.filter(
      (n) =>
        n.alertBanner &&
        !n.read &&
        !n.dismissed &&
        !(n.dedupeKey && state.dismissedAlertKeys.has(n.dedupeKey))
    );
    const unreadActive = unreadNotifs.filter((n) => Boolean(n.isActive)).length;
    updateRcaTabBadge(unreadNotifs.length, unreadActive);
  }

  function updateRcaTabBadge(failedCount, activeCount) {
    const badge = $("tab-rca-badge");
    if (!badge) {
      return;
    }
    const count = activeCount > 0 ? activeCount : failedCount;
    if (count > 0) {
      badge.textContent = String(count);
      badge.classList.remove("hidden");
    } else {
      badge.textContent = "0";
      badge.classList.add("hidden");
    }
  }

  async function scanFailedBackupsRca(opts) {
    const silent = Boolean(opts && opts.silent);
    if (state.rcaInFlight) {
      return;
    }
    const project = $("rca-project").value.trim();
    if (!project) {
      if (!silent) {
        showToast("Enter a GCP Project ID to scan failed backups.", "warn");
      }
      return;
    }
    state.rcaInFlight = true;
    const btn = $("btn-scan-rca");
    setBusy(btn, true, "Scanning HANA Logs...");
    updateAutoRefreshLabels();
    if (!silent) {
      hideToast();
    }
    try {
      const data = await apiRequest("/api/rca/failed-backups", {
        method: "POST",
        body: {
          gcp_project_id: project,
          sid_filter: $("rca-sid-filter").value.trim().toUpperCase(),
          vm_hostname: $("rca-vm").value.trim(),
          hdbuserstore_key: $("rca-userstore").value.trim(),
          dry_run: false,
        },
      });
      if (data.status === "error" || data.status === "not_found") {
        showToast(data.error || "Failed to scan HANA backup failures.", "err");
        return;
      }
      state.lastRcaScan = data;
      renderFailedBackupsRca(data);
      renderExecutiveOverview();
      if (!silent) {
        const fc = data.failed_count || 0;
        showToast(
          fc > 0
            ? `Detected ${fc} failed backup(s) (${data.active_failure_count || 0} active) and analyzed respective HANA logs.`
            : `Scanned ${data.total_databases_scanned || 0} database(s): no failed backups found.`,
          fc > 0 ? "warn" : "ok"
        );
      }
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      state.rcaInFlight = false;
      state.autoRefresh.rcaRemaining = state.autoRefresh.rcaSeconds;
      setBusy(btn, false);
      updateAutoRefreshLabels();
    }
  }

  function highestSeverity(failedItems) {
    const rank = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
    let best = "NONE";
    let bestScore = 0;
    failedItems.forEach((item) => {
      const sev = String((item.rca && item.rca.severity) || "").toUpperCase();
      if ((rank[sev] || 0) > bestScore) {
        bestScore = rank[sev];
        best = sev;
      }
    });
    return best;
  }

  function openFailedBackupRetryModal(item, targetDatabases) {
    const proj = (state.lastRcaScan && state.lastRcaScan.gcp_project_id) || $("rca-project").value.trim();
    const rca = item.rca || {};
    const abandon = Boolean(
      (rca.recommended_retry_flags || []).some((f) =>
        String(f).toLowerCase().includes("abandon-prepared")
      )
    );
    const btype =
      item.backup_type === "backint_log" ||
      item.backup_type === "hana_disk_snapshot" ||
      item.backup_type === "native_disk_gcs_purge"
        ? item.backup_type
        : String(item.entry_type || "").toLowerCase().includes("native")
        ? "native_disk_gcs_purge"
        : "backint_full";
    const dbLabel = targetDatabases === "ALL" ? "ALL (SYSTEMDB -> Tenants)" : targetDatabases;

    openConfirmModal({
      title: `Confirm Guided Retry (${item.sid} / ${dbLabel})`,
      confirmLabel: "Execute Live Retry",
      paragraphs: [
        `Resolves live active PRIMARY via HSR before triggering · Backup Type: ${btype} · Target: ${dbLabel}`,
        rca.safe_to_retry === false
          ? `Caution: RCA flagged pre-retry fix required (${(rca.pre_retry_fixes || []).join("; ") || rca.root_cause_category}). Confirm you have resolved the underlying issue before retrying.`
          : `RCA (${rca.root_cause_category || "verified"}) indicates safe retry on the active PRIMARY node.`,
      ],
      checks: [
        {
          key: "confirmed",
          label: `I reviewed the RCA and HANA logs for ${item.sid}/${item.database} and confirm executing live retry (${btype}).`,
          required: true,
        },
      ],
      onConfirm: async (vals) => {
        const card = $("card-rca-retry-output");
        const outBox = $("rca-retry-output-container");
        card.classList.remove("hidden");
        outBox.replaceChildren(
          el("p", { className: "muted-text", text: "Verifying live active PRIMARY via HSR and executing retry..." })
        );
        try {
          const retryRes = await apiRequest("/api/troubleshoot/retry", {
            method: "POST",
            body: {
              gcp_project_id: proj,
              sid: item.sid,
              target_vm_hostname: "",
              zone: "",
              backup_type: btype,
              instance_number: "",
              hdbuserstore_key: $("rca-userstore").value.trim() || $("st-userstore").value.trim(),
              data_disk_name: "",
              abandon_prepared_snapshot: abandon,
              target_databases: targetDatabases,
              dry_run: false,
              user_confirmed: Boolean(vals.confirmed),
            },
          });
          renderExecutionOutput(
            `Guided Retry (${item.database})`,
            retryRes,
            "card-rca-retry-output",
            "rca-retry-output-container"
          );
          card.scrollIntoView({ behavior: "smooth", block: "nearest" });
          if (classifyTone(retryRes.status) === "err") {
            pushNotification({
              dedupeKey: `retry_fail:${item.sid}:${dbLabel}:${Date.now()}`,
              severity: "CRITICAL",
              title: `Backup Retry Failed — ${item.sid} / ${dbLabel}`,
              message: retryRes.error || `Retry returned '${retryRes.status}'. Ask Gemini AI Pilot for next remediation steps.`,
              sid: item.sid,
              database: item.database,
              failedItem: item,
            });
          }
          showToast(
            `Retry status for ${item.sid}/${dbLabel}: ${retryRes.status}`,
            classifyTone(retryRes.status) === "err" ? "err" : "ok"
          );
        } catch (err) {
          outBox.replaceChildren(el("div", { className: "callout callout-err", text: err.message }));
          showToast(err.message, "err");
        }
      },
    });
  }

  function isRestoreRcaItem(item) {
    if (!item || typeof item !== "object") {
      return false;
    }
    if (String(item.incident_type || "").toLowerCase() === "restore") {
      return true;
    }
    if (String(item.restore_job_id || "").trim()) {
      return true;
    }
    if (String(item.backup_type || "").toLowerCase().startsWith("restore_")) {
      return true;
    }
    const rcaCat = String((item.rca && item.rca.root_cause_category) || "").toUpperCase();
    return rcaCat.startsWith("RESTORE_") || rcaCat === "UNKNOWN_RESTORE_FAILURE";
  }

  function rcaItemKey(item) {
    if (!item) {
      return "";
    }
    const proj =
      (state.lastRcaScan && state.lastRcaScan.gcp_project_id) ||
      item.gcp_project_id ||
      $("rca-project").value.trim() ||
      $("st-project").value.trim();
    const kind = isRestoreRcaItem(item) ? "restore" : "backup";
    return `${proj}:${kind}:${item.sid || ""}:${item.database || ""}:${item.restore_job_id || item.backup_id || item.start_time_utc || "latest"}`;
  }

  function setRcaQueueFilter(filterName) {
    const allowed = ["all", "active", "backup", "restore"];
    const next = allowed.includes(filterName) ? filterName : "all";
    state.rcaWorkbench.queueFilter = next;
    const btnMap = {
      all: "btn-rca-filter-all",
      active: "btn-rca-filter-active",
      backup: "btn-rca-filter-backup",
      restore: "btn-rca-filter-restore",
    };
    Object.keys(btnMap).forEach((k) => {
      const btn = $(btnMap[k]);
      if (btn) {
        btn.className = k === next ? "btn btn-primary btn-xs" : "btn btn-ghost btn-xs";
      }
    });
    renderRcaQueue();
  }

  function buildRcaItemFromRestoreArchive(arch) {
    const proj =
      (arch && arch.gcp_project_id) ||
      ($("res-tgt-project") && $("res-tgt-project").value.trim()) ||
      ($("rca-project") && $("rca-project").value.trim()) ||
      ($("st-project") && $("st-project").value.trim()) ||
      state.defaultProjectId ||
      "";
    const sid = String((arch && arch.sid) || "SAP").toUpperCase();
    const tenant = String((arch && arch.target_tenant_db) || sid).toUpperCase();
    const stages = Array.isArray(arch && arch.stages) ? arch.stages : [];
    const failedSt = stages.find(
      (s) => String((s && s.state) || "").toLowerCase() === "failed"
    );
    const failedTitle = String(
      (failedSt && failedSt.title) || (arch && arch.failed_stage_title) || "Restore Stage"
    );
    const failedAction = String((failedSt && failedSt.action) || "");
    const failedMsg = String(
      (failedSt && failedSt.message) ||
        (arch && arch.summary_banner) ||
        "Restore failed."
    );
    const rjid = String(
      (arch && (arch.restore_job_id || arch.archive_id)) || `restore-${Date.now()}`
    );
    const low = `${failedTitle} ${failedAction} ${(arch && arch.recovery_method_label) || ""} ${failedMsg}`.toLowerCase();
    const btype =
      low.includes("hanadiskrestore") || low.includes("disk snapshot") || low.includes("using snapshot")
        ? "restore_disk_snapshot"
        : low.includes("sr_disable") || low.includes("sr_register") || low.includes("sr_unregister") || low.includes("pacemaker")
        ? "restore_hsr"
        : "restore_backint";
    const shortStage = failedTitle.includes(":")
      ? failedTitle.split(":")[0].trim()
      : failedTitle.slice(0, 42);
    const startTs = String(
      (failedSt && failedSt.updated_at_utc) ||
        (arch && arch.archived_at_utc) ||
        new Date().toISOString()
    )
      .replace("T", " ")
      .replace("Z", "")
      .replace(" UTC", "")
      .slice(0, 19);

    return {
      incident_type: "restore",
      gcp_project_id: proj,
      sid,
      database: tenant,
      database_type: "SAP HANA",
      engine_id: "hana",
      role: "RESTORE",
      primary_node: String((arch && arch.primary_node) || (failedSt && failedSt.target_vm_hostname) || ""),
      secondary_node: String((arch && arch.secondary_node) || ""),
      primary_zone: "",
      cluster_health: "HEALTHY",
      backup_id: rjid,
      restore_job_id: rjid,
      archive_id: String((arch && arch.archive_id) || ""),
      entry_type: `Restore Failed · ${shortStage || "Recovery"}`,
      backup_type: btype,
      state: "failed",
      start_time_utc: startTs,
      end_time_utc: startTs,
      is_latest_failed: true,
      later_success_utc: "",
      catalog_message: failedMsg,
      summary_banner: String((arch && arch.summary_banner) || failedMsg),
      deployment_mode: String((arch && arch.deployment_mode) || ""),
      execution_mode: String((arch && arch.execution_mode) || "automated"),
      recovery_method: String((arch && arch.recovery_method) || ""),
      recovery_method_label: String((arch && arch.recovery_method_label) || ""),
      os_distro: String((arch && arch.os_distro) || "sles"),
      instance_number: String((arch && arch.instance_number) || "00"),
      stage_total: Number((arch && arch.stage_total) || stages.length || 1),
      stages_completed: Number((arch && arch.stages_completed) || 0),
      failed_stage_index: Number((failedSt && failedSt.stage_index) || 0),
      failed_stage_title: failedTitle,
      failed_stage_action: failedAction,
      failed_stage_vm: String((failedSt && failedSt.target_vm_hostname) || (arch && arch.primary_node) || ""),
      stages,
      plan_summary: (arch && arch.plan_summary) || {},
      log_files_checked: ["sap_restore_archives", "sap_restore_jobs"],
      hana_backup_log_excerpt: Array.isArray(arch && arch.hana_log_lines) ? arch.hana_log_lines.slice(-20) : [],
      hana_backint_log_excerpt: [],
      agent_log_excerpt:
        (failedSt && Array.isArray(failedSt.log_excerpt) && failedSt.log_excerpt.length
          ? failedSt.log_excerpt
          : Array.isArray(arch && arch.worker_log_lines)
          ? arch.worker_log_lines
          : []
        ).slice(-30),
      rca: {},
    };
  }

  function openFailedRestoreInRca(arch) {
    const item = buildRcaItemFromRestoreArchive(arch);
    if ($("rca-project") && item.gcp_project_id) {
      $("rca-project").value = item.gcp_project_id;
    }
    const existing =
      (state.lastRcaScan && Array.isArray(state.lastRcaScan.failed_backups)
        ? state.lastRcaScan.failed_backups
        : []
      ).filter(
        (it) =>
          String(it.restore_job_id || it.backup_id || "") !==
          String(item.restore_job_id || item.backup_id || "")
      );
    const merged = [item, ...existing];
    state.lastRcaScan = {
      ...(state.lastRcaScan || {}),
      status: "success",
      gcp_project_id: item.gcp_project_id || (state.lastRcaScan && state.lastRcaScan.gcp_project_id) || "",
      failed_backups: merged,
      failed_count: merged.length,
      failed_backup_count: merged.filter((f) => !isRestoreRcaItem(f)).length,
      failed_restore_count: merged.filter((f) => isRestoreRcaItem(f)).length,
      active_failure_count: merged.filter((f) => Boolean(f.is_latest_failed)).length,
    };
    switchTab("rca");
    setRcaWorkspaceMode("workbench");
    setRcaQueueFilter("all");
    renderFailedBackupsRca(state.lastRcaScan);
    selectRcaIncident(item, { subtab: "diagnosis", runRca: true, forceRefresh: true });
    showToast(
      `Loaded failed restore ${item.sid}/${item.database} (${item.restore_job_id}) into Failure RCA.`,
      "ok"
    );
  }

  function getSelectedRcaItem() {
    const failed = (state.lastRcaScan && state.lastRcaScan.failed_backups) || [];
    if (state.rcaWorkbench.selectedKey) {
      const match = failed.find((it) => rcaItemKey(it) === state.rcaWorkbench.selectedKey);
      if (match) {
        return match;
      }
    }
    return state.aiPilot.selectedItem || failed[0] || null;
  }

  function setRcaWorkspaceMode(modeName, opts) {
    const allowed = ["workbench", "analyzer"];
    const target = allowed.includes(modeName) ? modeName : "workbench";
    state.rcaWorkbench.workspaceMode = target;
    document.querySelectorAll("[data-rca-mode]").forEach((btn) => {
      const active = btn.getAttribute("data-rca-mode") === target;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    allowed.forEach((name) => {
      const panel = $(`rca-mode-${name}`);
      if (panel) {
        panel.classList.toggle("hidden", name !== target);
      }
    });
    if (state.activeTab === "rca" && !(opts && opts.skipUrlSync)) {
      syncUrlToCurrentView();
    }
    if (target === "analyzer") {
      const ta = $("rca-error-snippet");
      if (ta && !(opts && opts.skipFocus)) {
        ta.focus();
      }
    }
  }

  async function loadRcaScenarios(opts) {
    const silent = Boolean(opts && opts.silent);
    try {
      const res = await apiRequest("/api/rca/scenarios", { method: "GET" });
      if (res.status === "success" && Array.isArray(res.scenarios)) {
        state.rcaWorkbench.scenarios = res.scenarios;
        state.rcaWorkbench.scenariosLoaded = true;
        if ($("rca-scenarios-count-pill")) {
          $("rca-scenarios-count-pill").textContent = String(res.scenarios.length);
        }
        renderRcaScenariosGrid();
      }
    } catch (err) {
      if (!silent) {
        showToast(err.message || "Failed to load real-world RCA scenarios.", "err");
      }
    }
  }

  function setRcaScenarioFilter(domain) {
    state.rcaWorkbench.scenarioFilter = domain || "all";
    document.querySelectorAll(".rca-scen-filter-btn").forEach((btn) => {
      const active = (btn.getAttribute("data-scen-domain") || "all") === state.rcaWorkbench.scenarioFilter;
      btn.className = active
        ? "btn btn-primary btn-xs rca-scen-filter-btn"
        : "btn btn-ghost btn-xs rca-scen-filter-btn";
    });
    renderRcaScenariosGrid();
  }

  async function launchRcaScenarioSimulation(scenarioId, triggerBtn) {
    if (!scenarioId) {
      return;
    }
    setBusy(triggerBtn, true, "Running AI RCA...");
    hideToast();
    try {
      const sidFilter = ($("rca-sid-filter") && $("rca-sid-filter").value.trim().split(",")[0].trim()) || "";
      const proj = ($("rca-project") && $("rca-project").value.trim()) || ($("st-project") && $("st-project").value.trim()) || "";
      const res = await apiRequest("/api/rca/scenarios/simulate", {
        method: "POST",
        body: {
          scenario_id: scenarioId,
          sid: sidFilter,
          gcp_project_id: proj,
          reasoning_mode: "fast",
        },
      });
      if (res.status !== "success" || !res.incident) {
        showToast(res.error || "Could not simulate scenario.", "err");
        return;
      }
      const inc = res.incident;
      const key = rcaItemKey(inc);
      if (res.bundle && res.bundle.status === "success") {
        state.rcaWorkbench.investigationsByKey[key] = res.bundle;
      }
      if (!state.lastRcaScan) {
        state.lastRcaScan = {
          gcp_project_id: inc.gcp_project_id,
          failed_backups: [inc],
          total_databases_scanned: 1,
          total_sids_scanned: 1,
          active_failure_count: 1,
        };
      } else {
        const existing = (state.lastRcaScan.failed_backups || []).filter(
          (it) => !(it.simulated && it.scenario_id === scenarioId)
        );
        state.lastRcaScan.failed_backups = [inc, ...existing];
      }
      setRcaQueueFilter("all");
      setRcaWorkspaceMode("workbench");
      selectRcaIncident(inc, { subtab: "diagnosis", forceRefresh: false });
      showToast(`Simulated scenario "${inc.scenario_title || scenarioId}" loaded in AI Investigation Workbench.`, "ok");
    } catch (err) {
      showToast(err.message || "Scenario simulation failed.", "err");
    } finally {
      setBusy(triggerBtn, false);
    }
  }

  function renderRcaScenariosGrid() {
    const grid = $("rca-scenarios-grid");
    if (!grid) {
      return;
    }
    const scenarios = state.rcaWorkbench.scenarios || [];
    if (!scenarios.length) {
      grid.replaceChildren(
        el("p", { className: "muted-text", text: "Loading real-world SAP failure scenarios..." })
      );
      return;
    }
    const domain = state.rcaWorkbench.scenarioFilter || "all";
    const visible =
      domain === "all"
        ? scenarios
        : scenarios.filter((s) => String(s.domain || "") === domain);

    if (!visible.length) {
      grid.replaceChildren(
        el("p", { className: "muted-text", text: "No scenarios match the selected domain filter." })
      );
      return;
    }

    const cards = visible.map((sc) => {
      const prio = String(sc.priority || "P1").toUpperCase();
      const prioClass = prio === "P0" ? "is-p0" : prio === "P2" ? "is-p2" : "is-p1";
      const prioTone = prio === "P0" ? "err" : prio === "P2" ? "info" : "warn";
      const isRestore = String(sc.incident_type || "") === "restore";

      const runBtn = el("button", {
        type: "button",
        className: "btn btn-primary btn-sm",
        text: "Run AI RCA Walkthrough",
      });
      runBtn.addEventListener("click", () => launchRcaScenarioSimulation(sc.scenario_id, runBtn));

      const copyLogBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-xs",
        text: "Open in Log Analyzer",
      });
      copyLogBtn.addEventListener("click", () => {
        if ($("rca-sid")) {
          $("rca-sid").value = sc.default_sid || "";
        }
        if ($("rca-backup-type")) {
          $("rca-backup-type").value = sc.backup_type || "unknown";
        }
        if ($("rca-error-snippet")) {
          $("rca-error-snippet").value = (sc.log_excerpt || []).join("\n");
        }
        setRcaWorkspaceMode("analyzer");
      });

      const firstLog = (sc.log_excerpt && sc.log_excerpt[0]) || sc.catalog_message || "";

      return el("article", { className: `rca-scenario-card ${prioClass}` }, [
        el("div", { className: "rca-scenario-head" }, [
          el("div", { className: "row-actions" }, [
            statusBadge(`${prio} · ${sc.severity || "HIGH"}`, prioTone),
            statusBadge(isRestore ? "RESTORE" : "BACKUP", isRestore ? "warn" : "neutral"),
            statusBadge(sc.domain_label || sc.domain || "SAP", "neutral"),
          ]),
          el("span", { className: "cell-sub mono", text: sc.engine_label || "SAP HANA" }),
        ]),
        el("h3", { className: "rca-scenario-title", text: sc.title || sc.scenario_id }),
        el("div", { className: "rca-scenario-meta" }, [
          el("span", { text: sc.real_world_context || "" }),
          el("div", { className: "rca-scenario-impact" }, [
            el("strong", { text: "Business / RPO Impact: " }),
            el("span", { text: sc.business_impact || "" }),
          ]),
        ]),
        el("pre", { className: "rca-scenario-snippet", text: firstLog }),
        el("div", { className: "cell-sub" }, [
          el("strong", { text: "Typical Fix: " }),
          el("span", { text: sc.typical_fix_summary || "" }),
        ]),
        el("div", { className: "rca-scenario-foot" }, [copyLogBtn, runBtn]),
      ]);
    });

    grid.replaceChildren(...cards);
  }

  function setRcaSubtab(subtabName) {
    const allowed = ["diagnosis", "evidence", "chat", "archive"];
    const target = allowed.includes(subtabName) ? subtabName : "diagnosis";
    state.rcaWorkbench.activeSubtab = target;
    document.querySelectorAll(".rca-subtab-btn").forEach((btn) => {
      const active = btn.getAttribute("data-subtab") === target;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    allowed.forEach((name) => {
      const panel = $(`rca-view-${name}`);
      if (panel) {
        panel.classList.toggle("hidden", name !== target);
      }
    });
    if (target === "archive" && !state.rcaWorkbench.archivesLoaded) {
      loadRcaArchives({ silent: true });
    }
  }

  function jumpToRcaEvidence(citeId) {
    state.rcaWorkbench.highlightedCite = String(citeId || "").trim();
    setRcaSubtab("evidence");
    const item = getSelectedRcaItem();
    const bundle = item ? state.rcaWorkbench.investigationsByKey[rcaItemKey(item)] : null;
    renderRcaEvidenceView(item, bundle);
    const targetCard = document.querySelector(
      `[data-evidence-id="${state.rcaWorkbench.highlightedCite.replace(/[^A-Za-z0-9_-]/g, "")}"]`
    );
    if (targetCard) {
      targetCard.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }

  function rcaSynthesisDismissKey(failedItems) {
    const proj =
      (state.lastRcaScan && state.lastRcaScan.gcp_project_id) ||
      $("rca-project").value.trim() ||
      $("st-project").value.trim() ||
      "default";
    const sig = (failedItems || [])
      .map((f) => `${f.sid || ""}:${f.database || ""}:${f.backup_id || f.start_time_utc || ""}`)
      .sort()
      .join("+")
      .replace(/[^A-Za-z0-9:_ ./+-]/g, "_")
      .slice(0, 115);
    return `rca_syn:${proj}:${sig}`.slice(0, 158);
  }

  function renderFleetSynthesisBanner(synRes) {
    const banner = $("rca-fleet-synthesis-banner");
    if (!banner) {
      return;
    }
    const syn = synRes && synRes.synthesis;
    const failed = (state.lastRcaScan && state.lastRcaScan.failed_backups) || [];
    if (!syn || !failed.length) {
      banner.classList.add("hidden");
      return;
    }
    const clusters = syn.clusters || [];
    if ($("rca-kpi-failed")) {
      $("rca-kpi-failed").textContent = String(clusters.length || failed.length);
      $("rca-kpi-failed-meta").textContent = syn.shared_cause_detected
        ? `Shared cause across ${failed.length} failure(s)`
        : `${failed.length} failure(s) in ${clusters.length || failed.length} cluster(s)`;
    }
    if (syn.max_rpo_risk_label && $("rca-kpi-severity-meta")) {
      $("rca-kpi-severity-meta").textContent = syn.max_rpo_risk_label;
    }

    const dismissKey = rcaSynthesisDismissKey(failed);
    if (state.dismissedAlertKeys.has(dismissKey)) {
      banner.classList.add("hidden");
      return;
    }

    banner.classList.remove("hidden");
    $("rca-synthesis-headline").textContent = syn.headline || "Fleet failure synthesis ready.";
    $("rca-synthesis-brief").textContent = syn.executive_brief || "";
    $("rca-synthesis-model").textContent = synRes.model ? `Model: ${synRes.model}` : "";
    const sharedBadge = $("rca-synthesis-shared-badge");
    if (sharedBadge) {
      sharedBadge.classList.toggle("hidden", !syn.shared_cause_detected);
    }

    const chipBox = $("rca-synthesis-clusters");
    chipBox.replaceChildren();
    clusters.forEach((cl) => {
      const sids = (cl.affected_sids || []).join(", ");
      const chip = el("button", {
        type: "button",
        className: "chip-btn",
        text: `${cl.title || cl.cluster_id}${sids ? ` · ${sids}` : ""}`,
      });
      chip.addEventListener("click", () => {
        const firstSid = (cl.affected_sids || [])[0];
        const match = failed.find((f) => f.sid === firstSid);
        if (match) {
          selectRcaIncident(match, { subtab: "diagnosis", forceRefresh: false });
        }
      });
      chipBox.append(chip);
    });
  }

  async function loadFleetSynthesis(failedItems) {
    const proj =
      (state.lastRcaScan && state.lastRcaScan.gcp_project_id) ||
      $("rca-project").value.trim() ||
      $("st-project").value.trim();
    if (!proj || !failedItems || !failedItems.length) {
      renderFleetSynthesisBanner(null);
      return;
    }
    try {
      const res = await apiRequest("/api/rca/fleet-synthesis", {
        method: "POST",
        body: {
          gcp_project_id: proj,
          failed_backups: failedItems,
          dry_run: false,
        },
      });
      state.rcaWorkbench.fleetSynthesis = res;
      renderFleetSynthesisBanner(res);
    } catch (_err) {
      renderFleetSynthesisBanner(null);
    }
  }

  function downloadIncidentBrief(item, bundle) {
    const md =
      (bundle && bundle.incident_brief_markdown) ||
      `# Backup Failure Brief — ${item.sid} / ${item.database}\n\n${(item.rca && item.rca.summary) || ""}\n`;
    const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `rca-brief-${String(item.sid || "sap").toLowerCase()}-${String(item.database || "db").toLowerCase()}.md`;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast(`Exported secret-redacted Incident Brief (.md) for ${item.sid}/${item.database}.`, "ok");
  }

  function openArchiveRcaModal(item, bundle) {
    const proj =
      (state.lastRcaScan && state.lastRcaScan.gcp_project_id) ||
      item.gcp_project_id ||
      $("rca-project").value.trim() ||
      $("st-project").value.trim();
    const inv = (bundle && bundle.investigation) || {};
    const rca = item.rca || {};
    const defaultStatus = item.is_latest_failed ? "mitigated" : "resolved";

    const statusSelect = el("select", { className: "rca-archive-note-input" }, [
      el("option", { value: "resolved", text: "Resolved (Fixed & Verified)" }),
      el("option", { value: "mitigated", text: "Mitigated (Workaround / Monitoring)" }),
      el("option", { value: "intentional", text: "Intentional (Planned Cancel / Rehearsal)" }),
      el("option", { value: "open", text: "Open (Escalated / Pending Change)" }),
    ]);
    statusSelect.value =
      String(inv.root_cause_category || rca.root_cause_category || "").includes("CANCEL")
        ? "intentional"
        : defaultStatus;

    const noteInput = el("input", {
      type: "text",
      className: "rca-archive-note-input",
      maxlength: "800",
      placeholder: "e.g. Purged 2 verified staging backups and lowered disk_retention_count to 2",
    });
    const actionInput = el("input", {
      type: "text",
      className: "rca-archive-note-input",
      maxlength: "300",
      placeholder: "e.g. purge_verified_staging + retry_backup",
    });

    const formWrap = el("div", { className: "stack-list" }, [
      el("label", { className: "field" }, [
        el("span", { text: "Resolution Status" }),
        statusSelect,
      ]),
      el("label", { className: "field" }, [
        el("span", { text: "Operator Resolution Note (stored in Cloud Logging sap_rca_archives)" }),
        noteInput,
      ]),
      el("label", { className: "field" }, [
        el("span", { text: "Action Taken (Optional)" }),
        actionInput,
      ]),
    ]);

    openConfirmModal({
      title: `Archive Verified RCA (${item.sid} / ${item.database})`,
      confirmLabel: "Save RCA to Cloud Logging",
      paragraphs: [
        `Persists the structured diagnosis, verification probe trace, and resolution note into Cloud Logging (sap_rca_archives) so future incidents match against this case.`,
        formWrap,
      ],
      checks: [],
      onConfirm: async () => {
        try {
          const res = await apiRequest("/api/rca/archives", {
            method: "POST",
            body: {
              gcp_project_id: proj,
              sid: item.sid,
              database: item.database || item.sid,
              engine_id: item.engine_id || "hana",
              database_type: item.database_type || "SAP HANA",
              backup_type: item.backup_type || "backint_full",
              backup_id: String(item.backup_id || ""),
              primary_node: item.primary_node || "",
              failed_at_utc: item.start_time_utc || "",
              root_cause_category:
                inv.root_cause_category || rca.root_cause_category || "UNKNOWN_BACKUP_FAILURE",
              severity: inv.severity || rca.severity || "HIGH",
              confidence_pct:
                typeof inv.confidence_pct === "number" ? inv.confidence_pct : 80,
              retry_verdict: inv.retry_verdict || "FIX_PREREQ_FIRST",
              summary: inv.executive_summary || rca.summary || "",
              resolution_status: statusSelect.value,
              resolution_note: noteInput.value.trim(),
              action_taken: actionInput.value.trim(),
              verification_probes: (bundle && bundle.verification_probes) || [],
              causal_timeline: inv.causal_timeline || [],
              hypotheses: inv.hypotheses || [],
              recommended_actions: inv.recommended_actions || [],
              evidence_items: (bundle && bundle.evidence_items) || [],
            },
          });
          showToast(
            `Archived RCA ${res.archive && res.archive.archive_id ? res.archive.archive_id : ""} to Cloud Logging.`,
            "ok"
          );
          dismissRcaItemAlerts([item]);
          await loadRcaArchives({ silent: true });
          setRcaSubtab("archive");
        } catch (err) {
          showToast(err.message, "err");
        }
      },
    });
  }

  async function executeRcaZeroSshAction(item, actionId, bundle) {
    const proj =
      (state.lastRcaScan && state.lastRcaScan.gcp_project_id) ||
      item.gcp_project_id ||
      $("rca-project").value.trim() ||
      $("st-project").value.trim();

    if (actionId === "retry_backup") {
      openFailedBackupRetryModal(
        item,
        item.database === "ALL_DATABASES" ? "ALL" : item.database
      );
      return;
    }
    if (actionId === "retry_backup_abandon_snapshot") {
      const enriched = {
        ...item,
        backup_type: "hana_disk_snapshot",
        rca: {
          ...(item.rca || {}),
          recommended_retry_flags: ["-abandon-prepared=TRUE"],
        },
      };
      openFailedBackupRetryModal(enriched, "ALL");
      return;
    }
    if (actionId === "open_config_tab") {
      if ($("cfg-sid")) {
        $("cfg-sid").value = item.sid || "";
      }
      switchTab("configure");
      showToast(`Opened Tab 1 Configuration for SID ${item.sid}.`, "ok");
      return;
    }
    if (actionId === "open_restore_tab") {
      if ($("res-src-project")) {
        $("res-src-project").value = proj;
      }
      if ($("res-tgt-project")) {
        $("res-tgt-project").value = proj;
      }
      if ($("res-src-sid")) {
        $("res-src-sid").value = item.sid || "";
      }
      if ($("res-tgt-sid")) {
        $("res-tgt-sid").value = item.sid || "";
      }
      if ($("res-src-vm") && item.primary_node) {
        $("res-src-vm").value = item.primary_node;
      }
      if ($("res-tgt-vm") && item.primary_node) {
        $("res-tgt-vm").value = item.primary_node;
      }
      if ($("res-tenant-db") && item.database && item.database !== "ALL_DATABASES") {
        $("res-tenant-db").value = item.database;
      }
      if ($("res-os-distro") && item.os_distro) {
        $("res-os-distro").value = item.os_distro;
      }
      if (isRestoreRcaItem(item)) {
        const isSnap = String(item.backup_type || "") === "restore_disk_snapshot";
        const srcBtn = isSnap ? $("src-btn-snapshot") : $("src-btn-backint");
        if (srcBtn) {
          srcBtn.click();
        }
        if ($("res-recovery-method") && item.recovery_method) {
          const rmSel = $("res-recovery-method");
          const hasOpt = Array.from(rmSel.options || []).some(
            (o) => o.value === item.recovery_method
          );
          if (hasOpt) {
            rmSel.value = item.recovery_method;
            rmSel.dispatchEvent(new Event("change"));
          }
        }
        const snapMatch = String(item.recovery_method_label || "").match(
          /snapshot:\s*([a-z0-9][a-z0-9-]{2,62})/i
        );
        if (snapMatch && $("res-snapshot-name")) {
          $("res-snapshot-name").value = snapMatch[1];
          state.restoreSnapshotManuallyPicked = true;
        } else {
          state.restoreSnapshotManuallyPicked = false;
        }
      }
      setRestoreViewMode("setup");
      switchTab("restore");
      setRestoreWizardStep(3, { validateBeforeAdvance: false });
      showToast(`Pre-filled Tab 3 Restore & Recovery Wizard for ${item.sid}/${item.database}.`, "ok");
      return;
    }
    const RESTORE_FIX_ACTIONS = {
      run_restore_step_preflight: {
        title: "Run Restore Pre-Flight Validation",
        mutating: false,
        detail: "Read-only check of Agent for SAP, Backint parameters.json, Pacemaker CLI, and SYSTEMDB recovery privileges.",
      },
      run_hsr_restore_disable_primary: {
        title: "Safely Disable Primary HSR (Start -> sr_disable -> Stop)",
        mutating: true,
        detail: "Starts Primary HANA if currently stopped, runs hdbnsutil -sr_disable while online (preventing rc=110), then runs HDB stop cleanly ready for hanadiskrestore.",
      },
      run_restore_step_post_backup: {
        title: "Take Post-Restore Full Backups (SYSTEMDB + Tenant)",
        mutating: true,
        detail: "Runs fresh Backint full data backups for SYSTEMDB and target tenant on Primary (required before HSR Secondary registration).",
      },
      run_restore_step_verify_primary_hsr: {
        title: "Verify / Re-Enable Primary HSR",
        mutating: true,
        detail: "Checks hdbnsutil -sr_state on Primary and re-enables HSR with the captured Primary site name if needed.",
      },
      run_hsr_restore_rejoin_secondary: {
        title: "Re-Register & Start Secondary Node",
        mutating: true,
        detail: "Re-registers Secondary using the captured pre-unregister site name and replication mode, then starts Secondary HANA.",
      },
      run_restore_step_check_hsr_sync: {
        title: "Check HSR ACTIVE Synchronization",
        mutating: false,
        detail: "Polls systemReplicationStatus.py on Primary to verify whether all HANA services report ACTIVE.",
      },
      run_restore_step_exit_maint: {
        title: "Cleanup Pacemaker Resources & Exit Maintenance Mode",
        mutating: true,
        detail: "Runs crm/pcs resource cleanup and disables Pacemaker maintenance-mode=false. Only run after HSR reports ACTIVE (or after rollback).",
      },
      run_restore_step_final_validate: {
        title: "Final HANA & Cluster Health Validation",
        mutating: false,
        detail: "Read-only verification of M_DATABASES, sapcontrol GetProcessList, and Pacemaker/SAPHanaSR status.",
      },
    };
    if (RESTORE_FIX_ACTIONS[actionId]) {
      const meta = RESTORE_FIX_ACTIONS[actionId];
      const capHsr =
        item.captured_hsr_config ||
        (bundle &&
          bundle.restore_stage_posture &&
          bundle.restore_stage_posture.captured_hsr_config) ||
        {};
      const dispatchBody = {
        gcp_project_id: proj,
        sid: item.sid,
        engine_id: item.engine_id || "hana",
        action: actionId,
        target_vm_hostname: item.primary_node || item.failed_stage_vm || "",
        secondary_vm_hostname: item.secondary_node || "",
        target_tenant_db:
          item.database && item.database !== "ALL_DATABASES"
            ? item.database
            : item.sid,
        instance_number: item.instance_number || "",
        os_distro: item.os_distro === "rhel" ? "rhel" : "sles",
        deployment_mode: item.deployment_mode || "",
        restore_job_id: item.restore_job_id || "",
        hsr_replication_mode: capHsr.replication_mode || "",
        user_confirmed: true,
        dry_run: false,
      };
      const runFixNow = async (confirmedFlag) => {
        try {
          const res = await apiRequest("/api/rca/action", {
            method: "POST",
            body: { ...dispatchBody, user_confirmed: Boolean(confirmedFlag) },
          });
          renderExecutionOutput(
            `Zero-SSH ${meta.title} (${item.sid}/${dispatchBody.target_tenant_db})`,
            res,
            "card-rca-retry-output",
            "rca-retry-output-container"
          );
          showToast(
            res.message || `Dispatched ${actionId} for ${item.sid} (${res.status}).`,
            classifyTone(res.status) === "err" ? "err" : "ok"
          );
        } catch (err) {
          showToast(err.message, "err");
        }
      };
      if (!meta.mutating) {
        await runFixNow(true);
        return;
      }
      const targetNodeLabel =
        actionId === "run_hsr_restore_rejoin_secondary"
          ? dispatchBody.secondary_vm_hostname || "secondary"
          : dispatchBody.target_vm_hostname || "primary";
      openConfirmModal({
        title: `Confirm Zero-SSH Restore Fix: ${meta.title}`,
        confirmLabel: `Dispatch ${actionId}`,
        paragraphs: [
          `Target: ${item.sid} / ${dispatchBody.target_tenant_db} on VM ${targetNodeLabel} (Zero-SSH Pub/Sub pull, audited in Cloud Logging).`,
          meta.detail,
        ],
        checks: [
          {
            key: "confirmed",
            label: `I confirm dispatching Zero-SSH ${actionId} on ${targetNodeLabel} for SID ${item.sid}.`,
            required: true,
          },
        ],
        onConfirm: async (vals) => {
          await runFixNow(Boolean(vals.confirmed));
        },
      });
      return;
    }
    if (actionId === "archive_rca") {
      openArchiveRcaModal(item, bundle);
      return;
    }
    if (actionId === "refresh_telemetry") {
      try {
        const res = await apiRequest("/api/rca/action", {
          method: "POST",
          body: {
            gcp_project_id: proj,
            sid: item.sid,
            engine_id: item.engine_id || "hana",
            action: "refresh_telemetry",
            user_confirmed: true,
            dry_run: false,
          },
        });
        renderExecutionOutput(
          `Zero-SSH Telemetry Refresh (${item.sid})`,
          res,
          "card-rca-retry-output",
          "rca-retry-output-container"
        );
        showToast(`Dispatched read-only refresh_telemetry for ${item.sid}.`, "ok");
      } catch (err) {
        showToast(err.message, "err");
      }
      return;
    }
    if (actionId === "purge_verified_staging") {
      openConfirmModal({
        title: `Confirm Zero-SSH Purge Verified Staging (${item.sid})`,
        confirmLabel: "Dispatch purge_verified_staging",
        paragraphs: [
          `Dispatches allow-listed Pub/Sub action purge_verified_staging to ${item.sid} (${item.database_type || "DB"}).`,
          "Safety guarantee: the VM worker verifies each staging file's matching GCS object & CRC32C checksum before removing local copies and preserves your configured retention floor.",
        ],
        checks: [
          {
            key: "confirmed",
            label: `I confirm dispatching Zero-SSH purge_verified_staging for ${item.sid} (audited in Cloud Logging).`,
            required: true,
          },
        ],
        onConfirm: async (vals) => {
          try {
            const res = await apiRequest("/api/rca/action", {
              method: "POST",
              body: {
                gcp_project_id: proj,
                sid: item.sid,
                engine_id: item.engine_id || "hana",
                action: "purge_verified_staging",
                bucket_name: (bundle && bundle.bucket_name) || item.bucket_name || "",
                staging_dir: item.staging_dir || "",
                disk_retention_count: 2,
                user_confirmed: Boolean(vals.confirmed),
                dry_run: false,
              },
            });
            renderExecutionOutput(
              `Zero-SSH Purge Verified Staging (${item.sid})`,
              res,
              "card-rca-retry-output",
              "rca-retry-output-container"
            );
            showToast(
              `Dispatched purge_verified_staging for ${item.sid} (${res.status}).`,
              classifyTone(res.status) === "err" ? "err" : "ok"
            );
          } catch (err) {
            showToast(err.message, "err");
          }
        },
      });
    }
  }

  function renderRcaDynamicChips(item, bundle) {
    const chipBox = $("ai-pilot-chips");
    if (!chipBox) {
      return;
    }
    const inv = (bundle && bundle.investigation) || {};
    const prompts =
      (inv.dynamic_followup_prompts && inv.dynamic_followup_prompts.length)
        ? inv.dynamic_followup_prompts
        : [
            `Explain the exact root cause for ${item ? `${item.sid}/${item.database}` : "this failure"} citing [E#] evidence.`,
            "What is the PITR / RPO exposure if the next scheduled backup is delayed?",
            "Recommend safe Zero-SSH remediation steps and retry verdict.",
            "Draft a concise stakeholder / CAB incident update.",
          ];
    chipBox.replaceChildren();
    prompts.forEach((pText) => {
      const btn = el("button", {
        type: "button",
        className: "chip-btn ai-chip",
        text: pText,
      });
      btn.addEventListener("click", () => askGeminiAiPilot(pText, false));
      chipBox.append(btn);
    });
  }

  function renderRcaWorkbenchHeader(item, bundle) {
    const hdr = $("rca-workbench-header");
    if (!hdr) {
      return;
    }
    if (!item) {
      hdr.replaceChildren(
        el("div", null, [
          el("h2", { className: "card-title", text: "AI Failure Investigation Workbench" }),
          el("p", {
            className: "muted-text",
            text: "No failed backup selected. Scan fleet failures above or paste an external alert snippet to launch autonomous investigation.",
          }),
        ])
      );
      return;
    }

    const inv = (bundle && bundle.investigation) || {};
    const rca = item.rca || {};
    const verdict = inv.retry_verdict || (rca.safe_to_retry ? "SAFE_TO_RETRY" : "FIX_PREREQ_FIRST");
    const verdictLabel =
      inv.retry_verdict_label ||
      (item.is_latest_failed
        ? rca.safe_to_retry
          ? "SAFE TO RETRY"
          : "FIX PREREQUISITE FIRST"
        : "RECOVERED (30d)");
    const verdictTone =
      verdict === "RECOVERED_NO_ACTION" || verdict === "SAFE_TO_RETRY"
        ? "ok"
        : verdict === "BLOCKED_INFRA_OR_HA"
        ? "err"
        : "warn";

    const diskPct =
      typeof item.hana_log_usage_pct === "number"
        ? `${item.hana_log_usage_pct}%`
        : typeof item.backup_disk_usage_pct === "number"
        ? `${item.backup_disk_usage_pct}%`
        : "N/A";

    const isBusy = state.rcaWorkbench.investigatingKey === rcaItemKey(item);
    const hasBundle = Boolean(bundle && bundle.investigation);
    const reinvestBtn = el("button", {
      type: "button",
      className: hasBundle ? "btn btn-ghost btn-sm" : "btn btn-primary btn-sm",
      text: isBusy ? "Running RCA..." : hasBundle ? "Re-Run RCA" : "Run AI RCA",
      disabled: isBusy,
    });
    reinvestBtn.addEventListener("click", () =>
      investigateRcaItem(item, { reasoningMode: "fast", forceRefresh: true })
    );

    const deepBtn = el("button", {
      type: "button",
      className: "btn btn-ghost btn-sm",
      text: "Deep Reasoning",
      disabled: isBusy,
    });
    deepBtn.addEventListener("click", () =>
      investigateRcaItem(item, { reasoningMode: "deep", forceRefresh: true })
    );

    const exportBtn = el("button", {
      type: "button",
      className: "btn btn-ghost btn-sm",
      text: "Export Brief (.md)",
    });
    exportBtn.addEventListener("click", () => downloadIncidentBrief(item, bundle));

    const archiveBtn = el("button", {
      type: "button",
      className: "btn btn-primary btn-sm",
      text: "Archive RCA",
    });
    archiveBtn.addEventListener("click", () => openArchiveRcaModal(item, bundle));

    const dismissed = isRcaItemDismissed(item);
    const dismissAlertBtn = !dismissed
      ? el("button", {
          type: "button",
          className: "btn btn-ghost btn-sm",
          text: "Dismiss Alert",
        })
      : null;
    if (dismissAlertBtn) {
      dismissAlertBtn.addEventListener("click", () => {
        dismissRcaItemAlerts([item]);
        renderRcaWorkbenchHeader(item, bundle);
        showToast(`Dismissed alert badge for ${item.sid}/${item.database}.`, "ok");
      });
    }

    const isRestore = isRestoreRcaItem(item);
    const sevBadge = String(inv.severity || rca.severity || "HIGH").toUpperCase();
    const metaStripItems = isRestore
      ? [
          el("span", {
            text: `Nodes: ${item.primary_node || "—"}${item.secondary_node ? ` / ${item.secondary_node}` : ""}`,
          }),
          el("span", {
            text: `Job: ${item.restore_job_id || item.backup_id || "—"}`,
          }),
          el("span", { text: `Failed: ${item.start_time_utc || "—"}` }),
        ]
      : [
          el("span", { text: `Primary: ${item.primary_node || "—"}` }),
          el("span", { text: `Type: ${item.entry_type || item.backup_type || "—"}` }),
          el("span", { text: `Failed: ${item.start_time_utc || "—"}` }),
          diskPct !== "N/A" ? el("span", { text: `Disk/Log: ${diskPct}` }) : null,
        ].filter(Boolean);

    hdr.replaceChildren(
      el("div", { className: "rca-workbench-header-top" }, [
        el("div", null, [
          el("div", { className: "title-row" }, [
            el("h2", { className: "card-title mono", text: `${item.sid} / ${item.database}` }),
            statusBadge(isRestore ? "RESTORE" : "BACKUP", isRestore ? "warn" : "info"),
            statusBadge(sevBadge, classifyTone(sevBadge)),
          ]),
        ]),
        el("div", { className: "row-actions" }, [
          reinvestBtn,
          archiveBtn,
          dismissAlertBtn,
        ]),
      ]),
      el("div", { className: "rca-workbench-meta-strip mono" }, metaStripItems)
    );
  }

  function renderRcaDiagnosisView(item, bundle) {
    const box = $("rca-view-diagnosis");
    if (!box) {
      return;
    }
    if (!item) {
      box.replaceChildren(
        el("p", {
          className: "muted-text",
          text: "No incident selected. Scan fleet failures above or paste an external alert snippet.",
        })
      );
      return;
    }

    const key = rcaItemKey(item);
    const isBusy = state.rcaWorkbench.investigatingKey === key;
    if (isBusy && !bundle) {
      box.replaceChildren(
        el("div", {
          className: "callout callout-info",
          text: `Running autonomous read-only verification probes (GCS bucket posture, console audit correlation, Option D/Backint worker logs, restore archives, past RCA memory) & Gemini structured RCA for ${item.sid}/${item.database}...`,
        })
      );
      return;
    }

    // On-demand RCA gate: do NOT display or run AI RCA until the user explicitly clicks Run AI RCA!
    if (!bundle || !bundle.investigation) {
      const runBtn = el("button", {
        type: "button",
        className: "btn btn-primary",
        text: "Run AI RCA for This Failure",
      });
      runBtn.addEventListener("click", () =>
        investigateRcaItem(item, { reasoningMode: "fast", forceRefresh: true })
      );
      const deepRunBtn = el("button", {
        type: "button",
        className: "btn btn-ghost",
        text: "Run Deep Reasoning RCA",
      });
      deepRunBtn.addEventListener("click", () =>
        investigateRcaItem(item, { reasoningMode: "deep", forceRefresh: true })
      );
      const errPreview =
        item.catalog_message ||
        (item.rca && item.rca.summary) ||
        "Failure detected in recent telemetry. Click 'Run AI RCA for This Failure' to run read-only verification probes and generate root-cause analysis.";
      const previewParts = [
        el("div", { className: "rca-verdict-box is-err" }, [
          el("div", { className: "info-row-top" }, [
            el("div", { className: "title-row" }, [
              statusBadge("FAILED INCIDENT", "err"),
              statusBadge(isRestoreRcaItem(item) ? "RESTORE" : "BACKUP", "warn"),
              el("strong", {
                className: "mono",
                text: `${item.sid || "SAP"} / ${item.database || "DB"}`,
              }),
            ]),
            el("span", {
              className: "cell-sub mono",
              text: `Failed: ${item.start_time_utc || "—"}`,
            }),
          ]),
          el("p", { className: "ai-md-p", text: errPreview }),
          el("div", { className: "row-actions" }, [runBtn, deepRunBtn]),
        ]),
      ];
      if (isRestoreRcaItem(item) && Array.isArray(item.stages) && item.stages.length) {
        previewParts.push(
          el("div", null, [
            el("div", {
              className: "rca-section-label",
              text: `Failed Restore Pipeline Snapshot (${item.stages_completed || 0}/${item.stage_total || item.stages.length} stages completed)`,
            }),
            el(
              "div",
              { className: "stack-list" },
              item.stages.map((st) => {
                const stState = String(st.state || "pending").toLowerCase();
                const stTone =
                  stState === "succeeded" ? "ok" : stState === "failed" ? "err" : "neutral";
                return el("div", { className: "info-row-card" }, [
                  el("div", { className: "info-row-top" }, [
                    el("strong", { text: st.title || `Stage ${st.stage_index}` }),
                    statusBadge(stState.toUpperCase(), stTone),
                  ]),
                  st.message ? el("div", { className: "cell-sub", text: st.message }) : null,
                ]);
              })
            ),
          ])
        );
      }
      box.replaceChildren(...previewParts);
      return;
    }

    const inv = (bundle && bundle.investigation) || {};
    const rca = item.rca || {};
    const probes = (bundle && bundle.verification_probes) || [];
    const timeline = inv.causal_timeline || [];
    const hypotheses = inv.hypotheses || [];
    const actions = inv.recommended_actions || [];
    const similar = (bundle && bundle.similar_past_rcas) || [];

    const sev = String(inv.severity || rca.severity || "HIGH").toUpperCase();
    const verdictToneClass =
      inv.retry_verdict === "RECOVERED_NO_ACTION" || inv.retry_verdict === "SAFE_TO_RETRY"
        ? "is-ok"
        : sev === "CRITICAL" || inv.retry_verdict === "BLOCKED_INFRA_OR_HA"
        ? "is-err"
        : "";

    const parts = [];

    if (item.simulated) {
      const backScenBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-xs",
        text: "Browse All Scenarios",
      });
      backScenBtn.addEventListener("click", () => setRcaWorkspaceMode("scenarios"));
      parts.push(
        el("div", { className: "rca-sim-banner" }, [
          el("div", { className: "title-row" }, [
            statusBadge("SIMULATED SCENARIO", "info"),
            el("span", {
              text: "Read-only real-world playbook walkthrough — live Zero-SSH VM execution buttons are safely disabled.",
            }),
          ]),
          backScenBtn,
        ])
      );
    }

    if (isBusy) {
      parts.push(
        el("div", {
          className: "callout callout-info",
          text: "Refreshing structured Gemini investigation and live verification probes...",
        })
      );
    }

    // 1. Clean Root Cause Summary Box (human-readable title, no internal fallback jargon)
    const rawCat = String(inv.root_cause_category || rca.root_cause_category || "FAILURE_DETECTED");
    const humanCat = rawCat
      .replace(/^RESTORE_/, "Restore: ")
      .replaceAll("_", " ")
      .toLowerCase()
      .replace(/\b\w/g, (c) => c.toUpperCase())
      .replace(/\bHsr\b/g, "HSR")
      .replace(/\bHana\b/g, "HANA")
      .replace(/\bGcs\b/g, "GCS")
      .replace(/\bIam\b/g, "IAM")
      .replace(/\bKms\b/g, "KMS")
      .replace(/\bSql\b/g, "SQL")
      .replace(/\bEbid\b/g, "EBID");

    parts.push(
      el("div", { className: `rca-verdict-box ${verdictToneClass}`.trim() }, [
        el("div", { className: "info-row-top" }, [
          el("div", { className: "title-row" }, [
            el("strong", { text: humanCat }),
            statusBadge(sev, classifyTone(sev)),
            typeof inv.confidence_pct === "number"
              ? statusBadge(`${inv.confidence_pct}% Confidence`, "info")
              : null,
          ]),
        ]),
        el("p", {
          className: "ai-md-p",
          text: inv.executive_summary || rca.summary || "Root cause analysis completed.",
        }),
        inv.rpo_pitr_impact
          ? el("div", {
              className: "cell-sub",
              text: `Impact: ${inv.rpo_pitr_impact}`,
            })
          : null,
      ])
    );

    // Build Technical Diagnostics accordion children (collapsed by default so screen stays clean!)
    const diagChildren = [];
    if (isRestoreRcaItem(item) && Array.isArray(item.stages) && item.stages.length) {
      const rPosture = (bundle && bundle.restore_stage_posture) || {};
      const stageCards = item.stages.map((st) => {
        const stState = String(st.state || "pending").toLowerCase();
        const stTone =
          stState === "succeeded" ? "ok" : stState === "failed" ? "err" : "neutral";
        return el("div", { className: "info-row-card" }, [
          el("div", { className: "info-row-top" }, [
            el("strong", { text: st.title || `Stage ${st.stage_index}` }),
            el("div", { className: "row-actions" }, [
              statusBadge(st.target_vm_hostname || "node", "neutral"),
              statusBadge(stState.toUpperCase(), stTone),
            ]),
          ]),
          st.message
            ? el("div", { className: "cell-sub", text: st.message })
            : null,
        ]);
      });
      const capHsr = rPosture.captured_hsr_config || item.captured_hsr_config || {};
      const haWarnParts = [];
      if (rPosture.maintenance_mode_likely_active) {
        haWarnParts.push("Pacemaker maintenance-mode=true is still ACTIVE.");
      }
      if (rPosture.secondary_likely_unregistered) {
        haWarnParts.push(
          capHsr.secondary_site_name
            ? `Secondary remains UNREGISTERED (site=${capHsr.secondary_site_name}, mode=${capHsr.replication_mode || "sync"}).`
            : "Secondary remains stopped & unregistered."
        );
      }
      if (haWarnParts.length) {
        parts.push(
          el("div", {
            className: "callout callout-warn",
            text: `Cluster State: ${haWarnParts.join(" ")}`,
          })
        );
      }
      diagChildren.push(
        el("div", null, [
          el("div", { className: "rca-section-label", text: "Restore Stage Details" }),
          el("div", { className: "stack-list" }, stageCards),
        ])
      );
    }

    if (probes.length) {
      diagChildren.push(
        el("div", null, [
          el("div", {
            className: "rca-section-label",
            text: `Verification Probes (${probes.length} checks)`,
          }),
          el(
            "div",
            { className: "rca-probes-grid" },
            probes.map((p) => {
              const pStatus = String(p.status || "verified").toLowerCase();
              const tone = pStatus === "alert" ? "warn" : pStatus === "verified" ? "ok" : "neutral";
              return el(
                "div",
                { className: pStatus === "alert" ? "rca-probe-card is-alert" : "rca-probe-card" },
                [
                  el("div", { className: "rca-probe-body" }, [
                    el("div", { className: "rca-probe-name mono", text: p.tool_name || p.probe_id }),
                    el("div", { className: "rca-probe-summary", text: p.summary || "" }),
                  ]),
                  statusBadge(pStatus.toUpperCase(), tone),
                ]
              );
            })
          ),
        ])
      );
    }

    if (timeline.length) {
      diagChildren.push(
        el("div", null, [
          el("div", {
            className: "rca-section-label",
            text: "Causal Timeline",
          }),
          el(
            "div",
            { className: "rca-timeline" },
            timeline.map((step) => {
              const citeBtn = step.evidence_ref
                ? el("button", {
                    type: "button",
                    className: "rca-cite-btn mono",
                    text: `[${step.evidence_ref}]`,
                  })
                : null;
              if (citeBtn) {
                citeBtn.addEventListener("click", () => jumpToRcaEvidence(step.evidence_ref));
              }
              return el("div", { className: "rca-timeline-step" }, [
                el("div", null, [
                  el("div", { className: "cell-sub mono" }, [
                    el("strong", { text: step.timestamp_utc || "—" }),
                    el("span", { text: step.source ? ` · ${step.source}` : "" }),
                  ]),
                  el("div", { className: "ai-md-p", text: step.event || "" }),
                ]),
                citeBtn,
              ]);
            })
          ),
        ])
      );
    }

    if (hypotheses.length) {
      diagChildren.push(
        el("div", null, [
          el("div", {
            className: "rca-section-label",
            text: "Evaluated Hypotheses",
          }),
          el(
            "div",
            { className: "stack-list" },
            hypotheses.map((h) => {
              const isOut = h.status === "RULED_OUT";
              const hTone =
                h.status === "CONFIRMED_BY_TOOLS"
                  ? "ok"
                  : isOut
                  ? "neutral"
                  : "warn";
              const refs = (h.evidence_refs || []).map((r) => {
                const b = el("button", {
                  type: "button",
                  className: "rca-cite-btn mono",
                  text: `[${r}]`,
                });
                b.addEventListener("click", () => jumpToRcaEvidence(r));
                return b;
              });
              return el(
                "div",
                { className: isOut ? "rca-hypothesis-card is-ruled-out" : "rca-hypothesis-card" },
                [
                  el("div", { className: "info-row-top" }, [
                    el("strong", { text: `#${h.rank || 1} · ${h.title || ""}` }),
                    el("div", { className: "row-actions" }, [
                      statusBadge(String(h.status || "").replaceAll("_", " "), hTone),
                      el("span", { className: "cell-sub mono", text: `${h.confidence_pct || 0}%` }),
                    ]),
                  ]),
                  el("p", { className: "cell-sub", text: h.reasoning || "" }),
                  refs.length ? el("div", { className: "row-actions" }, refs) : null,
                ]
              );
            })
          ),
        ])
      );
    }

    // 5. Guardrailed Remediation Actions (Zero-SSH Allow-Listed + HITL)
    const tierLabels = {
      tier1_zero_ssh: "Tier 1 · One-Click Zero-SSH Action",
      tier2_gcp_control_plane: "Tier 2 · Safe GCP Control-Plane Fix",
      tier3_change_control: "Tier 3 · DBA / Change-Control Step",
    };
    const actionBtnLabel = {
      retry_backup: `Retry ${item.database} on Live Primary`,
      retry_backup_abandon_snapshot: "Retry w/ -abandon-prepared=TRUE",
      purge_verified_staging: "Run purge_verified_staging (HITL)",
      refresh_telemetry: "Run refresh_telemetry",
      open_config_tab: "Open Config in Tab 1",
      open_restore_tab: isRestoreRcaItem(item)
        ? "Open & Retry in Tab 3 Restore"
        : "Open Restore in Tab 3",
      archive_rca: "Archive RCA Report",
      run_restore_step_preflight: "Run Restore Pre-Flight",
      run_hsr_restore_disable_primary: "Disable Primary HSR Safely (HITL)",
      run_restore_step_post_backup: "Take Post-Restore Backup (HITL)",
      run_restore_step_verify_primary_hsr: "Verify / Enable Primary HSR (HITL)",
      run_hsr_restore_rejoin_secondary: "Re-Register Secondary (HITL)",
      run_restore_step_check_hsr_sync: "Check HSR ACTIVE Sync",
      run_restore_step_exit_maint: "Exit Maintenance Mode (HITL)",
      run_restore_step_final_validate: "Validate HANA & Cluster Health",
    };

    if (actions.length) {
      parts.push(
        el("div", null, [
          el("div", {
            className: "rca-section-label",
            text: "Guardrailed Remediation Actions (Zero-SSH Allow-Listed + HITL)",
          }),
          el(
            "div",
            { className: "stack-list" },
            actions.map((act) => {
              let ctrl = null;
              if (act.action_id && actionBtnLabel[act.action_id]) {
                const isPrimary =
                  act.action_id === "purge_verified_staging" ||
                  act.action_id === "retry_backup_abandon_snapshot" ||
                  act.action_id === "retry_backup" ||
                  act.action_id === "run_hsr_restore_disable_primary" ||
                  act.action_id === "run_restore_step_post_backup" ||
                  act.action_id === "run_hsr_restore_rejoin_secondary" ||
                  act.action_id === "run_restore_step_preflight";
                ctrl = el("button", {
                  type: "button",
                  className: isPrimary ? "btn btn-primary btn-sm" : "btn btn-secondary btn-sm",
                  text: item.simulated
                    ? `${actionBtnLabel[act.action_id]} (Simulated)`
                    : actionBtnLabel[act.action_id],
                });
                if (item.simulated) {
                  ctrl.disabled = true;
                  ctrl.title = "Simulated scenario — live VM execution disabled";
                } else {
                  ctrl.addEventListener("click", () =>
                    executeRcaZeroSshAction(item, act.action_id, bundle)
                  );
                }
              } else if (act.safe_command_preview) {
                ctrl = el("button", {
                  type: "button",
                  className: "btn btn-ghost btn-sm",
                  text: "Copy Command",
                });
                ctrl.addEventListener("click", async () => {
                  try {
                    await navigator.clipboard.writeText(act.safe_command_preview);
                    showToast("Copied command to clipboard.", "ok");
                  } catch (_e) {
                    showToast("Select and copy the command shown below.", "warn");
                  }
                });
              }

              return el("div", { className: "rca-action-card" }, [
                el("div", { className: "rca-action-body" }, [
                  el("span", {
                    className: "rca-action-tier",
                    text: tierLabels[act.tier] || act.tier || "Action",
                  }),
                  el("strong", { text: act.title || act.action_id }),
                  el("span", { className: "cell-sub", text: act.description || "" }),
                  act.safe_command_preview
                    ? el("pre", { className: "code-block", text: act.safe_command_preview })
                    : null,
                ]),
                ctrl,
              ]);
            })
          ),
        ])
      );
    }

    // Quick footer controls (Restore-aware vs Backup-aware)
    if (isRestoreRcaItem(item)) {
      const openResBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-sm",
        text: `Open & Fix ${item.sid}/${item.database} in Tab 3 Restore ->`,
      });
      openResBtn.addEventListener("click", () =>
        executeRcaZeroSshAction(item, "open_restore_tab", bundle)
      );
      const askAiBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-sm",
        text: "Ask Follow-Up Question in AI Investigator ->",
      });
      askAiBtn.addEventListener("click", () => setRcaSubtab("chat"));
      parts.push(el("div", { className: "rca-actions-bar" }, [openResBtn, askAiBtn]));
    } else if (item.database && item.database !== "ALL_DATABASES") {
      const retryAllBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-sm",
        text: `Retry ALL Databases in ${item.sid} (Sequential)`,
      });
      retryAllBtn.addEventListener("click", () => openFailedBackupRetryModal(item, "ALL"));
      const askAiBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-sm",
        text: "Ask Follow-Up Question in AI Investigator ->",
      });
      askAiBtn.addEventListener("click", () => setRcaSubtab("chat"));
      parts.push(el("div", { className: "rca-actions-bar" }, [retryAllBtn, askAiBtn]));
    }

    // Collapsed Technical Diagnostics (Verification Probes, Timeline, Hypotheses & Stage Breakdown)
    if (diagChildren.length) {
      parts.push(
        el("details", { className: "rca-log-details" }, [
          el("summary", {
            text: `Technical Diagnostics (${probes.length} probes · ${timeline.length} timeline events · ${hypotheses.length} hypotheses)`,
          }),
          el("div", { className: "stack-list" }, diagChildren),
        ])
      );
    }

    box.replaceChildren(...parts.filter(Boolean));
  }

  function renderRcaEvidenceView(item, bundle) {
    const box = $("rca-view-evidence");
    if (!box) {
      return;
    }
    if (!item) {
      box.replaceChildren(
        el("p", { className: "muted-text", text: "Select an incident to inspect correlated multi-stream evidence and raw database trace logs." })
      );
      return;
    }

    const parts = [];
    const evItems = (bundle && bundle.evidence_items) || [];
    if (evItems.length) {
      parts.push(
        el("div", null, [
          el("div", {
            className: "rca-section-label",
            text: `Correlated Multi-Stream Evidence (${evItems.length} secret-redacted items)`,
          }),
          el(
            "div",
            { className: "stack-list" },
            evItems.map((ev) => {
              const isHl = state.rcaWorkbench.highlightedCite === ev.id;
              return el(
                "div",
                {
                  className: isHl
                    ? "rca-evidence-card is-highlighted"
                    : "rca-evidence-card",
                  "data-evidence-id": ev.id,
                },
                [
                  el("div", { className: "info-row-top" }, [
                    el("div", { className: "row-actions" }, [
                      statusBadge(`[${ev.id}]`, "info"),
                      el("strong", { className: "mono cell-sub", text: ev.source || "telemetry" }),
                    ]),
                    el("span", { className: "cell-sub mono", text: ev.timestamp_utc || "—" }),
                  ]),
                  el("pre", { className: "code-block", text: ev.line || "" }),
                ]
              );
            })
          ),
        ])
      );
    }

    // Expanded raw DB trace logs block (preserves expanded-by-default UX & test assertion)
    const logSections = [];
    const filesChecked = item.log_files_checked || [];
    if (filesChecked.length) {
      logSections.push(`Files Checked:\n${filesChecked.map((f) => `  - ${f}`).join("\n")}`);
    }
    if ((item.hana_backup_log_excerpt || []).length) {
      logSections.push(`--- ${item.database} backup.log ---\n${item.hana_backup_log_excerpt.join("\n")}`);
    }
    if ((item.hana_backint_log_excerpt || []).length) {
      logSections.push(`--- ${item.database} backint.log ---\n${item.hana_backint_log_excerpt.join("\n")}`);
    }
    if ((item.agent_log_excerpt || []).length) {
      logSections.push(`--- sap-backup-agent / worker logs ---\n${item.agent_log_excerpt.join("\n")}`);
    }
    const totalLogLines =
      (item.hana_backup_log_excerpt || []).length +
      (item.hana_backint_log_excerpt || []).length +
      (item.agent_log_excerpt || []).length;

    const logDetails = el("details", { className: "rca-log-details", open: true }, [
      el("summary", {
        text: `Raw Database & Agent Trace Logs for ${item.database} (${totalLogLines} correlated line${totalLogLines === 1 ? "" : "s"})`,
      }),
      el("pre", {
        className: "code-block rca-log-block",
        text: logSections.length
          ? logSections.join("\n\n")
          : item.catalog_message || "No additional trace lines found on VM (RCA derived from catalog message).",
      }),
    ]);
    parts.push(logDetails);

    box.replaceChildren(...parts.filter(Boolean));
  }

  function renderRcaArchiveView(item, bundle) {
    const simBox = $("rca-similar-matches");
    if (simBox) {
      const matches = (bundle && bundle.similar_past_rcas) || [];
      if (matches.length) {
        simBox.replaceChildren(
          el("div", { className: "rca-section-label", text: `Similar Past Archived Incidents for ${item ? `${item.sid}/${item.database}` : "Selected Incident"}` }),
          ...matches.map((m) =>
            el("div", { className: "archive-row-card is-ok" }, [
              el("div", { className: "info-row-top" }, [
                el("strong", { className: "mono", text: `${m.archive_id} · ${m.sid}/${m.database}` }),
                el("div", { className: "row-actions" }, [
                  statusBadge(`${m.similarity_pct}% Match`, "ok"),
                  statusBadge(String(m.resolution_status || "resolved").toUpperCase(), "info"),
                ]),
              ]),
              el("div", { className: "cell-sub", text: m.resolution_note || m.summary || "" }),
              el("div", {
                className: "cell-sub mono",
                text: `Category: ${m.root_cause_category} · Action: ${m.action_taken || "—"} · Archived by ${m.archived_by || "operator"} (${m.archived_at_utc || "—"})`,
              }),
            ])
          )
        );
      } else {
        simBox.replaceChildren(
          el("p", {
            className: "muted-text",
            text: "No similar past RCA matched this failure signature yet. Click Archive RCA once resolved to build institutional memory.",
          })
        );
      }
    }

    const listBox = $("rca-archives-list");
    const badge = $("rca-archives-badge");
    const sidFilterRaw = (
      ($("rca-archive-filter-sid") && $("rca-archive-filter-sid").value) ||
      ""
    )
      .trim()
      .toUpperCase();
    const allArchives = state.rcaWorkbench.archives || [];
    const archives = sidFilterRaw
      ? allArchives.filter((a) =>
          String(a.sid || "").toUpperCase().includes(sidFilterRaw)
        )
      : allArchives;
    if (badge) {
      badge.textContent = String(archives.length);
    }
    if (!listBox) {
      return;
    }
    if (!archives.length) {
      listBox.replaceChildren(
        el("p", {
          className: "muted-text",
          text: "No archived failure RCAs in Cloud Logging yet. Archive any investigated incident above to record root cause and resolution steps.",
        })
      );
      return;
    }
    listBox.replaceChildren(
      ...archives.map((arch) =>
        el(
          "div",
          {
            className:
              arch.resolution_status === "open"
                ? "archive-row-card is-err"
                : "archive-row-card is-ok",
          },
          [
            el("div", { className: "info-row-top" }, [
              el("strong", {
                className: "mono",
                text: `${arch.sid} / ${arch.database} · ${arch.root_cause_category}`,
              }),
              el("div", { className: "row-actions" }, [
                statusBadge(arch.database_type || "SAP HANA", "neutral"),
                statusBadge(
                  String(arch.resolution_status || "resolved").toUpperCase(),
                  arch.resolution_status === "open" ? "warn" : "ok"
                ),
                statusBadge(`${arch.confidence_pct || 0}% AI`, "info"),
              ]),
            ]),
            el("div", { className: "ai-md-p", text: arch.summary || "" }),
            arch.resolution_note
              ? el("div", {
                  className: "cell-sub",
                  text: `Resolution Note: ${arch.resolution_note}`,
                })
              : null,
            el("div", {
              className: "cell-sub mono",
              text: `ID: ${arch.archive_id} · Action: ${arch.action_taken || "—"} · By: ${arch.archived_by || "operator"} · ${arch.archived_at_utc || "—"}`,
            }),
          ]
        )
      )
    );
  }

  async function loadRcaArchives(opts) {
    const silent = Boolean(opts && opts.silent);
    const proj =
      (state.lastRcaScan && state.lastRcaScan.gcp_project_id) ||
      $("rca-project").value.trim() ||
      $("st-project").value.trim() ||
      state.defaultProjectId ||
      "";
    const statusFilter = ($("rca-archive-filter-status") && $("rca-archive-filter-status").value) || "";
    const qs = new URLSearchParams();
    if (proj) {
      qs.set("gcp_project_id", proj);
    }
    if (statusFilter) {
      qs.set("resolution_status", statusFilter);
    }
    try {
      const res = await apiRequest(`/api/rca/archives?${qs.toString()}`, { method: "GET" });
      state.rcaWorkbench.archives = res.archives || [];
      state.rcaWorkbench.archivesLoaded = true;
      const clLink = $("link-rca-archives-cloud-logging");
      if (clLink && proj) {
        clLink.href = `https://console.cloud.google.com/logs/query;query=logName%3D%22projects%2F${encodeURIComponent(proj)}%2Flogs%2Fsap_rca_archives%22?project=${encodeURIComponent(proj)}`;
        clLink.classList.remove("hidden");
      }
      const sel = getSelectedRcaItem();
      const bundle = sel ? state.rcaWorkbench.investigationsByKey[rcaItemKey(sel)] : null;
      renderRcaArchiveView(sel, bundle);
    } catch (err) {
      if (!silent) {
        showToast(err.message, "err");
      }
    }
  }

  async function investigateRcaItem(item, opts) {
    if (!item) {
      return;
    }
    const reasoningMode = (opts && opts.reasoningMode) === "deep" ? "deep" : "fast";
    const forceRefresh = Boolean(opts && opts.forceRefresh);
    const key = rcaItemKey(item);
    if (!forceRefresh && reasoningMode === "fast" && state.rcaWorkbench.investigationsByKey[key]) {
      const cached = state.rcaWorkbench.investigationsByKey[key];
      renderRcaWorkbenchHeader(item, cached);
      renderRcaDiagnosisView(item, cached);
      renderRcaEvidenceView(item, cached);
      renderRcaDynamicChips(item, cached);
      renderRcaArchiveView(item, cached);
      return;
    }

    const proj =
      (state.lastRcaScan && state.lastRcaScan.gcp_project_id) ||
      item.gcp_project_id ||
      $("rca-project").value.trim() ||
      $("st-project").value.trim();
    if (!proj) {
      return;
    }

    state.rcaWorkbench.investigatingKey = key;
    renderRcaWorkbenchHeader(item, state.rcaWorkbench.investigationsByKey[key] || null);
    renderRcaDiagnosisView(item, state.rcaWorkbench.investigationsByKey[key] || null);

    try {
      const res = await apiRequest("/api/rca/investigate", {
        method: "POST",
        body: {
          gcp_project_id: proj,
          sid: item.sid,
          database: item.database || item.sid,
          failed_backup: item,
          reasoning_mode: reasoningMode,
          force_refresh: forceRefresh,
          dry_run: false,
        },
      });
      if (res.status === "success") {
        state.rcaWorkbench.investigationsByKey[key] = res;
        if (res.model && $("ai-pilot-model")) {
          $("ai-pilot-model").textContent = res.model;
        }
      }
    } catch (err) {
      showToast(`AI Investigation fallback: ${err.message}`, "warn");
    } finally {
      if (state.rcaWorkbench.investigatingKey === key) {
        state.rcaWorkbench.investigatingKey = "";
      }
      renderRcaQueue();
      const current = getSelectedRcaItem();
      if (current && rcaItemKey(current) === key) {
        const latestBundle = state.rcaWorkbench.investigationsByKey[key] || null;
        renderRcaWorkbenchHeader(current, latestBundle);
        renderRcaDiagnosisView(current, latestBundle);
        renderRcaEvidenceView(current, latestBundle);
        renderRcaDynamicChips(current, latestBundle);
        renderRcaArchiveView(current, latestBundle);
      }
    }
  }

  function selectRcaIncident(item, opts) {
    if (!item) {
      return;
    }
    const key = rcaItemKey(item);
    state.rcaWorkbench.selectedKey = key;
    state.rcaWorkbench.highlightedCite = "";
    selectAiPilotItem(item, false);
    if (opts && opts.subtab) {
      setRcaSubtab(opts.subtab);
    }
    renderRcaQueue();
    const existing = state.rcaWorkbench.investigationsByKey[key] || null;
    renderRcaWorkbenchHeader(item, existing);
    renderRcaDiagnosisView(item, existing);
    renderRcaEvidenceView(item, existing);
    renderRcaDynamicChips(item, existing);
    renderRcaArchiveView(item, existing);
    // Only invoke AI RCA when explicitly requested by the user clicking Run AI RCA!
    if (opts && opts.runRca) {
      investigateRcaItem(item, {
        reasoningMode: (opts && opts.reasoningMode) || "fast",
        forceRefresh: Boolean(opts && opts.forceRefresh),
      });
    }
  }

  function renderRcaQueue() {
    const listBox = $("rca-failed-list");
    if (!listBox) {
      return;
    }
    const data = state.lastRcaScan || {};
    const failed = data.failed_backups || [];
    const totalDbs = data.total_databases_scanned || 0;
    const totalSids = data.total_sids_scanned || (data.discovered_sids || []).length || 0;

    listBox.replaceChildren();
    if (!failed.length) {
      const openManualBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-sm",
        text: "Paste External Alert / Log",
      });
      openManualBtn.addEventListener("click", () => setRcaWorkspaceMode("analyzer"));
      listBox.append(
        el("div", { className: "rca-healthy-empty-card" }, [
          el("strong", {
            text: `All ${totalDbs} scanned database(s) across ${totalSids} SID(s) are healthy`,
          }),
          el("span", {
            className: "cell-sub",
            text: "Zero active failed backups or failed restores in the last 10 days. Older or recovered incidents are automatically archived under 4. Past RCA Memory.",
          }),
          el("div", { className: "row-actions" }, [openManualBtn]),
        ])
      );
      return;
    }

    const filter = state.rcaWorkbench.queueFilter;
    const filtered = failed.filter((it) => {
      if (filter === "active") {
        return Boolean(it.is_latest_failed);
      }
      if (filter === "backup") {
        return !isRestoreRcaItem(it);
      }
      if (filter === "restore") {
        return isRestoreRcaItem(it);
      }
      return true;
    });
    const sevRank = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
    const sorted = [...filtered].sort((a, b) => {
      const aAct = a.is_latest_failed ? 1 : 0;
      const bAct = b.is_latest_failed ? 1 : 0;
      if (aAct !== bAct) {
        return bAct - aAct;
      }
      const aSev = sevRank[String((a.rca && a.rca.severity) || "HIGH").toUpperCase()] || 0;
      const bSev = sevRank[String((b.rca && b.rca.severity) || "HIGH").toUpperCase()] || 0;
      return bSev - aSev;
    });

    if (!sorted.length) {
      const emptyMsg =
        filter === "restore"
          ? "No failed restore incidents found in the last 30 days."
          : filter === "backup"
          ? "No failed backup incidents found in the last 30 days."
          : "No active unresolved failures — switch filter to 'All' to view recovered 30-day failures.";
      listBox.append(el("p", { className: "muted-text", text: emptyMsg }));
      return;
    }

    sorted.forEach((item) => {
      const key = rcaItemKey(item);
      const isSelected = key === state.rcaWorkbench.selectedKey;
      const isActive = Boolean(item.is_latest_failed);
      const isRestore = isRestoreRcaItem(item);
      const rca = item.rca || {};
      const bundle = state.rcaWorkbench.investigationsByKey[key];
      const inv = bundle && bundle.investigation;
      const sev = String((inv && inv.severity) || rca.severity || "HIGH").toUpperCase();
      const confText =
        inv && typeof inv.confidence_pct === "number"
          ? `AI ${inv.confidence_pct}%`
          : state.rcaWorkbench.investigatingKey === key
          ? "Running RCA..."
          : "Run RCA on click";

      const cls = [
        "rca-queue-item",
        isSelected ? "is-selected" : "",
        "is-active-failure",
      ]
        .filter(Boolean)
        .join(" ");

      const card = el("button", { type: "button", className: cls }, [
        el("div", { className: "rca-queue-item-top" }, [
          el("div", { className: "row-actions" }, [
            el("strong", { className: "mono", text: item.sid }),
            item.simulated ? statusBadge("SIMULATED", "info") : null,
            statusBadge(isRestore ? "RESTORE" : "BACKUP", isRestore ? "warn" : "neutral"),
            statusBadge("FAILED", "err"),
            statusBadge(sev, classifyTone(sev)),
          ]),
          el("span", { className: "cell-sub mono", text: confText }),
        ]),
        el("div", {
          className: "rca-queue-item-title",
          text: isRestore
            ? `${item.database} · ${item.failed_stage_title || item.entry_type || "Restore Failed"}`
            : `${item.database} · ${item.database_type || "SAP HANA"}`,
        }),
        el("div", { className: "rca-queue-item-bottom" }, [
          el("span", {
            className: "rca-queue-item-sub",
            text: isRestore
              ? item.restore_job_id || item.backup_type || "restore"
              : item.entry_type || item.backup_type || "backup",
          }),
          el("span", {
            className: "rca-queue-item-sub mono",
            text: item.start_time_utc ? item.start_time_utc.slice(0, 16) : "—",
          }),
        ]),
      ]);
      card.addEventListener("click", () => selectRcaIncident(item, { forceRefresh: false }));
      listBox.append(card);
    });
  }

  function renderFailedBackupsRca(data) {
    const failed = data.failed_backups || [];
    const totalDbs = data.total_databases_scanned || 0;
    const totalSids = data.total_sids_scanned || (data.discovered_sids || []).length || 0;
    const activeCount =
      typeof data.active_failure_count === "number"
        ? data.active_failure_count
        : failed.filter((f) => Boolean(f.is_latest_failed)).length;
    const restoreCount = failed.filter((f) => isRestoreRcaItem(f)).length;
    const backupCount = failed.length - restoreCount;

    syncNotificationsFromRcaScan(data);
    syncRcaTabBadgeFromState();

    const scanElapsed = formatElapsedMs(data.scan_elapsed_ms);
    const scanMode = data.transport === "outbound_telemetry_hub_zero_inbound"
      ? "Zero-SSH Telemetry Hub"
      : data.fast_path_used
      ? "Fast HSR Single-Hop"
      : "Live Discovery";
    $("rca-checked-at").textContent =
      `Last scanned: ${data.checked_at_utc || "now"}${scanElapsed ? ` · ${scanElapsed}` : ""} (${scanMode})`;

    $("rca-kpi-dbs").textContent = String(totalDbs);
    $("rca-kpi-dbs-meta").textContent = `Across ${totalSids} discovered SID(s)`;
    $("rca-kpi-active").textContent = String(activeCount);
    $("rca-kpi-active-meta").textContent = activeCount > 0
      ? `${backupCount} backup · ${restoreCount} restore incident(s)`
      : "0 active unresolved failures";
    $("rca-kpi-failed").textContent = String(failed.length);
    $("rca-kpi-failed-meta").textContent = failed.length
      ? `${failed.length} failed in last 10d (${backupCount} backup, ${restoreCount} restore)`
      : "Zero failures in last 10 days (older auto-archived)";
    const maxSev = highestSeverity(failed);
    $("rca-kpi-severity").textContent = maxSev;
    $("rca-kpi-severity-meta").textContent =
      maxSev === "NONE" ? "All databases healthy" : `Highest RCA severity: ${maxSev}`;

    if ($("btn-rca-filter-all")) {
      $("btn-rca-filter-all").textContent = `All Failed (${failed.length})`;
    }
    if ($("btn-rca-filter-backup")) {
      $("btn-rca-filter-backup").textContent = `Backups (${backupCount})`;
    }
    if ($("btn-rca-filter-restore")) {
      $("btn-rca-filter-restore").textContent = `Restores (${restoreCount})`;
    }

    if (data.auto_archived_count > 0) {
      loadRcaArchives({ silent: true });
    }

    if (!failed.length) {
      state.rcaWorkbench.selectedKey = "";
      renderFleetSynthesisBanner(null);
      renderRcaQueue();
      renderRcaWorkbenchHeader(null, null);
      renderRcaDiagnosisView(null, null);
      renderRcaEvidenceView(null, null);
      return;
    }

    // Select first failed incident in preview mode only — do NOT auto-run AI RCA or Fleet Synthesis!
    renderFleetSynthesisBanner(null);
    const stillExists = failed.find((it) => rcaItemKey(it) === state.rcaWorkbench.selectedKey);
    const chosen = stillExists || failed[0];
    selectRcaIncident(chosen, { runRca: false, forceRefresh: false });
  }

  /* ------------------------------------------------------------------ */
  /* Gemini AI Investigator for Failed Backup RCA (XSS-Safe DOM)        */
  /* ------------------------------------------------------------------ */

  function aiPilotKey(item) {
    if (!item) {
      return "";
    }
    const proj = (state.lastRcaScan && state.lastRcaScan.gcp_project_id) || $("rca-project").value.trim();
    const kind = isRestoreRcaItem(item) ? "restore" : "backup";
    return `${proj}:${kind}:${item.sid || ""}:${item.database || ""}:${item.restore_job_id || item.backup_id || "latest"}`;
  }

  function renderInlineFormattedText(container, text) {
    const str = String(text || "");
    const tokenRe = /(\*\*[^*]+\*\*|`[^`]+`|\[E\d+\])/g;
    let lastIdx = 0;
    let match = tokenRe.exec(str);
    while (match !== null) {
      if (match.index > lastIdx) {
        container.append(document.createTextNode(str.slice(lastIdx, match.index)));
      }
      const tok = match[0];
      if (tok.startsWith("**") && tok.endsWith("**")) {
        container.append(el("strong", { text: tok.slice(2, -2) }));
      } else if (tok.startsWith("`") && tok.endsWith("`")) {
        container.append(el("code", { className: "mono", text: tok.slice(1, -1) }));
      } else if (/^\[E\d+\]$/.test(tok)) {
        const citeId = tok.slice(1, -1);
        const cBtn = el("button", {
          type: "button",
          className: "rca-cite-btn mono",
          text: tok,
        });
        cBtn.addEventListener("click", () => jumpToRcaEvidence(citeId));
        container.append(cBtn);
      }
      lastIdx = match.index + tok.length;
      match = tokenRe.exec(str);
    }
    if (lastIdx < str.length) {
      container.append(document.createTextNode(str.slice(lastIdx)));
    }
  }

  function renderSafeMarkdown(text) {
    const frag = document.createDocumentFragment();
    const lines = String(text || "").split("\n");
    let inFence = false;
    let fenceLines = [];
    let listEl = null;

    const flushList = () => {
      if (listEl) {
        frag.append(listEl);
        listEl = null;
      }
    };

    lines.forEach((rawLine) => {
      const trimmed = rawLine.trim();
      if (trimmed.startsWith("```")) {
        flushList();
        if (inFence) {
          frag.append(el("pre", { className: "code-block", text: fenceLines.join("\n") }));
          fenceLines = [];
          inFence = false;
        } else {
          inFence = true;
          fenceLines = [];
        }
        return;
      }
      if (inFence) {
        fenceLines.push(rawLine);
        return;
      }
      if (!trimmed) {
        flushList();
        return;
      }
      if (/^#{1,4}\s+/.test(trimmed)) {
        flushList();
        frag.append(
          el("div", {
            className: "ai-md-heading",
            text: trimmed.replace(/^#{1,4}\s+/, ""),
          })
        );
        return;
      }
      if (/^[-*]\s+/.test(trimmed) || /^\d+\.\s+/.test(trimmed)) {
        const isOrdered = /^\d+\.\s+/.test(trimmed);
        const wantedTag = isOrdered ? "OL" : "UL";
        if (!listEl || listEl.tagName !== wantedTag) {
          flushList();
          listEl = el(isOrdered ? "ol" : "ul", { className: "ai-md-list" });
        }
        const li = el("li");
        renderInlineFormattedText(li, trimmed.replace(/^([-*]|\d+\.)\s+/, ""));
        listEl.append(li);
        return;
      }
      flushList();
      const p = el("p", { className: "ai-md-p" });
      renderInlineFormattedText(p, trimmed);
      frag.append(p);
    });
    flushList();
    if (inFence && fenceLines.length) {
      frag.append(el("pre", { className: "code-block", text: fenceLines.join("\n") }));
    }
    return frag;
  }

  function selectAiPilotItem(item, autoAnalyze) {
    if (!item) {
      return;
    }
    state.aiPilot.selectedItem = item;
    const isRestore = isRestoreRcaItem(item);
    const targetEl = $("ai-pilot-target");
    if (targetEl) {
      targetEl.textContent = isRestore
        ? `Active Context: [RESTORE FAILURE] ${item.sid} / ${item.database} (${item.restore_job_id || item.backup_id || "restore"}) · Nodes: ${item.primary_node || "—"}${item.secondary_node ? ` / ${item.secondary_node}` : ""} · Failed: ${item.start_time_utc || "—"}`
        : `Active Context: ${item.sid} / ${item.database} (${item.database_type || "SAP HANA"} ${item.role || ""}) · Primary: ${item.primary_node || "—"} · Failed: ${item.start_time_utc || "—"}`;
    }
    $("ai-pilot-input").disabled = false;
    $("btn-ai-pilot-send").disabled = false;
    $("btn-ai-pilot-reset").disabled = false;
    renderAiPilotMessages();

    if (autoAnalyze) {
      state.rcaWorkbench.selectedKey = rcaItemKey(item);
      setRcaSubtab("chat");
      const key = aiPilotKey(item);
      const existing = state.aiPilot.messagesByKey[key] || [];
      if (!existing.length) {
        const incNoun = isRestore ? "restore" : "backup";
        askGeminiAiPilot(
          `Perform a deep root cause analysis for the failed ${item.sid}/${item.database} ${incNoun} citing numbered [E#] evidence and verification probes, and give ordered safe Zero-SSH remediation steps to fix it.`,
          false
        );
      }
    }
  }

  function renderAiPilotMessages() {
    const box = $("ai-pilot-messages");
    if (!box) {
      return;
    }
    box.replaceChildren();
    const item = state.aiPilot.selectedItem;
    if (!item) {
      box.append(
        el("p", {
          className: "muted-text",
          text: "No incident selected yet. Select a failed backup or failed restore from the queue to start a grounded Q&A session.",
        })
      );
      return;
    }
    const msgs = state.aiPilot.messagesByKey[aiPilotKey(item)] || [];
    if (!msgs.length) {
      box.append(
        el("p", {
          className: "muted-text",
          text: `Ready to investigate ${item.sid} / ${item.database} with Gemini AI Investigator. Click a dynamic prompt above or ask a follow-up question below.`,
        })
      );
      return;
    }
    msgs.forEach((m) => {
      const bubble = el("div", {
        className: m.role === "user" ? "ai-msg ai-msg-user" : "ai-msg ai-msg-model",
      });
      bubble.append(
        el("div", { className: "ai-msg-head" }, [
          el("span", { text: m.role === "user" ? "Operator" : "Gemini AI Investigator" }),
          m.model ? statusBadge(m.model, "info") : null,
        ])
      );
      if (m.role === "user") {
        bubble.append(el("p", { className: "ai-md-p", text: m.text }));
      } else if (m.isError) {
        bubble.append(el("div", { className: "callout callout-err", text: m.text }));
      } else {
        bubble.append(renderSafeMarkdown(m.text));
      }
      box.append(bubble);
    });
    box.scrollTop = box.scrollHeight;
  }

  async function askGeminiAiPilot(questionText, resetHistory) {
    const item = state.aiPilot.selectedItem;
    if (!item) {
      showToast("Select a failed backup first to analyze with Gemini AI Investigator.", "warn");
      return;
    }
    if (state.aiPilot.inFlight) {
      return;
    }
    const proj =
      (state.lastRcaScan && state.lastRcaScan.gcp_project_id) ||
      item.gcp_project_id ||
      $("rca-project").value.trim() ||
      $("st-project").value.trim();
    const key = aiPilotKey(item);
    if (resetHistory) {
      state.aiPilot.messagesByKey[key] = [];
    }
    const msgs = state.aiPilot.messagesByKey[key] || [];
    const q = String(questionText || "").trim();
    if (!q) {
      return;
    }
    msgs.push({ role: "user", text: q });
    state.aiPilot.messagesByKey[key] = msgs;
    renderAiPilotMessages();

    state.aiPilot.inFlight = true;
    const sendBtn = $("btn-ai-pilot-send");
    setBusy(sendBtn, true, "Investigating...");
    try {
      const res = await apiRequest("/api/rca/ai-pilot", {
        method: "POST",
        body: {
          gcp_project_id: proj,
          sid: item.sid,
          database: item.database,
          question: q,
          failed_backup: item,
          reset_history: Boolean(resetHistory),
          dry_run: false,
        },
      });
      if (res.model) {
        $("ai-pilot-model").textContent = res.model;
      }
      if (res.status === "success" && res.reply) {
        msgs.push({ role: "model", text: res.reply, model: res.model || "Gemini" });
      } else {
        msgs.push({
          role: "model",
          text: res.error || "Gemini AI Investigator could not produce an answer.",
          isError: true,
        });
      }
      renderAiPilotMessages();
    } catch (err) {
      msgs.push({ role: "model", text: err.message, isError: true });
      renderAiPilotMessages();
      showToast(err.message, "err");
    } finally {
      state.aiPilot.inFlight = false;
      setBusy(sendBtn, false);
    }
  }

  async function runTroubleshootRca(event) {
    event.preventDefault();
    const btn = $("btn-run-rca");
    setBusy(btn, true, "Analyzing...");
    hideToast();
    const proj = $("rca-project").value.trim() || $("st-project").value.trim();
    const snippet = $("rca-error-snippet").value.trim();
    const sidVal = $("rca-sid").value.trim().toUpperCase();
    try {
      const res = await apiRequest("/api/troubleshoot/rca", {
        method: "POST",
        body: {
          gcp_project_id: proj,
          sid: sidVal,
          vm_hostname: $("rca-vm").value.trim(),
          secondary_vm_hostname: "",
          backup_type: $("rca-backup-type").value,
          error_log_snippet: snippet,
          hana_log_usage_pct: -1,
          dry_run: false,
          mock_failure_scenario: "",
        },
      });
      if (res.status !== "success" || !res.rca) {
        showToast(res.error || "RCA failed.", "err");
        return;
      }
      const rca = res.rca;
      const box = $("rca-result-box");
      box.replaceChildren();
      box.classList.remove("hidden");

      const isRestoreAdHoc =
        String(rca.incident_type || "").toLowerCase() === "restore" ||
        String(rca.backup_type || "").startsWith("restore_") ||
        String(rca.root_cause_category || "").startsWith("RESTORE_") ||
        String($("rca-backup-type").value || "").startsWith("restore_");
      const adHocId = `${isRestoreAdHoc ? "adhoc-restore" : "adhoc"}-${Date.now()}`;
      const adHocItem = {
        incident_type: isRestoreAdHoc ? "restore" : "backup",
        gcp_project_id: proj,
        sid: rca.sid || sidVal || "SAP",
        database: rca.sid || sidVal || "ALL_DATABASES",
        database_type: rca.backup_type === "native_disk_gcs_purge" ? "Option D Multi-Engine" : "SAP HANA",
        engine_id: "hana",
        role: isRestoreAdHoc ? "RESTORE" : "AD_HOC",
        primary_node: rca.active_primary_node || "—",
        primary_zone: "",
        cluster_health: rca.cluster_health || "HEALTHY",
        backup_id: adHocId,
        restore_job_id: isRestoreAdHoc ? adHocId : "",
        entry_type: isRestoreAdHoc
          ? `Restore Failed · ${rca.backup_type || "manual"}`
          : rca.backup_type || "unknown",
        backup_type: rca.backup_type || "unknown",
        state: "failed",
        start_time_utc: new Date().toISOString().replace("T", " ").slice(0, 19),
        is_latest_failed: true,
        catalog_message: snippet.slice(0, 500) || rca.summary || "",
        hana_backup_log_excerpt: snippet ? snippet.split("\n").slice(0, 15) : [],
        hana_backint_log_excerpt: [],
        agent_log_excerpt: isRestoreAdHoc && snippet ? snippet.split("\n").slice(0, 15) : [],
        log_files_checked: ["pasted_external_alert_snippet"],
        rca,
      };

      const openWbBtn = el("button", {
        type: "button",
        className: "btn btn-primary btn-sm",
        text: "Open in AI Investigation Workbench",
      });
      openWbBtn.addEventListener("click", () => {
        if (!state.lastRcaScan) {
          state.lastRcaScan = {
            gcp_project_id: proj,
            failed_backups: [adHocItem],
            total_databases_scanned: 1,
            total_sids_scanned: 1,
            active_failure_count: 1,
          };
        } else {
          state.lastRcaScan.failed_backups = [
            adHocItem,
            ...(state.lastRcaScan.failed_backups || []),
          ];
        }
        setRcaWorkspaceMode("workbench");
        selectRcaIncident(adHocItem, { subtab: "diagnosis", runRca: true, forceRefresh: true });
        $("rca-workbench-header").scrollIntoView({ behavior: "smooth", block: "start" });
      });

      const retryBtn = el("button", {
        type: "button",
        className: "btn btn-secondary btn-sm",
        text: "Guided Retry on Live Active Primary",
      });
      retryBtn.addEventListener("click", () => openFailedBackupRetryModal(adHocItem, "ALL"));

      box.append(
        el("div", { className: "info-row-top" }, [
          el("strong", { text: `Root Cause: ${rca.root_cause_category}` }),
          statusBadge(`Severity: ${rca.severity}`, classifyTone(rca.severity)),
        ]),
        el("div", { className: "callout callout-warn", text: rca.summary || "" }),
        el(
          "ol",
          { className: "checklist" },
          (rca.remediation_steps || []).map((s) => el("li", { text: s }))
        ),
        el("div", { className: "form-actions" }, [openWbBtn, retryBtn])
      );
      showToast(`RCA completed: ${rca.root_cause_category} — click Open in AI Investigation Workbench for full Gemini correlation.`, "ok");
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  /* ------------------------------------------------------------------ */
  /* TAB 3: Restore & Recovery                                          */
  /* ------------------------------------------------------------------ */

  function setRestoreScope(scope) {
    state.restoreScope = scope;
    $("scope-btn-db").classList.toggle("is-active", scope === "db_only");
    $("scope-btn-vmdb").classList.toggle("is-active", scope === "vm_and_db");
    const vmSel = $("res-vm-mode");
    if (scope === "db_only") {
      vmSel.value = "not_applicable";
      vmSel.disabled = true;
    } else {
      vmSel.disabled = false;
      if (vmSel.value === "not_applicable") {
        vmSel.value = "restore";
      }
    }
  }

  function setRestoreExecutionMode(mode) {
    const clean = mode === "manual" ? "manual" : "automated";
    state.restoreExecutionMode = clean;
    if ($("mode-btn-automated")) {
      $("mode-btn-automated").classList.toggle("is-active", clean === "automated");
    }
    if ($("mode-btn-manual")) {
      $("mode-btn-manual").classList.toggle("is-active", clean === "manual");
    }
    const submitBtn = $("btn-validate-restore");
    if (submitBtn) {
      submitBtn.textContent = "Validate Plan";
    }
    if (state.lastRestorePlan) {
      renderRestorePlanResult(state.lastRestorePlan);
    }
  }

  function findSecondaryVmHintForSid(proj, sid) {
    const cleanProj = String(proj || "").trim();
    const cleanSid = String(sid || "").trim().toUpperCase();
    if (!cleanSid) {
      return "";
    }
    const topo = (
      (state.lastStatus && state.lastStatus.discovered_sids) ||
      []
    ).find((s) => String(s.sid || "").toUpperCase() === cleanSid);
    if (
      topo &&
      Array.isArray(topo.secondary_nodes) &&
      topo.secondary_nodes[0] &&
      topo.secondary_nodes[0].hostname
    ) {
      return String(topo.secondary_nodes[0].hostname).trim();
    }
    const saved = (state.savedConfigs || []).find(
      (c) =>
        String(c.sid || "").toUpperCase() === cleanSid &&
        (!cleanProj || c.gcp_project_id === cleanProj)
    );
    if (saved && saved.config && saved.config.secondary_vm_hostname) {
      return String(saved.config.secondary_vm_hostname).trim();
    }
    return "";
  }

  function renderRestoreSavedSystemPicks() {
    const wrap = $("res-saved-system-picks");
    const chips = $("res-saved-system-chips");
    if (!wrap || !chips) {
      return;
    }
    chips.replaceChildren();
    const entries = [];
    const seen = new Set();
    const sidFilterVal = (
      ($("res-saved-sid-filter") && $("res-saved-sid-filter").value) ||
      ""
    )
      .trim()
      .toUpperCase();

    (state.savedConfigs || []).forEach((rec) => {
      if (sidFilterVal && !String(rec.sid || "").toUpperCase().includes(sidFilterVal)) {
        return;
      }
      const cfg = rec.config || {};
      const engine = String(cfg.db_engine || "hana").toLowerCase();
      if (engine !== "hana") {
        return;
      }
      const proj = String(rec.gcp_project_id || cfg.gcp_project_id || "").trim();
      const sid = String(rec.sid || cfg.sid || "").trim().toUpperCase();
      if (!proj || !sid) {
        return;
      }
      const key = `${proj}::${sid}`;
      if (seen.has(key)) {
        return;
      }
      seen.add(key);
      const strategy = String(cfg.backup_strategy || "backint_full_and_log");
      const usesSnap =
        strategy === "daily_snapshot_and_backint_log" ||
        strategy === "hybrid_weekly_backint_daily_snapshot_log";
      const disks = Array.isArray(cfg.data_disk_names) ? cfg.data_disk_names : [];
      entries.push({
        project: proj,
        sid,
        vm: String(cfg.vm_hostname || "").trim(),
        secondaryVm: String(cfg.secondary_vm_hostname || "").trim(),
        dataDisk: disks.length ? String(disks[0]).trim() : "",
        usesSnap,
        label: `${sid} · ${cfg.vm_hostname || proj}${usesSnap ? " · Disk Snapshot" : " · Backint"}`,
      });
    });

    const stProj = String(
      ($("st-project") && $("st-project").value) || state.defaultProjectId || ""
    ).trim();
    ((state.lastStatus && state.lastStatus.discovered_sids) || []).forEach((s) => {
      const sid = String(s.sid || "").trim().toUpperCase();
      const proj = String(s.gcp_project_id || stProj || "").trim();
      if (!proj || !sid) {
        return;
      }
      const key = `${proj}::${sid}`;
      if (seen.has(key)) {
        return;
      }
      seen.add(key);
      const vm = String(s.primary_node || "").trim();
      entries.push({
        project: proj,
        sid,
        vm,
        secondaryVm:
          Array.isArray(s.secondary_nodes) && s.secondary_nodes[0]
            ? String(s.secondary_nodes[0].hostname || "").trim()
            : "",
        dataDisk: "",
        usesSnap: false,
        label: `${sid}${vm ? ` · ${vm}` : ""} · Discovered`,
      });
    });

    const curProj = ($("res-src-project") && $("res-src-project").value.trim()) || "";
    const curSid = ($("res-src-sid") && $("res-src-sid").value.trim().toUpperCase()) || "";

    entries.forEach((entry) => {
      const isCur = curProj === entry.project && curSid === entry.sid;
      const btn = el("button", {
        type: "button",
        className: `chip-btn${isCur ? " is-active" : ""}`,
        text: entry.label,
      });
      btn.addEventListener("click", () => {
        if ($("res-src-project")) {
          $("res-src-project").value = entry.project;
        }
        if ($("res-tgt-project")) {
          $("res-tgt-project").value = entry.project;
        }
        if ($("res-src-sid")) {
          $("res-src-sid").value = entry.sid;
        }
        if ($("res-tgt-sid")) {
          $("res-tgt-sid").value = entry.sid;
        }
        if ($("res-src-vm")) {
          $("res-src-vm").value = entry.vm;
        }
        if ($("res-tgt-vm")) {
          $("res-tgt-vm").value = entry.vm;
        }
        if ($("res-tenant-db")) {
          $("res-tenant-db").value = entry.sid;
        }
        if ($("res-data-disk") && entry.dataDisk) {
          $("res-data-disk").value = entry.dataDisk;
          state.restoreDataDiskAutoFilled = true;
        }
        state.restoreSnapshotManuallyPicked = false;
        state.restoreSnapshotAutoFilledFor = "";
        // Respect the user's Step 1 Backup Source selection (Backint vs Disk Snapshot); never silently flip Backint to Disk Snapshot!
        renderRestoreSavedSystemPicks();
        if (state.restoreBackupSource === "disk_snapshot") {
          loadProjectSnapshots({ autoSelectLatest: true, force: true });
        }
        showToast(`Selected ${entry.sid} (${entry.vm || entry.project}) for recovery.`, "ok");
      });
      chips.append(btn);
    });

    wrap.classList.toggle("hidden", entries.length === 0);
  }

  function updateSnapshotChipSelectionHighlight() {
    const cur = String(
      ($("res-snapshot-name") && $("res-snapshot-name").value) || ""
    )
      .trim()
      .toLowerCase();
    document
      .querySelectorAll("#res-project-snapshots-chips .chip-btn, #res-other-snapshots-chips .chip-btn")
      .forEach((btn) => {
        const name = String(btn.getAttribute("data-snapshot-name") || "").toLowerCase();
        btn.classList.toggle("is-active", Boolean(cur && name && cur === name));
      });
  }

  function renderSidSnapshotSummary(payload, loadingText) {
    const box = $("res-sid-snapshot-summary");
    if (!box) {
      return;
    }
    box.replaceChildren();
    if (loadingText) {
      box.className = "res-snap-summary field-span-full";
      box.append(
        el("div", { className: "res-snap-summary-head" }, [
          el("div", { className: "res-snap-summary-title" }, [
            el("span", { className: "badge badge-info", text: "SCANNING" }),
            el("span", { text: loadingText }),
          ]),
        ])
      );
      return;
    }
    if (!payload) {
      box.className = "res-snap-summary field-span-full hidden";
      return;
    }
    const rec = payload.recommended_latest_snapshot || null;
    const matched = Array.isArray(payload.matched_snapshots) ? payload.matched_snapshots : [];
    const others = Array.isArray(payload.other_snapshots) ? payload.other_snapshots : [];
    const resolved = payload.resolved_system || {};
    const sidLabel = String(
      resolved.sid || ($("res-src-sid") && $("res-src-sid").value) || ""
    )
      .trim()
      .toUpperCase();
    const vmLabel = String(
      resolved.vm_hostname || ($("res-src-vm") && $("res-src-vm").value) || ""
    ).trim();
    const sysTag = sidLabel
      ? `${sidLabel}${vmLabel ? ` (${vmLabel})` : ""}`
      : vmLabel || "Source System";

    if (rec && rec.name) {
      box.className = "res-snap-summary is-matched field-span-full";
      const curName = String(
        ($("res-snapshot-name") && $("res-snapshot-name").value) || ""
      )
        .trim()
        .toLowerCase();
      const isSelected = curName === String(rec.name).toLowerCase();
      const useBtn = el("button", {
        type: "button",
        className: isSelected ? "btn btn-ghost btn-xs" : "btn btn-primary btn-xs",
        text: isSelected ? "Latest Selected" : "Use Latest Snapshot",
      });
      useBtn.disabled = isSelected;
      useBtn.addEventListener("click", () => {
        if ($("res-snapshot-name")) {
          $("res-snapshot-name").value = rec.name;
        }
        if (rec.source_disk && $("res-data-disk")) {
          $("res-data-disk").value = rec.source_disk;
          state.restoreDataDiskAutoFilled = true;
        }
        state.restoreSnapshotManuallyPicked = false;
        updateSnapshotChipSelectionHighlight();
        renderSidSnapshotSummary(payload, "");
        showToast(`Selected latest snapshot '${rec.name}' for ${sysTag}.`, "ok");
      });
      const createdUtc = String(
        rec.creation_timestamp_utc || rec.creation_timestamp || ""
      ).trim();
      const metaParts = [
        createdUtc ? `Created: ${createdUtc}` : "",
        rec.source_disk ? `Source Disk: ${rec.source_disk}` : "",
        rec.disk_size_gb ? `Size: ${rec.disk_size_gb} GiB` : "",
        `${matched.length} matched snapshot${matched.length === 1 ? "" : "s"} for ${sysTag}`,
      ].filter(Boolean);

      box.append(
        el("div", { className: "res-snap-summary-head" }, [
          el("div", { className: "res-snap-summary-title" }, [
            el("span", { className: "badge badge-ok", text: "AUTO-IDENTIFIED LATEST" }),
            el("strong", { className: "mono", text: rec.name }),
            rec.match_reason
              ? el("span", { className: "badge badge-neutral", text: rec.match_reason })
              : null,
          ]),
          useBtn,
        ]),
        el("div", { className: "res-snap-meta-row" }, [
          ...metaParts.map((m) => el("span", { text: m })),
        ])
      );
      return;
    }

    box.className = "res-snap-summary is-warn field-span-full";
    const warnMsg = sidLabel
      ? `No /hana/data snapshots were automatically matched to ${sysTag} yet.`
      : "Enter Source GCP Project and Source SAP SID on Step 2 to auto-identify the latest snapshots for your system.";
    const subMsg = others.length
      ? `${others.length} other snapshot${others.length === 1 ? "" : "s"} exist in this project (for unrelated VMs or non-data disks); expand below or type a snapshot name manually.`
      : "Take a Disk Snapshot backup first or type an existing GCE snapshot name manually.";
    box.append(
      el("div", { className: "res-snap-summary-head" }, [
        el("div", { className: "res-snap-summary-title" }, [
          el("span", { className: "badge badge-warn", text: "NO MATCHED SNAPSHOT" }),
          el("strong", { text: warnMsg }),
        ]),
      ]),
      el("div", { className: "res-snap-meta-row" }, [el("span", { text: subMsg })])
    );
  }

  async function loadProjectSnapshots(projectOrOpts) {
    const opts =
      projectOrOpts && typeof projectOrOpts === "object"
        ? projectOrOpts
        : { projectId: projectOrOpts };
    const proj = String(
      opts.projectId ||
        ($("res-src-project") && $("res-src-project").value) ||
        state.defaultProjectId ||
        ""
    ).trim();
    const sid = String(
      opts.sid || ($("res-src-sid") && $("res-src-sid").value) || ""
    )
      .trim()
      .toUpperCase();
    const vm = String(
      opts.vmHostname || ($("res-src-vm") && $("res-src-vm").value) || ""
    ).trim();
    const secVm = String(
      opts.secondaryVmHostname || findSecondaryVmHintForSid(proj, sid) || ""
    ).trim();
    const dataDisk = String(
      opts.dataDiskName ||
        (!state.restoreDataDiskAutoFilled &&
          $("res-data-disk") &&
          $("res-data-disk").value) ||
        ""
    ).trim();
    const force = Boolean(opts.force);
    const autoSelectLatest = Boolean(opts.autoSelectLatest);

    if (!proj || !state.authenticated) {
      renderSidSnapshotSummary(null, "");
      return null;
    }

    const cacheKey = `${proj}::${sid}::${vm}::${secVm}::${dataDisk}`;
    const applyDiscoveryResult = (payload) => {
      state.lastSnapshotDiscovery = payload;
      const rec = payload && payload.recommended_latest_snapshot;
      const snapInput = $("res-snapshot-name");
      const diskInput = $("res-data-disk");
      if (rec && rec.name && snapInput) {
        const curVal = snapInput.value.trim().toLowerCase();
        const shouldAutoFill =
          !curVal ||
          curVal === "latest" ||
          (autoSelectLatest &&
            !state.restoreSnapshotManuallyPicked &&
            state.restoreSnapshotAutoFilledFor !== cacheKey);
        if (shouldAutoFill) {
          snapInput.value = rec.name;
          state.restoreSnapshotAutoFilledFor = cacheKey;
          if (
            rec.source_disk &&
            diskInput &&
            (!diskInput.value.trim() || state.restoreDataDiskAutoFilled)
          ) {
            diskInput.value = rec.source_disk;
            state.restoreDataDiskAutoFilled = true;
          }
        }
      }
      renderProjectSnapshotQuickPicks(payload);
      if (state.restoreWizardStep === 4) {
        renderRestoreWizardReview();
      }
      return payload;
    };

    if (!force && state.projectSnapshotsByKey[cacheKey]) {
      return applyDiscoveryResult(state.projectSnapshotsByKey[cacheKey]);
    }

    const reqToken = state.restoreSnapshotRequestToken + 1;
    state.restoreSnapshotRequestToken = reqToken;
    renderSidSnapshotSummary(
      null,
      `Identifying latest /hana/data snapshots for ${sid || proj}${vm ? ` (${vm})` : ""}...`
    );

    const qs = new URLSearchParams({ gcp_project_id: proj });
    if (sid) {
      qs.set("sid", sid);
    }
    if (vm) {
      qs.set("vm_hostname", vm);
    }
    if (secVm) {
      qs.set("secondary_vm_hostname", secVm);
    }
    if (dataDisk) {
      qs.set("data_disk_name", dataDisk);
    }

    try {
      const res = await apiRequest(`/api/storage/snapshots?${qs.toString()}`, {
        method: "GET",
      });
      if (reqToken !== state.restoreSnapshotRequestToken) {
        return null;
      }
      state.projectSnapshotsByKey[cacheKey] = res;
      state.projectSnapshotsByProject[proj] = Array.isArray(res.snapshots)
        ? res.snapshots
        : [];
      return applyDiscoveryResult(res);
    } catch (_err) {
      if (reqToken === state.restoreSnapshotRequestToken) {
        renderSidSnapshotSummary(null, "");
      }
      return null;
    }
  }

  function buildSnapshotChip(s, isLatest, payload) {
    const created = String(
      s.creation_timestamp_utc || s.creation_timestamp || ""
    )
      .slice(0, 19)
      .replace("T", " ");
    const curName = String(
      ($("res-snapshot-name") && $("res-snapshot-name").value) || ""
    )
      .trim()
      .toLowerCase();
    const isActive = Boolean(curName && curName === String(s.name || "").toLowerCase());
    const textLabel = `${s.name}${s.source_disk ? ` · ${s.source_disk}` : ""}${
      s.disk_size_gb ? ` · ${s.disk_size_gb} GiB` : ""
    }${created ? ` (${created})` : ""}`;
    const children = [];
    if (isLatest) {
      children.push(el("span", { className: "chip-badge-latest", text: "LATEST" }));
    }
    children.push(textLabel);
    const btn = el(
      "button",
      {
        type: "button",
        className: `chip-btn${isActive ? " is-active" : ""}`,
        "data-snapshot-name": s.name,
      },
      children
    );
    btn.addEventListener("click", () => {
      if ($("res-snapshot-name")) {
        $("res-snapshot-name").value = s.name;
      }
      if (
        s.source_disk &&
        $("res-data-disk") &&
        (!$("res-data-disk").value.trim() || state.restoreDataDiskAutoFilled)
      ) {
        $("res-data-disk").value = s.source_disk;
        state.restoreDataDiskAutoFilled = true;
      }
      state.restoreSnapshotManuallyPicked = true;
      updateSnapshotChipSelectionHighlight();
      if (payload) {
        renderSidSnapshotSummary(payload, "");
      }
      showToast(`Selected GCE disk snapshot '${s.name}'.`, "ok");
    });
    return btn;
  }

  function renderProjectSnapshotQuickPicks(payloadOrList) {
    const payload = Array.isArray(payloadOrList)
      ? {
          matched_snapshots: payloadOrList,
          other_snapshots: [],
          snapshots: payloadOrList,
          recommended_latest_snapshot: payloadOrList[0] || null,
          resolved_system: {},
        }
      : payloadOrList || {};
    const matched = Array.isArray(payload.matched_snapshots)
      ? payload.matched_snapshots
      : Array.isArray(payload.snapshots)
      ? payload.snapshots
      : [];
    const others = Array.isArray(payload.other_snapshots)
      ? payload.other_snapshots
      : [];
    const allSnaps = [...matched, ...others];
    const resolved = payload.resolved_system || {};
    const sidLabel = String(
      resolved.sid || ($("res-src-sid") && $("res-src-sid").value) || ""
    )
      .trim()
      .toUpperCase();

    renderSidSnapshotSummary(payload, "");

    const dl = $("res-snapshots-datalist");
    if (dl) {
      dl.replaceChildren(
        ...allSnaps.map((s) => el("option", { value: s.name }))
      );
    }

    const wrap = $("res-project-snapshots-wrap");
    const chips = $("res-project-snapshots-chips");
    const labelEl = $("res-matched-snapshots-label");
    if (labelEl) {
      labelEl.textContent = sidLabel
        ? `Latest /hana/data Snapshots Identified for SID ${sidLabel} (click to select):`
        : "Latest Snapshots Identified for this System & SID (click to select):";
    }
    if (wrap && chips) {
      chips.replaceChildren();
      const list = matched.slice(0, 12);
      list.forEach((s, idx) => {
        chips.append(buildSnapshotChip(s, idx === 0, payload));
      });
      wrap.classList.toggle("hidden", list.length === 0);
    }

    const otherWrap = $("res-other-snapshots-wrap");
    const otherBtn = $("btn-toggle-other-snapshots");
    const otherChips = $("res-other-snapshots-chips");
    if (otherWrap && otherBtn && otherChips) {
      otherChips.replaceChildren();
      if (others.length === 0) {
        otherWrap.classList.add("hidden");
      } else {
        otherWrap.classList.remove("hidden");
        const expanded = Boolean(state.showOtherProjectSnapshots);
        otherBtn.textContent = expanded
          ? `Hide other project snapshots (${others.length})`
          : `Show other project snapshots (${others.length})`;
        otherChips.classList.toggle("hidden", !expanded);
        others.slice(0, 12).forEach((s) => {
          otherChips.append(buildSnapshotChip(s, false, payload));
        });
      }
    }
  }

  function validateRestoreWizardStep(stepNum) {
    if (stepNum === 2) {
      const srcProj = ($("res-src-project") && $("res-src-project").value.trim()) || "";
      const srcSid = ($("res-src-sid") && $("res-src-sid").value.trim().toUpperCase()) || "";
      const tgtProj = ($("res-tgt-project") && $("res-tgt-project").value.trim()) || "";
      const tgtSid = ($("res-tgt-sid") && $("res-tgt-sid").value.trim().toUpperCase()) || "";
      // Default to ALL systems/snapshots when Source SID is left blank; only validate format if user typed a partial SID
      if (srcSid && !/^[A-Z0-9]{3}$/.test(srcSid)) {
        showToast("Enter a valid 3-character Source SAP SID (e.g. PRD) or leave blank to browse all.", "warn");
        if ($("res-src-sid")) {
          $("res-src-sid").focus();
        }
        return false;
      }
      if (tgtSid && !/^[A-Z0-9]{3}$/.test(tgtSid)) {
        showToast("Enter a valid 3-character Target SAP SID (e.g. PRD).", "warn");
        if ($("res-tgt-sid")) {
          $("res-tgt-sid").focus();
        }
        return false;
      }
      if (!srcProj && state.defaultProjectId && $("res-src-project")) {
        $("res-src-project").value = state.defaultProjectId;
      }
      if (!tgtProj && $("res-src-project") && $("res-src-project").value.trim() && $("res-tgt-project")) {
        $("res-tgt-project").value = $("res-src-project").value.trim();
      }
    }
    if (stepNum === 3) {
      const method = ($("res-recovery-method") && $("res-recovery-method").value) || "pitr";
      if (state.restoreBackupSource === "disk_snapshot") {
        const snapInput = $("res-snapshot-name");
        const grpVal = ($("res-snapshot-group") && $("res-snapshot-group").value.trim()) || "";
        if (snapInput && !snapInput.value.trim() && !grpVal) {
          const rec =
            state.lastSnapshotDiscovery &&
            state.lastSnapshotDiscovery.recommended_latest_snapshot;
          if (rec && rec.name) {
            snapInput.value = rec.name;
            updateSnapshotChipSelectionHighlight();
          } else {
            showToast(
              "Select a GCE disk snapshot (or enter a Snapshot Group Name) before continuing.",
              "warn"
            );
            snapInput.focus();
            return false;
          }
        }
      }
      if (method === "pitr") {
        const ts = ($("res-timestamp") && $("res-timestamp").value.trim()) || "";
        if (!ts) {
          showToast(
            "Enter a Recovery Timestamp (UTC) for Point-in-Time Recovery, or switch Recovery Method.",
            "warn"
          );
          if ($("res-timestamp")) {
            $("res-timestamp").focus();
          }
          return false;
        }
      }
      if (
        state.restoreBackupSource === "backint" &&
        method === "specific_backup_id"
      ) {
        const bid = ($("res-backup-id") && $("res-backup-id").value.trim()) || "";
        if (!bid) {
          showToast("Enter a Specific HANA Backup ID before continuing.", "warn");
          if ($("res-backup-id")) {
            $("res-backup-id").focus();
          }
          return false;
        }
      }
    }
    return true;
  }

  function renderRestoreWizardReview() {
    const box = $("res-wizard-review-grid");
    if (!box) {
      return;
    }
    const scopeLabel =
      state.restoreScope === "vm_and_db"
        ? "VM + Database (VM First -> DB Second)"
        : "Database Only (SAP HANA)";
    const execLabel =
      state.restoreExecutionMode === "manual"
        ? "Manual Recovery (Runbook Only)"
        : "Automated Recovery (Zero-SSH Tool)";
    const srcKindLabel =
      state.restoreBackupSource === "disk_snapshot"
        ? "GCE Disk Snapshot (hanadiskrestore)"
        : "GCS Backint Catalog";

    const srcProj = ($("res-src-project") && $("res-src-project").value.trim()) || "Not set";
    const srcSid = ($("res-src-sid") && $("res-src-sid").value.trim().toUpperCase()) || "Not set";
    const srcVm = ($("res-src-vm") && $("res-src-vm").value.trim()) || "Auto-resolve";
    const tgtProj = ($("res-tgt-project") && $("res-tgt-project").value.trim()) || "Not set";
    const tgtSid = ($("res-tgt-sid") && $("res-tgt-sid").value.trim().toUpperCase()) || "Not set";
    const tgtVm = ($("res-tgt-vm") && $("res-tgt-vm").value.trim()) || "Auto-resolve";
    const depMap = {
      auto: "Auto-Detect (Standalone vs HA)",
      ha_hsr_pacemaker: "HSR + Pacemaker HA Cluster",
      standalone: "Standalone SAP HANA Host",
    };
    const depVal = ($("res-deployment-type") && $("res-deployment-type").value) || "auto";
    const osVal = ($("res-os-distro") && $("res-os-distro").value) || "sles";
    const isSelf = srcProj === tgtProj && srcSid === tgtSid;

    const methodMap = {
      pitr: "Point-in-Time Recovery (Backint Logs)",
      most_recent: "Most Recent State",
      specific_backup_id: "Specific Backup ID (CLEAR LOG)",
      snapshot_point: "Exact Snapshot Point (CLEAR LOG)",
    };
    const methodVal = ($("res-recovery-method") && $("res-recovery-method").value) || "pitr";
    const targetScopeVal =
      state.restoreBackupSource === "disk_snapshot"
        ? "Full System (SYSTEMDB + Tenant)"
        : ($("res-target-type") && $("res-target-type").value) === "full_system"
        ? "Full System (SYSTEMDB + Tenant)"
        : "Tenant DB Only";
    const tenantDb =
      ($("res-tenant-db") && $("res-tenant-db").value.trim().toUpperCase()) || tgtSid;

    const makeCard = (title, stepToEdit, rows) => {
      const editJump = el("button", {
        type: "button",
        className: "btn btn-ghost btn-xs",
        text: "Edit",
      });
      editJump.addEventListener("click", () =>
        setRestoreWizardStep(stepToEdit, { validateBeforeAdvance: false })
      );
      return el("div", { className: "wizard-review-card" }, [
        el("div", { className: "wizard-review-card-head" }, [
          el("strong", { text: title }),
          editJump,
        ]),
        ...rows.map(([k, v]) =>
          el("div", { className: "wizard-review-row" }, [
            el("span", { text: k }),
            el("strong", { className: "mono", text: String(v || "—") }),
          ])
        ),
      ]);
    };

    const modeRows = [
      ["Restore Scope", scopeLabel],
      ["Execution Mode", execLabel],
      ["Backup Source", srcKindLabel],
    ];
    if (state.restoreScope === "vm_and_db" && $("res-vm-mode")) {
      modeRows.push(["VM Operation Mode", $("res-vm-mode").value]);
    }

    const sysRows = [
      ["Recovery Pattern", isSelf ? "In-Place Self-SID" : "Cross-SID / Cross-Project"],
      ["Source", `${srcSid} @ ${srcProj} (${srcVm})`],
      ["Target", `${tgtSid} @ ${tgtProj} (${tgtVm})`],
      ["Topology / OS", `${depMap[depVal] || depVal} · ${osVal.toUpperCase()}`],
    ];

    const pointRows = [
      ["Target Scope", targetScopeVal],
      ["Tenant DB", tenantDb],
      ["Recovery Method", methodMap[methodVal] || methodVal],
    ];
    if (state.restoreBackupSource === "disk_snapshot") {
      const snapName = ($("res-snapshot-name") && $("res-snapshot-name").value.trim()) || "Auto-latest";
      const snapGrp = ($("res-snapshot-group") && $("res-snapshot-group").value.trim()) || "";
      const dataDisk = ($("res-data-disk") && $("res-data-disk").value.trim()) || "Auto-detect";
      pointRows.unshift([
        snapGrp ? "Snapshot Group" : "GCE Snapshot",
        snapGrp || snapName,
      ]);
      pointRows.push(["/hana/data Disk", dataDisk]);
    }
    if (methodVal === "pitr") {
      pointRows.push([
        "Target UTC Time",
        ($("res-timestamp") && $("res-timestamp").value.trim()) || "Not set",
      ]);
    } else if (
      state.restoreBackupSource === "backint" &&
      methodVal === "specific_backup_id"
    ) {
      pointRows.push([
        "Backup ID",
        ($("res-backup-id") && $("res-backup-id").value.trim()) || "Not set",
      ]);
    }

    const preHookIds = state.restoreSelectedPreHooks || [];
    const postHookIds = state.restoreSelectedPostHooks || [];
    if (preHookIds.length || postHookIds.length) {
      const hookNameById = new Map(
        ((state.protection && state.protection.hooks) || []).map((h) => [
          String(h.hook_id || ""),
          String(h.name || h.hook_id || ""),
        ])
      );
      pointRows.push([
        "Pre-Restore Hooks",
        preHookIds.length
          ? preHookIds.map((id) => hookNameById.get(id) || id).join(", ")
          : "None",
      ]);
      pointRows.push([
        "Post-Restore Hooks",
        postHookIds.length
          ? postHookIds.map((id) => hookNameById.get(id) || id).join(", ")
          : "None",
      ]);
    }

    box.replaceChildren(
      makeCard("1. Recovery Mode", 1, modeRows),
      makeCard("2. Source & Target Systems", 2, sysRows),
      makeCard("3. Backup & Recovery Point", 3, pointRows)
    );
  }

  function setRestoreWizardStep(stepNum, opts) {
    const target = Math.max(1, Math.min(4, Number(stepNum) || 1));
    if (opts && opts.validateBeforeAdvance && target > state.restoreWizardStep) {
      for (let s = state.restoreWizardStep; s < target; s += 1) {
        if (!validateRestoreWizardStep(s)) {
          return;
        }
      }
    }
    state.restoreWizardStep = target;
    for (let s = 1; s <= 4; s += 1) {
      const panel = $(`res-wizard-step-${s}`);
      if (panel) {
        panel.classList.toggle("hidden", s !== target);
      }
    }
    document
      .querySelectorAll("#res-wizard-stepper .wizard-step-btn")
      .forEach((btn) => {
        const s = Number(btn.getAttribute("data-res-wiz-step")) || 1;
        btn.classList.toggle("is-active", s === target);
        btn.classList.toggle("is-complete", s < target);
        if (s === target) {
          btn.setAttribute("aria-current", "step");
        } else {
          btn.removeAttribute("aria-current");
        }
      });
    if (target === 2) {
      renderRestoreSavedSystemPicks();
    }
    if (target === 3) {
      const snapWrap = $("wrap-res-disk-snapshot-fields");
      if (snapWrap) {
        snapWrap.classList.toggle(
          "hidden",
          state.restoreBackupSource !== "disk_snapshot"
        );
      }
      const refBtn = $("btn-refresh-sid-snapshots");
      if (refBtn) {
        refBtn.classList.toggle(
          "hidden",
          state.restoreBackupSource !== "disk_snapshot"
        );
      }
      if (state.restoreBackupSource === "disk_snapshot") {
        loadProjectSnapshots({ autoSelectLatest: true });
      }
      renderRestoreHooksPicker();
      if (state.lastStatus && Array.isArray(state.lastStatus.databases)) {
        populateRestoreCatalogPicks(state.lastStatus.databases);
      }
    }
    if (target === 4) {
      renderRestoreWizardReview();
    }
  }

  function setRestoreBackupSource(source) {
    const clean = source === "disk_snapshot" ? "disk_snapshot" : "backint";
    state.restoreBackupSource = clean;
    if ($("src-btn-backint")) {
      $("src-btn-backint").classList.toggle("is-active", clean === "backint");
    }
    if ($("src-btn-snapshot")) {
      $("src-btn-snapshot").classList.toggle("is-active", clean === "disk_snapshot");
    }
    const snapWrap = $("wrap-res-disk-snapshot-fields");
    if (snapWrap) {
      snapWrap.classList.toggle("hidden", clean !== "disk_snapshot");
    }
    if (clean !== "disk_snapshot") {
      ["res-sid-snapshot-summary", "res-project-snapshots-wrap", "res-other-snapshots-wrap"].forEach((id) => {
        if ($(id)) {
          $(id).classList.add("hidden");
        }
      });
    }
    const refBtn = $("btn-refresh-sid-snapshots");
    if (refBtn) {
      refBtn.classList.toggle("hidden", clean !== "disk_snapshot");
    }
    const divTitle = $("res-method-divider-title");
    if (divTitle) {
      divTitle.textContent =
        clean === "disk_snapshot"
          ? "Step 3 of 4 — Disk Snapshot Selection (Auto-Identified by SID) & Recovery Point"
          : "Step 3 of 4 — Backint Recovery Target & Recovery Point";
    }
    const targetTypeSel = $("res-target-type");
    if (targetTypeSel) {
      if (clean === "disk_snapshot") {
        targetTypeSel.value = "full_system";
        targetTypeSel.disabled = true;
      } else {
        targetTypeSel.disabled = false;
      }
    }
    const methodSel = $("res-recovery-method");
    if (methodSel) {
      Array.from(methodSel.options).forEach((opt) => {
        if (opt.value === "specific_backup_id") {
          opt.classList.toggle("hidden", clean === "disk_snapshot");
          opt.disabled = clean === "disk_snapshot";
        }
        if (opt.value === "snapshot_point") {
          opt.classList.toggle("hidden", clean !== "disk_snapshot");
          opt.disabled = clean !== "disk_snapshot";
        }
      });
      if (clean === "disk_snapshot" && methodSel.value === "specific_backup_id") {
        methodSel.value = "snapshot_point";
      } else if (clean === "backint" && methodSel.value === "snapshot_point") {
        methodSel.value = "pitr";
      }
    }
    if (clean === "disk_snapshot") {
      loadProjectSnapshots({ autoSelectLatest: true });
    }
    syncRestoreMethodControls();
    if (state.restoreWizardStep === 4) {
      renderRestoreWizardReview();
    }
  }

  function syncRestoreMethodControls() {
    const methodSel = $("res-recovery-method");
    const wrapBid = $("wrap-res-backup-id");
    const wrapTs = $("wrap-res-timestamp");
    if (!methodSel) {
      return;
    }
    const method = methodSel.value;
    if (wrapBid) {
      wrapBid.classList.toggle(
        "hidden",
        state.restoreBackupSource === "disk_snapshot" || method !== "specific_backup_id"
      );
    }
    if (wrapTs) {
      wrapTs.classList.toggle("hidden", method !== "pitr");
    }
  }

  function populateRestoreCatalogPicks(databases) {
    renderRestoreSavedSystemPicks();
    const wrap = $("restore-catalog-picks");
    const chips = $("restore-catalog-chips");
    if (!wrap || !chips) {
      return;
    }
    chips.replaceChildren();
    const curSid = String(
      ($("res-src-sid") && $("res-src-sid").value) || ""
    )
      .trim()
      .toUpperCase();
    const sorted = [...(databases || [])].sort((a, b) => {
      const aMatch = curSid && String(a.sid || "").toUpperCase() === curSid ? 0 : 1;
      const bMatch = curSid && String(b.sid || "").toUpperCase() === curSid ? 0 : 1;
      return aMatch - bMatch;
    });
    const seen = new Set();
    sorted.forEach((d) => {
      const ts = d.last_log_time_utc || d.last_full_end_utc || d.last_full_start_utc;
      if (!ts || seen.has(`${d.sid}:${d.database}:${ts}`)) {
        return;
      }
      seen.add(`${d.sid}:${d.database}:${ts}`);
      const chip = el("button", {
        type: "button",
        className: "chip-btn",
        text: `${d.sid}/${d.database}: ${ts}`,
      });
      chip.addEventListener("click", () => {
        $("res-src-sid").value = d.sid;
        $("res-tgt-sid").value = d.sid;
        if (d.primary_node) {
          $("res-src-vm").value = d.primary_node;
          $("res-tgt-vm").value = d.primary_node;
        }
        if ($("res-tenant-db") && d.database && d.database !== "SYSTEMDB") {
          $("res-tenant-db").value = d.database;
        }
        if ($("res-target-type") && state.restoreBackupSource !== "disk_snapshot") {
          $("res-target-type").value =
            d.database === "SYSTEMDB" ? "full_system" : "tenant_only";
        }
        $("res-timestamp").value = ts.includes("UTC") ? ts : `${ts} UTC`;
        if ($("res-recovery-method")) {
          $("res-recovery-method").value = "pitr";
          syncRestoreMethodControls();
        }
        showToast(`Filled recovery point from ${d.sid}/${d.database}.`, "ok");
      });
      chips.append(chip);
    });
    wrap.classList.toggle("hidden", seen.size === 0);
  }

  async function resolveRestoreVm(which) {
    const proj = $(which === "src" ? "res-src-project" : "res-tgt-project").value.trim();
    const sid = $(which === "src" ? "res-src-sid" : "res-tgt-sid").value.trim().toUpperCase();
    const btn = $(which === "src" ? "btn-resolve-src-vm" : "btn-resolve-tgt-vm");
    if (!proj || !sid) {
      showToast("Enter GCP Project ID and SAP SID first.", "warn");
      return;
    }
    setBusy(btn, true, "Finding...");
    try {
      const res = await apiRequest("/api/fleet/resolve-sid", {
        method: "POST",
        body: {
          gcp_project_id: proj,
          sid,
          force_refresh: false,
          dry_run: false,
        },
      });
      if (res.status !== "success" || !res.primary_node) {
        showToast(res.error || `Could not find VM for SID ${sid}.`, "err");
        return;
      }
      $(which === "src" ? "res-src-vm" : "res-tgt-vm").value = res.primary_node;
      showToast(`Resolved ${sid} -> ${res.primary_node} (${res.primary_zone}).`, "ok");
      if (which === "src" && state.restoreBackupSource === "disk_snapshot") {
        state.restoreSnapshotManuallyPicked = false;
        state.restoreSnapshotAutoFilledFor = "";
        loadProjectSnapshots({ autoSelectLatest: true, force: true });
      }
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  async function validateRestorePlan(event) {
    event.preventDefault();
    if (state.restoreWizardStep < 4) {
      setRestoreWizardStep(state.restoreWizardStep + 1, {
        validateBeforeAdvance: true,
      });
      return;
    }
    for (let s = 2; s <= 3; s += 1) {
      if (!validateRestoreWizardStep(s)) {
        setRestoreWizardStep(s, { validateBeforeAdvance: false });
        return;
      }
    }
    const lastArchBanner = $("restore-last-archived-banner");
    if (lastArchBanner) {
      lastArchBanner.replaceChildren();
      lastArchBanner.classList.add("hidden");
    }
    const btn = $("btn-validate-restore");
    setBusy(btn, true, "Validating...");
    hideToast();
    try {
      const recoveryMethod = $("res-recovery-method")
        ? $("res-recovery-method").value
        : "pitr";
      const dbMode = recoveryMethod === "pitr" ? "recovery" : "restore";
      const vmMode =
        state.restoreScope === "db_only" ? "not_applicable" : $("res-vm-mode").value;
      const ts =
        recoveryMethod === "pitr" || vmMode === "recovery"
          ? $("res-timestamp").value.trim()
          : "";
      const backupId =
        recoveryMethod === "specific_backup_id" && $("res-backup-id")
          ? $("res-backup-id").value.trim()
          : "";

      const tgtSidVal = $("res-tgt-sid").value.trim().toUpperCase();
      const matchedTopo = (
        (state.lastStatus && state.lastStatus.discovered_sids) ||
        []
      ).find((s) => String(s.sid || "").toUpperCase() === tgtSidVal);
      const secNodeHint =
        matchedTopo &&
        Array.isArray(matchedTopo.secondary_nodes) &&
        matchedTopo.secondary_nodes[0] &&
        matchedTopo.secondary_nodes[0].hostname
          ? String(matchedTopo.secondary_nodes[0].hostname)
          : "";

      const res = await apiRequest("/api/restore/validate", {
        method: "POST",
        body: {
          restore_scope: state.restoreScope,
          restore_backup_source: state.restoreBackupSource,
          source_snapshot_name:
            state.restoreBackupSource === "disk_snapshot" && $("res-snapshot-name")
              ? $("res-snapshot-name").value.trim().toLowerCase()
              : "",
          source_snapshot_group_name:
            state.restoreBackupSource === "disk_snapshot" && $("res-snapshot-group")
              ? $("res-snapshot-group").value.trim().toLowerCase()
              : "",
          data_disk_name:
            state.restoreBackupSource === "disk_snapshot" && $("res-data-disk")
              ? $("res-data-disk").value.trim().toLowerCase()
              : "",
          new_disk_name:
            state.restoreBackupSource === "disk_snapshot" && $("res-new-disk-name")
              ? $("res-new-disk-name").value.trim().toLowerCase()
              : "",
          new_disk_type:
            state.restoreBackupSource === "disk_snapshot" && $("res-new-disk-type")
              ? $("res-new-disk-type").value
              : "",
          source_sid: $("res-src-sid").value.trim().toUpperCase(),
          source_vm_hostname: $("res-src-vm").value.trim(),
          source_gcp_project: $("res-src-project").value.trim(),
          target_sid: tgtSidVal,
          target_vm_hostname: $("res-tgt-vm").value.trim(),
          target_gcp_project: $("res-tgt-project").value.trim(),
          db_operation_mode: dbMode,
          vm_operation_mode: vmMode,
          recovery_timestamp_utc: ts,
          restore_target_type:
            state.restoreBackupSource === "disk_snapshot"
              ? "full_system"
              : $("res-target-type")
              ? $("res-target-type").value
              : "tenant_only",
          target_tenant_db: $("res-tenant-db")
            ? $("res-tenant-db").value.trim().toUpperCase()
            : "",
          recovery_method: recoveryMethod,
          specific_backup_id: backupId,
          target_deployment_type: $("res-deployment-type")
            ? $("res-deployment-type").value
            : "auto",
          os_distro: $("res-os-distro") ? $("res-os-distro").value : "sles",
          secondary_vm_hostname: secNodeHint,
          execution_mode: state.restoreExecutionMode,
          pre_hook_ids: state.restoreSelectedPreHooks || [],
          post_hook_ids: state.restoreSelectedPostHooks || [],
        },
      });

      const box = $("restore-result-box");
      const liveBox = $("restore-live-progress");
      box.replaceChildren();
      if (liveBox) {
        liveBox.replaceChildren();
        liveBox.classList.add("hidden");
      }

      if (res.status !== "validated_slice1_handoff") {
        setRestoreViewMode("setup");
        showToast(res.error || "Restore validation error.", "err");
        return;
      }

      state.lastRestorePlan = res;
      if (
        res.auto_selected_snapshot &&
        res.auto_selected_snapshot.name &&
        $("res-snapshot-name") &&
        (!$("res-snapshot-name").value.trim() ||
          $("res-snapshot-name").value.trim().toLowerCase() === "latest")
      ) {
        $("res-snapshot-name").value = res.auto_selected_snapshot.name;
      }
      const wsTitle = $("restore-workspace-title");
      const rbObj = res.backint_restore_runbook || {};
      const reqObj = res.restore_request || {};
      if (wsTitle) {
        wsTitle.textContent = `Recovery Plan & Step-by-Step Execution — ${reqObj.target_sid || ""} / ${rbObj.target_tenant_db || reqObj.target_sid || ""}`;
      }
      renderRestorePlanResult(res);
      setRestoreViewMode("workspace");
      const wsCard = $("restore-workspace-card");
      if (wsCard) {
        wsCard.scrollIntoView({ behavior: "smooth", block: "start" });
      }
      showToast(
        state.restoreExecutionMode === "automated"
          ? "Restore plan validated. Only the plan and step-by-step recovery are shown — click Approve & Execute to begin."
          : "Manual Backint restore plan ready. Execute any step directly or copy commands.",
        "ok"
      );
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  }

  function renderRestorePlanResult(res) {
    const box = $("restore-result-box");
    if (!box) {
      return;
    }
    box.replaceChildren();
    box.classList.remove("hidden");

    const hooksPlan = res.custom_hooks_plan || null;
    if (
      hooksPlan &&
      ((Array.isArray(hooksPlan.pre_hooks) && hooksPlan.pre_hooks.length) ||
        (Array.isArray(hooksPlan.post_hooks) && hooksPlan.post_hooks.length))
    ) {
      const preNames = (hooksPlan.pre_hooks || []).map((h) => h.name || h.hook_id);
      const postNames = (hooksPlan.post_hooks || []).map((h) => h.name || h.hook_id);
      const parts = [];
      if (preNames.length) {
        parts.push(`Pre-Restore (runs BEFORE recovery): ${preNames.join(", ")}`);
      }
      if (postNames.length) {
        parts.push(`Post-Restore (runs AFTER recovery): ${postNames.join(", ")}`);
      }
      box.append(
        el("div", { className: "callout callout-info" }, [
          el("strong", { text: "Attached Zero-SSH Custom Hook Scripts: " }),
          el("span", { text: parts.join(" · ") }),
        ])
      );
    }

    const r = res.restore_request || {};
    const rb = res.backint_restore_runbook || {};
    const planHash = res.restore_plan_hash || rb.restore_plan_hash || "";
    const isHa = rb.deployment_mode === "ha_hsr_pacemaker";
    const deployLabel = isHa
      ? `HSR + Pacemaker HA Cluster (${String(rb.os_distro || "sles").toUpperCase()})`
      : "Standalone SAP HANA Host";
    const mode = state.restoreExecutionMode;
    const autoSupported = Boolean(
      res.automated_supported !== undefined ? res.automated_supported : rb.automated_supported
    );
    const autoBlockReason =
      res.automated_block_reason || rb.automated_block_reason || "";
    const autoStages = Array.isArray(res.automated_stages)
      ? res.automated_stages
      : Array.isArray(rb.automated_stages)
      ? rb.automated_stages
      : [];

    // Compact Top Plan Summary Header (always visible, 1 clean strip)
    const compactTarget = `${rb.restore_target_type === "full_system" ? "Full System (SYSTEMDB + " + (rb.target_tenant_db || r.target_sid) + ")" : "Tenant Only (" + (rb.target_tenant_db || r.target_sid) + ")"} · ${rb.recovery_method_label || r.db_operation_mode}`;
    const compactNodes = `${r.source_sid}@${r.source_vm_hostname} -> ${r.target_sid}@${r.target_vm_hostname}${rb.secondary_node ? " (Sec: " + rb.secondary_node + ")" : ""}`;

    const wsTabsBar = el("div", { className: "subtab-bar rca-mode-tabs", role: "tablist" });
    const paneExec = el("div", { id: "res-ws-pane-execution", className: "stack-list" });
    const paneRunbook = el("div", { id: "res-ws-pane-runbook", className: "stack-list hidden" });
    const paneDetails = el("div", { id: "res-ws-pane-details", className: "stack-list hidden" });

    const tabDefs = [
      { id: "execution", label: "1. Execution Pipeline", pane: paneExec },
      {
        id: "runbook",
        label: `2. Manual Runbook (${Array.isArray(rb.phases) ? rb.phases.length : 0} Steps)`,
        pane: paneRunbook,
      },
      { id: "details", label: "3. Plan Details & Pre-Flight", pane: paneDetails },
    ];
    const tabBtns = {};
    const activateWsTab = (targetId) => {
      tabDefs.forEach((td) => {
        const active = td.id === targetId;
        td.pane.classList.toggle("hidden", !active);
        if (tabBtns[td.id]) {
          tabBtns[td.id].classList.toggle("is-active", active);
          tabBtns[td.id].setAttribute("aria-selected", active ? "true" : "false");
        }
      });
    };
    tabDefs.forEach((td) => {
      const b = el("button", {
        type: "button",
        className: "subtab-btn",
        role: "tab",
        text: td.label,
      });
      b.addEventListener("click", () => activateWsTab(td.id));
      tabBtns[td.id] = b;
      wsTabsBar.append(b);
    });

    box.append(
      el("div", { className: "info-row-top" }, [
        el("div", { className: "stack-list" }, [
          el("div", { className: "title-row" }, [
            el("strong", {
              text: `${rb.is_self_sid ? "Self-SID" : "Cross-SID"} Restore — ${r.target_sid || ""}`,
            }),
            planHash ? statusBadge(`plan: ${planHash}`, "neutral") : null,
            statusBadge(
              mode === "automated" ? "Automated" : "Manual",
              mode === "automated" ? "ok" : "info"
            ),
            statusBadge(deployLabel, isHa ? "warn" : "info"),
          ]),
          el("span", {
            className: "cell-sub mono",
            text: `${compactTarget} · ${compactNodes}`,
          }),
        ]),
      ]),
      wsTabsBar
    );

    // Populate Tab 3: Plan Details, Nodes, Hooks & Pre-Flight
    paneDetails.append(
      el("div", { className: "kv-grid" }, [
        el("div", { className: "kv-item" }, [
          el("span", { className: "kv-key", text: "Restore Target & Method" }),
          el("span", { className: "kv-val mono", text: compactTarget }),
        ]),
        el("div", { className: "kv-item" }, [
          el("span", { className: "kv-key", text: "Source -> Target Nodes" }),
          el("span", { className: "kv-val mono", text: compactNodes }),
        ]),
        el("div", { className: "kv-item" }, [
          el("span", { className: "kv-key", text: "Instance / HSR / OS" }),
          el("span", {
            className: "kv-val mono",
            text: `HDB${rb.instance_number || "00"} · HSR: ${rb.hsr_replication_mode || "none"} · ${String(rb.os_distro || "sles").toUpperCase()}`,
          }),
        ]),
      ]),
      el("div", {
        className: "callout callout-info",
        text: "Pre-Flight checks validate Backint agent status, parameters.json, hdbbackupdiag --check, and HANA SYSTEMDB recovery privileges (DATABASE RECOVERY OPERATOR + DATABASE ADMIN) BEFORE touching Pacemaker or stopping any database.",
      })
    );

    // Mode-specific execution block inside Tab 1 (Execution Pipeline)
    if (mode === "automated") {
      if (autoSupported) {
        const execBtn = el("button", {
          type: "button",
          id: "btn-execute-automated-restore",
          className: "btn btn-danger",
          text: `Approve & Execute Automated Restore (${r.target_sid}/${rb.target_tenant_db || r.target_sid})`,
        });
        execBtn.addEventListener("click", () => openAutomatedRestoreModal(res));

        const dryBtn = el("button", {
          type: "button",
          className: "btn btn-secondary",
          text: "Preview Dry-Run",
        });
        dryBtn.addEventListener("click", () =>
          executeRestoreAction(res, "automated", {}, true)
        );

        const switchManualBtn = el("button", {
          type: "button",
          className: "btn btn-ghost",
          text: "Open Manual Runbook",
        });
        switchManualBtn.addEventListener("click", () => activateWsTab("runbook"));

        const stageCards = autoStages.map((st) =>
          el("div", { className: "info-row-card" }, [
            el("div", { className: "info-row-top" }, [
              el("strong", { text: st.title || `Stage ${st.stage_index}` }),
              el("div", { className: "row-actions" }, [
                statusBadge(`${st.node_role || "TARGET"}: ${st.target_vm_hostname || ""}`, "info"),
                statusBadge(st.action || "", "neutral"),
              ]),
            ]),
          ])
        );

        paneExec.append(
          el("div", { id: "res-ws-static-pipeline", className: "stack-list" }, [
            el("div", { className: "form-actions" }, [execBtn, dryBtn, switchManualBtn]),
            el("div", { className: "info-row-top" }, [
              el("strong", {
                text: `Automated Zero-SSH Recovery Pipeline (${autoStages.length} Stage${autoStages.length > 1 ? "s" : ""})`,
              }),
              statusBadge("Pre-Flight Checks Run First", "ok"),
            ]),
            ...stageCards,
          ])
        );
      } else {
        const switchBtn = el("button", {
          type: "button",
          className: "btn btn-secondary btn-sm",
          text: "Switch to Manual Recovery Mode",
        });
        switchBtn.addEventListener("click", () => setRestoreExecutionMode("manual"));
        paneExec.append(
          el("div", { className: "callout callout-warn" }, [
            el("strong", { text: "Automated Zero-SSH Recovery Not Available for This Selection: " }),
            document.createTextNode(autoBlockReason || "Use Manual Recovery Runbook in Tab 2."),
            el("div", { className: "form-actions" }, [switchBtn]),
          ])
        );
      }
    } else {
      const fullRunbookText = (rb.phases || [])
        .map(
          (p) =>
            `### ${p.title} [${p.node_scope} | Run as: ${p.run_as}]\n${(p.commands || []).join("\n")}`
        )
        .join("\n\n");
      const copyAllBtn = el("button", {
        type: "button",
        className: "btn btn-primary btn-sm",
        text: "Copy Entire Manual Runbook",
      });
      copyAllBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(fullRunbookText);
          showToast("Copied complete phased Backint restore runbook.", "ok");
        } catch (_err) {
          showToast("Clipboard copy unavailable in this browser context.", "warn");
        }
      });
      const confirmManualBtn = el("button", {
        type: "button",
        className: "btn btn-secondary btn-sm",
        text: "Confirm Manual Execution (Log Audit Record)",
      });
      confirmManualBtn.addEventListener("click", () =>
        executeRestoreAction(res, "manual", {}, false)
      );
      const switchAutoBtn = autoSupported
        ? (() => {
            const b = el("button", {
              type: "button",
              className: "btn btn-ghost btn-sm",
              text: "Switch to Automated Recovery via Tool",
            });
            b.addEventListener("click", () => setRestoreExecutionMode("automated"));
            return b;
          })()
        : null;

      paneRunbook.append(
        el("div", { className: "callout callout-ok" }, [
          el("strong", { text: "Manual Recovery Mode Selected — " }),
          document.createTextNode(
            "Copy commands for manual execution, or click Execute Command on any individual step (or check multiple steps) to run them directly via Zero-SSH automation."
          ),
          el("div", { className: "form-actions" }, [
            copyAllBtn,
            confirmManualBtn,
            switchAutoBtn,
          ]),
        ])
      );
    }

    // Phased Execution Cards with per-step "Execute Command" & multi-step selection
    if (Array.isArray(rb.phases) && rb.phases.length) {
      const selectedStepIds = new Set();
      const stepCheckboxes = [];

      const execSelectedBtn = el("button", {
        type: "button",
        id: "btn-execute-selected-steps",
        className: "btn btn-primary btn-sm",
        text: "Execute Selected Commands (0)",
        disabled: true,
      });
      const selectAllBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-sm",
        text: "Select All",
      });
      const clearSelBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-sm",
        text: "Clear",
      });

      const syncSelectedToolbar = () => {
        const count = selectedStepIds.size;
        execSelectedBtn.textContent = `Execute Selected Commands (${count})`;
        execSelectedBtn.disabled = count === 0;
        const hasDestructive = rb.phases.some(
          (ph) => selectedStepIds.has(ph.id) && ph.risk_level === "destructive"
        );
        execSelectedBtn.className = hasDestructive
          ? "btn btn-danger btn-sm"
          : "btn btn-primary btn-sm";
      };

      selectAllBtn.addEventListener("click", () => {
        stepCheckboxes.forEach(({ id, input }) => {
          input.checked = true;
          selectedStepIds.add(id);
        });
        syncSelectedToolbar();
      });
      clearSelBtn.addEventListener("click", () => {
        stepCheckboxes.forEach(({ input }) => {
          input.checked = false;
        });
        selectedStepIds.clear();
        syncSelectedToolbar();
      });
      execSelectedBtn.addEventListener("click", () => {
        const chosen = rb.phases.filter((ph) => selectedStepIds.has(ph.id));
        if (!chosen.length) {
          return;
        }
        openExecuteStepsModal(res, chosen);
      });

      const phaseCards = rb.phases.map((p) => {
        const cmdText = (p.commands || []).join("\n");
        const canExec = Boolean(p.automatable && p.action);
        const isDestructive = p.risk_level === "destructive";
        const copyBtn = el("button", {
          type: "button",
          className: "btn btn-ghost btn-sm",
          text: "Copy Commands",
        });
        copyBtn.addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(cmdText);
            showToast(`Copied commands for ${p.title}.`, "ok");
          } catch (_err) {
            showToast("Clipboard copy unavailable in this browser context.", "warn");
          }
        });

        let selectChk = null;
        let execStepBtn = null;
        if (canExec) {
          selectChk = el("input", {
            type: "checkbox",
            className: "step-select-checkbox",
            "aria-label": `Select ${p.title} for automated execution`,
          });
          selectChk.addEventListener("change", () => {
            if (selectChk.checked) {
              selectedStepIds.add(p.id);
            } else {
              selectedStepIds.delete(p.id);
            }
            syncSelectedToolbar();
          });
          stepCheckboxes.push({ id: p.id, input: selectChk });

          execStepBtn = el("button", {
            type: "button",
            className: isDestructive
              ? "btn btn-danger btn-sm"
              : "btn btn-primary btn-sm",
            text: "Execute Command",
            "data-step-id": p.id,
          });
          execStepBtn.addEventListener("click", () =>
            openExecuteStepsModal(res, [p])
          );
        }

        const titleNode = selectChk
          ? el("label", { className: "step-title-check" }, [
              selectChk,
              el("strong", { text: p.title || "" }),
            ])
          : el("strong", { text: p.title || "" });

        return el("div", { className: "info-row-card" }, [
          el("div", { className: "info-row-top" }, [
            titleNode,
            el("div", { className: "row-actions" }, [
              statusBadge(p.node_scope || "Target", "info"),
              statusBadge(`Run as: ${p.run_as || "root"}`, "neutral"),
              canExec
                ? execStepBtn
                : statusBadge("Manual Only", "neutral"),
              cmdText ? copyBtn : null,
            ]),
          ]),
          el("p", { className: "muted-text", text: p.summary || "" }),
          !canExec && p.block_reason
            ? el("div", { className: "cell-sub", text: p.block_reason })
            : null,
          cmdText ? el("pre", { className: "code-block", text: cmdText }) : null,
        ]);
      });

      const hasAnyAutomatable = stepCheckboxes.length > 0;
      paneRunbook.append(
        el("div", { className: "stack-list" }, [
          el("div", { className: "info-row-top" }, [
            el("strong", {
              text:
                mode === "automated"
                  ? "Manual Phased Commands (Optional Step-by-Step Execution)"
                  : "Manual Phased Execution Steps (Copy or Execute Selected Commands Directly)",
            }),
            hasAnyAutomatable
              ? el("div", { className: "row-actions" }, [
                  selectAllBtn,
                  clearSelBtn,
                  execSelectedBtn,
                ])
              : null,
          ]),
          ...phaseCards,
        ])
      );
    }

    // Common Pitfalls & Watch-Outs tucked cleanly into Tab 3 (Plan Details)
    if (Array.isArray(rb.common_pitfalls) && rb.common_pitfalls.length) {
      paneDetails.append(
        el("div", { className: "callout callout-err" }, [
          el("strong", { text: "Common Pitfalls & Watch-Outs" }),
          el(
            "ul",
            { className: "checklist" },
            rb.common_pitfalls.map((pit) => el("li", { text: pit }))
          ),
        ])
      );
    }

    box.append(paneExec, paneRunbook, paneDetails);
    activateWsTab(mode === "manual" ? "runbook" : "execution");
  }

  function buildRestoreGuardrailWidget({ gcpProject, sid, planHash }) {
    const pol = state.aiHub.governancePolicy || {};
    const approvals = state.aiHub.approvals || [];
    const sidOwnerRec = (state.aiHub.sidOwners || []).find(
      (o) => String(o.sid || "").toUpperCase() === sid
    );
    const matchingApproved = approvals.find(
      (a) =>
        String(a.status || "").toLowerCase() === "approved" &&
        !a.consumed &&
        String(a.target_sid || "").toUpperCase() === sid &&
        (!a.plan_hash || a.plan_hash === planHash)
    );

    const approvalInp = el("input", {
      type: "text",
      value: matchingApproved ? matchingApproved.approval_id : "",
      placeholder: "Auto-filled once approved (or leave blank to email Owners)",
      spellcheck: false,
    });
    const ticketInp = el("input", {
      type: "text",
      value: matchingApproved ? matchingApproved.change_ticket || "" : "",
      placeholder: "e.g. CHG0012345 (if ITSM ticket required)",
      spellcheck: false,
    });
    const overrideCheck = el("input", { type: "checkbox" });
    const overrideReasonInp = el("input", {
      type: "text",
      placeholder: "Break-glass reason (>= 8 chars)",
      spellcheck: false,
    });

    const ownersBanner = sidOwnerRec
      ? el("div", { className: "callout callout-info" }, [
          el("strong", { text: `SID ${sid} Restore Owner(s): ` }),
          el("span", {
            className: "mono",
            text: sidOwnerRec.subowner_email
              ? `${sidOwnerRec.owner_email}, ${sidOwnerRec.subowner_email}`
              : sidOwnerRec.owner_email,
          }),
          el("span", {
            text: matchingApproved
              ? ` · Approved (${matchingApproved.approval_id}) — Ready to execute!`
              : " · Clicking Execute emails them for approval; restore steps only run once approved.",
          }),
        ])
      : el("div", { className: "callout callout-warn" }, [
          el("strong", { text: `No Restore Owner configured for SID ${sid}: ` }),
          el("span", {
            text: "Add Primary Owner email under AI & Governance -> 2. Backup Guardrails & Approvals so approval emails can be sent.",
          }),
        ]);

    if (!state.aiHub.sidOwners) {
      loadSidOwners({ forceSync: false });
    }

    const children = [
      ownersBanner,
      el("div", { className: "form-grid" }, [
        el("label", { className: "field" }, [
          el("span", { text: "Approved Restore ID (Leave blank to send Owner Approval Email)" }),
          approvalInp,
        ]),
        el("label", { className: "field" }, [
          el("span", { text: "ITSM Change Ticket (Optional / Policy)" }),
          ticketInp,
        ]),
      ]),
    ];

    if (pol.change_freeze_active) {
      children.push(
        el("div", {
          className: "callout callout-err",
          text: `Change-Freeze Window is ACTIVE${pol.change_freeze_reason ? ` (${pol.change_freeze_reason})` : ""}. Provide a break-glass override below or uncheck Change-Freeze.`,
        }),
        el("label", { className: "check-line" }, [
          overrideCheck,
          el("span", { text: "Break-glass Change-Freeze Override (audited)" }),
        ]),
        overrideReasonInp
      );
    }

    return {
      node: el("div", { className: "stack-list" }, children),
      getValues: () => ({
        approval_id: approvalInp.value.trim(),
        change_ticket: ticketInp.value.trim().toUpperCase(),
        mfa_code: "",
        mfa_challenge_id: "",
        emergency_override: Boolean(overrideCheck.checked),
        emergency_reason: overrideReasonInp.value.trim(),
      }),
    };
  }

  function openAutomatedRestoreModal(planRes) {
    const r = planRes.restore_request || {};
    const rb = planRes.backint_restore_runbook || {};
    const sid = String(r.target_sid || "").toUpperCase();
    const tenant = String(rb.target_tenant_db || sid);
    const isHa = rb.deployment_mode === "ha_hsr_pacemaker";
    const planHash = planRes.restore_plan_hash || rb.restore_plan_hash || "";
    const guardWidget = buildRestoreGuardrailWidget({
      gcpProject: r.target_gcp_project || getActiveAiHubProject(),
      sid,
      planHash,
      summary: `Automated restore ${sid}/${tenant} (${rb.recovery_method_label || r.db_operation_mode})`,
    });

    openConfirmModal({
      title: `DESTRUCTIVE CONFIRMATION — Automated Backint Restore (${sid}/${tenant})`,
      confirmLabel: "Verify MFA & Execute Restore",
      danger: true,
      paragraphs: [
        `Target: ${sid} / ${tenant} on ${r.target_vm_hostname}${isHa && rb.secondary_node ? " (Secondary: " + rb.secondary_node + ")" : ""} · Plan Hash: ${planHash}`,
        `Method: ${rb.recovery_method_label || r.db_operation_mode} · Scope: ${rb.restore_target_type === "full_system" ? "Full System (SYSTEMDB + Tenant)" : "Tenant DB Only"}`,
        isHa
          ? "HSR + Pacemaker HA Automation will: (1) Run Pre-Flight checks & enable Pacemaker maintenance mode, (2) Stop & unregister Secondary, (3) Restore on Primary + take post-restore full backups, (4) Re-register & start Secondary, (5) Verify HSR ACTIVE & exit maintenance mode."
          : "Standalone Automation will: (1) Run Pre-Flight Backint & privilege checks, (2) Stop & recover target database via Backint, (3) Verify HANA process health.",
        guardWidget.node,
      ],
      checks: [
        {
          key: "apps_stopped_confirmed",
          label:
            "I confirm all SAP ABAP/Java Application Servers are stopped and scheduled HANA backups are paused.",
          required: true,
          defaultChecked: false,
        },
        {
          key: "user_confirmed",
          label: `I explicitly authorize stopping and overwriting SAP HANA database ${sid}/${tenant} with the selected Backint recovery point.`,
          required: true,
          defaultChecked: false,
        },
      ],
      typedConfirm: {
        key: "confirm_target_sid",
        label: `Type target SAP SID "${sid}" to authorize automated recovery:`,
        expected: sid,
        placeholder: `Type ${sid}`,
      },
      onConfirm: async (vals) => {
        await executeRestoreAction(
          planRes,
          "automated",
          { ...vals, ...guardWidget.getValues() },
          false
        );
      },
    });
  }

  function openExecuteStepsModal(planRes, selectedPhases) {
    const r = planRes.restore_request || {};
    const rb = planRes.backint_restore_runbook || {};
    const sid = String(r.target_sid || "").toUpperCase();
    const tenant = String(rb.target_tenant_db || sid);
    const planHash = planRes.restore_plan_hash || rb.restore_plan_hash || "";
    const stepIds = selectedPhases.map((p) => p.id);
    const hasDestructive = selectedPhases.some(
      (p) => p.risk_level === "destructive"
    );
    const allReadOnly = selectedPhases.every(
      (p) => p.risk_level === "read_only"
    );

    const stepSummaryList = el(
      "ul",
      { className: "checklist" },
      selectedPhases.map((p) =>
        el("li", {
          text: `${p.title} -> ${p.target_vm_hostname || r.target_vm_hostname || "target"} (${p.action})`,
        })
      )
    );

    const checks = [];
    if (hasDestructive) {
      checks.push({
        key: "apps_stopped_confirmed",
        label:
          "I confirm all SAP ABAP/Java Application Servers are stopped and scheduled HANA backups are paused.",
        required: true,
        defaultChecked: false,
      });
    }
    checks.push({
      key: "user_confirmed",
      label: allReadOnly
        ? `Run the selected read-only validation command(s) via Zero-SSH Pub/Sub for ${sid}/${tenant}.`
        : `I explicitly authorize executing the selected ${selectedPhases.length} command step(s) automatically via Zero-SSH on ${sid}/${tenant}.`,
      required: true,
      defaultChecked: allReadOnly,
    });

    const guardWidget = hasDestructive
      ? buildRestoreGuardrailWidget({
          gcpProject: r.target_gcp_project || getActiveAiHubProject(),
          sid,
          planHash,
          summary: `Manual restore step(s) on ${sid}/${tenant}: ${stepIds.join(", ")}`,
        })
      : null;

    openConfirmModal({
      title: hasDestructive
        ? `DESTRUCTIVE CONFIRMATION — Execute Selected Restore Step(s) (${sid}/${tenant})`
        : `Confirm Automated Step Execution (${sid}/${tenant})`,
      confirmLabel:
        selectedPhases.length === 1
          ? "Execute Command Now"
          : `Execute ${selectedPhases.length} Selected Steps`,
      danger: hasDestructive,
      paragraphs: [
        `Target: ${sid} / ${tenant} · Plan Hash: ${planHash} · Audited under your logged-in identity in Cloud Logging.`,
        stepSummaryList,
        ...(guardWidget ? [guardWidget.node] : []),
      ],
      checks,
      typedConfirm: hasDestructive
        ? {
            key: "confirm_target_sid",
            label: `Type target SAP SID "${sid}" to authorize database recovery execution:`,
            expected: sid,
            placeholder: `Type ${sid}`,
          }
        : null,
      onConfirm: async (vals) => {
        const merged = guardWidget ? { ...vals, ...guardWidget.getValues() } : vals;
        await executeSelectedRestoreSteps(planRes, stepIds, merged, false);
      },
    });
  }

  async function executeSelectedRestoreSteps(planRes, stepIds, confirmVals, dryRun) {
    const rb = planRes.backint_restore_runbook || {};
    const planHash = planRes.restore_plan_hash || rb.restore_plan_hash || "";
    const liveBox = $("restore-live-progress");
    hideToast();

    try {
      const res = await apiRequest("/api/restore/execute-steps", {
        method: "POST",
        body: {
          restore_plan_hash: planHash,
          step_ids: stepIds,
          user_confirmed: Boolean(confirmVals && confirmVals.user_confirmed),
          apps_stopped_confirmed: Boolean(
            confirmVals && confirmVals.apps_stopped_confirmed
          ),
          confirm_target_sid: String(
            (confirmVals && confirmVals.confirm_target_sid) || ""
          ).trim(),
          dry_run: Boolean(dryRun),
          approval_id: String((confirmVals && confirmVals.approval_id) || "").trim(),
          change_ticket: String((confirmVals && confirmVals.change_ticket) || "").trim(),
          mfa_code: String((confirmVals && confirmVals.mfa_code) || "").trim(),
          mfa_challenge_id: String(
            (confirmVals && confirmVals.mfa_challenge_id) || ""
          ).trim(),
          emergency_override: Boolean(confirmVals && confirmVals.emergency_override),
          emergency_reason: String(
            (confirmVals && confirmVals.emergency_reason) || ""
          ).trim(),
        },
      });

      if (res.status !== "dispatched_automated_restore") {
        showToast(res.error || "Selected step execution blocked or failed.", "err");
        if (liveBox) {
          liveBox.replaceChildren();
          liveBox.classList.remove("hidden");
          liveBox.append(
            el("div", {
              className: "callout callout-err",
              text: res.error || "Selected step execution was blocked.",
            })
          );
        }
        return;
      }

      showToast(
        `Dispatched ${stepIds.length} selected command step(s) (Job: ${res.restore_job_id}). Streaming live logs...`,
        "ok"
      );
      pollLiveRestoreJob(res);
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  let _restoreExecuteInFlight = false;

  async function executeRestoreAction(planRes, mode, confirmVals, dryRun, triggerBtn) {
    if (_restoreExecuteInFlight) {
      return;
    }
    _restoreExecuteInFlight = true;
    const rb = planRes.backint_restore_runbook || {};
    const planHash = planRes.restore_plan_hash || rb.restore_plan_hash || "";
    const liveBox = $("restore-live-progress");
    const activeBtn = triggerBtn || $("btn-execute-automated-restore");
    if (activeBtn) {
      setBusy(activeBtn, true, "Verifying Approval & Starting...");
    }
    hideToast();

    try {
      const res = await apiRequest("/api/restore/execute", {
        method: "POST",
        body: {
          restore_plan_hash: planHash,
          execution_mode: mode,
          user_confirmed: Boolean(confirmVals && confirmVals.user_confirmed),
          apps_stopped_confirmed: Boolean(
            confirmVals && confirmVals.apps_stopped_confirmed
          ),
          confirm_target_sid: String(
            (confirmVals && confirmVals.confirm_target_sid) || ""
          ).trim(),
          dry_run: Boolean(dryRun),
          pre_hook_ids: state.restoreSelectedPreHooks || [],
          post_hook_ids: state.restoreSelectedPostHooks || [],
          approval_id: String((confirmVals && confirmVals.approval_id) || "").trim(),
          change_ticket: String((confirmVals && confirmVals.change_ticket) || "").trim(),
          mfa_code: String((confirmVals && confirmVals.mfa_code) || "").trim(),
          mfa_challenge_id: String(
            (confirmVals && confirmVals.mfa_challenge_id) || ""
          ).trim(),
          emergency_override: Boolean(confirmVals && confirmVals.emergency_override),
          emergency_reason: String(
            (confirmVals && confirmVals.emergency_reason) || ""
          ).trim(),
        },
      });

      if (res.status === "manual_runbook_ready") {
        showToast(res.message || "Manual recovery mode confirmed (zero automated mutations).", "ok");
        return;
      }
      if (res.status === "awaiting_owner_approval") {
        const aprId = String(res.approval_id || "");
        const notified = Array.isArray(res.notified_emails) ? res.notified_emails : [];
        pollMyPendingApprovals();
        showToast(
          `Restore paused awaiting Owner/Sub-Owner Approval (${aprId}). Notification sent to ${notified.join(", ")}.`,
          "warn"
        );
        if (liveBox) {
          if (_restoreApprovalWatchTimer) {
            window.clearInterval(_restoreApprovalWatchTimer);
            _restoreApprovalWatchTimer = null;
          }
          liveBox.replaceChildren();
          liveBox.classList.remove("hidden");
          const openQueueBtn = el("button", {
            type: "button",
            className: "btn btn-secondary btn-sm",
            text: "Open Approval Queue",
          });
          openQueueBtn.addEventListener("click", () => {
            switchTab("aihub");
            setAiHubSubtab("governance");
            loadEnterpriseGovernance({ forceSync: true });
          });
          const proceedBtn = el("button", {
            type: "button",
            className: "btn btn-primary btn-sm",
            text: "Check Approval & Proceed",
          });
          proceedBtn.addEventListener("click", async () => {
            if (_restoreApprovalWatchTimer) {
              window.clearInterval(_restoreApprovalWatchTimer);
              _restoreApprovalWatchTimer = null;
            }
            await executeRestoreAction(
              planRes,
              mode,
              { ...(confirmVals || {}), approval_id: aprId },
              dryRun,
              proceedBtn
            );
          });
          const calloutBox = el("div", { className: "callout callout-warn stack-list" }, [
            el("strong", {
              text: `Awaiting Owner / Sub-Owner Approval — ${aprId}`,
            }),
            el("span", {
              text:
                res.error ||
                `Approval notification sent via Dashboard & Email to ${notified.join(", ")}. Any one Owner or Sub-Owner approval unlocks restore.`,
            }),
            el("div", { className: "row-actions" }, [openQueueBtn, proceedBtn]),
          ]);
          liveBox.append(calloutBox);

          // Live auto-watch every 4s so approval from Dashboard banner OR Email link flips this green automatically!
          if (aprId) {
            const watchProj =
              (planRes && planRes.target_gcp_project) ||
              ($("st-project") && $("st-project").value.trim()) ||
              "";
            _restoreApprovalWatchTimer = window.setInterval(async () => {
              if (!state.authenticated || document.hidden) {
                return;
              }
              try {
                const stRes = await apiRequest(
                  `/api/enterprise/approvals/${encodeURIComponent(aprId)}/status?gcp_project_id=${encodeURIComponent(watchProj)}`,
                  { method: "GET" }
                );
                const aprStatus = String(stRes.approval_status || "").toLowerCase();
                if (aprStatus === "approved") {
                  window.clearInterval(_restoreApprovalWatchTimer);
                  _restoreApprovalWatchTimer = null;
                  calloutBox.className = "callout callout-ok stack-list";
                  const strongEl = calloutBox.querySelector("strong");
                  const spanEl = calloutBox.querySelector("span");
                  if (strongEl) {
                    strongEl.textContent = `Approved (${aprId}) by ${stRes.approver || "Owner"} — Ready to Execute`;
                  }
                  if (spanEl) {
                    spanEl.textContent =
                      "Owner / Sub-Owner approval confirmed! Click 'Proceed & Execute Restore' below to start the recovery steps.";
                  }
                  proceedBtn.textContent = "Proceed & Execute Restore";
                  showToast(`Approval ${aprId} approved by ${stRes.approver || "Owner"}!`, "ok");
                } else if (aprStatus === "rejected") {
                  window.clearInterval(_restoreApprovalWatchTimer);
                  _restoreApprovalWatchTimer = null;
                  calloutBox.className = "callout callout-err stack-list";
                  const strongEl = calloutBox.querySelector("strong");
                  const spanEl = calloutBox.querySelector("span");
                  if (strongEl) {
                    strongEl.textContent = `Approval Rejected (${aprId})`;
                  }
                  if (spanEl) {
                    spanEl.textContent = `Rejected by ${stRes.approver || "Owner"}. Restore execution is blocked.`;
                  }
                  showToast(`Restore approval ${aprId} was rejected.`, "err");
                }
              } catch (_e) {
                // Keep polling silently
              }
            }, 4000);
          }
        }
        return;
      }
      if (res.status === "dry_run_preview") {
        if (liveBox) {
          liveBox.replaceChildren();
          liveBox.classList.remove("hidden");
          liveBox.append(
            el("div", {
              className: "callout callout-info",
              text: res.message || "Automated restore dry-run preview generated.",
            })
          );
          liveBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }
        showToast("Dry-run preview validated — zero live changes dispatched.", "ok");
        return;
      }
      if (res.status !== "dispatched_automated_restore") {
        showToast(res.error || "Restore execution blocked or failed.", "err");
        if (liveBox) {
          liveBox.replaceChildren();
          liveBox.classList.remove("hidden");
          liveBox.append(
            el("div", {
              className: "callout callout-err",
              text: res.error || "Restore execution was blocked.",
            })
          );
        }
        return;
      }

      showToast(
        `Automated Backint restore started (Job: ${res.restore_job_id}). Streaming live progress...`,
        "ok"
      );
      pollLiveRestoreJob(res);
    } catch (err) {
      showToast(err.message, "err");
    } finally {
      _restoreExecuteInFlight = false;
      if (activeBtn) {
        setBusy(activeBtn, false);
      }
    }
  }

  function pollLiveRestoreJob(dispatchRes) {
    const liveBox = $("restore-live-progress");
    if (!liveBox) {
      return;
    }
    setRestoreViewMode("workspace");
    // Hide the static 5-stage preview while live progress is streaming so stages are never duplicated!
    const staticPipe = $("res-ws-static-pipeline");
    if (staticPipe) {
      staticPipe.classList.add("hidden");
    }
    const autoBtn = $("btn-execute-automated-restore");
    if (autoBtn) {
      autoBtn.disabled = true;
    }
    const token = ++state.activeRestorePollToken;
    const proj = dispatchRes.gcp_project_id || $("res-tgt-project").value.trim();
    const rjid = dispatchRes.restore_job_id || "";
    const sid = dispatchRes.target_sid || "";
    const tenant = dispatchRes.target_tenant_db || sid;
    const planSnapshot = state.lastRestorePlan || {};
    const snapReq = planSnapshot.restore_request || {};
    const snapRb = planSnapshot.backint_restore_runbook || {};
    const startedMs = Date.now();

    liveBox.replaceChildren();
    liveBox.classList.remove("hidden");

    const stateBadge = statusBadge("RUNNING", "info");
    const pctLabel = el("span", { className: "mono cell-sub", text: "5% · 0s elapsed" });
    const progressEl = el("progress", {
      className: "log-progress",
      max: "100",
      value: "5",
    });
    const summaryBanner = el("div", {
      className: "callout callout-info",
      text: dispatchRes.message || `Automated restore ${rjid} dispatched...`,
    });
    const hsrNoteBanner = el("div", {
      className: "callout callout-info hidden",
    });
    const stagesWrap = el("div", { className: "stack-list" });
    const workerPre = el("pre", {
      className: "code-block rca-log-block",
      text: "Waiting for Zero-SSH VM worker telemetry from sap_restore_jobs...",
    });
    const hanaPre = el("pre", {
      className: "code-block rca-log-block",
      text: "Streaming HANA backup.log / backint.log entries once recovery starts...",
    });

    liveBox.append(
      el("div", { className: "info-row-top" }, [
        el("strong", {
          text: `Live Automated Backint Restore — ${sid} / ${tenant} (${rjid})`,
        }),
        el("div", { className: "row-actions" }, [pctLabel, stateBadge]),
      ]),
      progressEl,
      summaryBanner,
      hsrNoteBanner,
      stagesWrap,
      el("details", { className: "rca-log-details", open: true }, [
        el("summary", { text: "VM Worker Execution Log (sap_restore_jobs)" }),
        workerPre,
      ]),
      el("details", { className: "rca-log-details", open: true }, [
        el("summary", { text: "Live HANA backup.log / backint.log Stream" }),
        hanaPre,
      ])
    );
    liveBox.scrollIntoView({ behavior: "smooth", block: "nearest" });

    const renderStages = (stages) => {
      stagesWrap.replaceChildren();
      (stages || []).forEach((st) => {
        const stState = String(st.state || "pending").toLowerCase();
        const tone =
          stState === "succeeded"
            ? "ok"
            : stState === "failed"
            ? "err"
            : stState === "running" || stState === "dispatched"
            ? "info"
            : "neutral";
        stagesWrap.append(
          el("div", { className: "info-row-card" }, [
            el("div", { className: "info-row-top" }, [
              el("strong", { text: st.title || `Stage ${st.stage_index}` }),
              el("div", { className: "row-actions" }, [
                statusBadge(st.target_vm_hostname || "node", "neutral"),
                statusBadge(stState.toUpperCase(), tone),
              ]),
            ]),
            el("div", {
              className: "cell-sub",
              text: `${st.current_step || ""}${st.message ? " — " + st.message : ""}`,
            }),
          ])
        );
      });
    };

    renderStages(
      (dispatchRes.stages || []).map((s, i) => ({
        ...s,
        state: i === 0 ? "dispatched" : "pending",
        current_step:
          i === 0
            ? `Dispatched to ${s.target_vm_hostname} via Private Pub/Sub`
            : "Waiting for previous stage",
      }))
    );

    const pollOnce = async () => {
      if (token !== state.activeRestorePollToken) {
        return;
      }
      const elapsedS = Math.max(0, Math.round((Date.now() - startedMs) / 1000));
      try {
        const stRes = await apiRequest("/api/restore/jobs", {
          method: "POST",
          body: {
            gcp_project_id: proj,
            restore_job_id: rjid,
            sid,
            auto_advance: true,
            include_live_logs: true,
          },
        });
        if (token !== state.activeRestorePollToken) {
          return;
        }
        if (stRes.status === "ok") {
          const ov = String(stRes.overall_state || "running").toLowerCase();
          const pct = Number(stRes.progress_pct || 5);
          progressEl.value = String(pct);
          pctLabel.textContent = `${pct}% · Stage ${stRes.stages_completed || 0}/${stRes.stage_total || 1} · ${elapsedS}s elapsed`;
          const hsrCap = stRes.captured_hsr_config || {};
          if (
            hsrCap.secondary_site_name ||
            hsrCap.replication_mode ||
            hsrCap.primary_site_name
          ) {
            const parts = [];
            if (hsrCap.primary_site_name) {
              parts.push(`Primary Site: ${hsrCap.primary_site_name}`);
            }
            if (hsrCap.secondary_site_name) {
              parts.push(`Secondary Site: ${hsrCap.secondary_site_name}`);
            }
            if (hsrCap.replication_mode) {
              parts.push(`Replication Mode: ${hsrCap.replication_mode}`);
            }
            if (hsrCap.operation_mode) {
              parts.push(`Operation Mode: ${hsrCap.operation_mode}`);
            }
            hsrNoteBanner.textContent = `Pre-Unregister HSR Note Recorded — ${parts.join(" · ")}`;
            hsrNoteBanner.classList.remove("hidden");
          }
          renderStages(stRes.stages || []);

          const workerLines = stRes.worker_log_lines || [];
          if (workerLines.length) {
            workerPre.textContent = workerLines.join("\n");
            workerPre.scrollTop = workerPre.scrollHeight;
          }
          const ll = stRes.live_logs || {};
          const combinedHana = [
            ...(ll.backup_log_lines || []),
            ...(ll.backint_log_lines || []).map((l) => `[backint] ${l}`),
          ];
          if (combinedHana.length) {
            hanaPre.textContent = combinedHana.join("\n");
            hanaPre.scrollTop = hanaPre.scrollHeight;
          }

          if (ov === "succeeded") {
            const doneMsg = `Automated Backint restore completed cleanly for ${sid}/${tenant} in ${elapsedS}s! Verify VIP/ILB health, re-enable scheduled backups, and start SAP Application Servers.`;
            stateBadge.textContent = "SUCCEEDED";
            stateBadge.className = "badge badge-ok";
            summaryBanner.className = "callout callout-ok";
            summaryBanner.textContent = doneMsg;
            if (!state.statusInFlight) {
              refreshBackupStatus({ silent: true });
            }
            await archiveCompletedRestoreScreen({
              gcp_project_id: proj,
              restore_job_id: rjid,
              sid,
              target_tenant_db: tenant,
              overall_state: "succeeded",
              restore_plan_hash:
                dispatchRes.restore_plan_hash ||
                planSnapshot.restore_plan_hash ||
                "",
              deployment_mode:
                stRes.deployment_mode ||
                dispatchRes.deployment_mode ||
                snapRb.deployment_mode ||
                "",
              execution_mode: dispatchRes.execution_mode || state.restoreExecutionMode,
              recovery_method: snapRb.recovery_method || "",
              recovery_method_label: snapRb.recovery_method_label || "",
              primary_node: snapRb.primary_node || snapReq.target_vm_hostname || "",
              secondary_node: snapRb.secondary_node || "",
              os_distro: snapRb.os_distro || "",
              instance_number: snapRb.instance_number || "",
              elapsed_seconds: elapsedS,
              progress_pct: 100,
              stages_completed: Number(
                stRes.stages_completed || (stRes.stages || []).length || 1
              ),
              stage_total: Number(
                stRes.stage_total || (stRes.stages || []).length || 1
              ),
              summary_banner: doneMsg,
              stages: stRes.stages || [],
              worker_log_lines: workerLines,
              hana_log_lines: combinedHana,
              plan_summary: {
                source_sid: snapReq.source_sid || sid,
                target_sid: snapReq.target_sid || sid,
                restore_target_type: snapRb.restore_target_type || "",
                recovery_method_label: snapRb.recovery_method_label || "",
                selected_step_ids: dispatchRes.selected_step_ids || [],
              },
            });
            return;
          }
          if (ov === "failed") {
            const failedStage = (stRes.stages || []).find(
              (s) => String(s.state || "").toLowerCase() === "failed"
            );
            const failMsg = `Automated restore halted on ${failedStage ? failedStage.title : "stage"}: ${(failedStage && failedStage.message) || "Inspect VM Worker Log below."}`;
            stateBadge.textContent = "FAILED";
            stateBadge.className = "badge badge-err";
            summaryBanner.className = "callout callout-err";
            summaryBanner.textContent = failMsg;
            await archiveCompletedRestoreScreen({
              gcp_project_id: proj,
              restore_job_id: rjid,
              sid,
              target_tenant_db: tenant,
              overall_state: "failed",
              restore_plan_hash:
                dispatchRes.restore_plan_hash ||
                planSnapshot.restore_plan_hash ||
                "",
              deployment_mode:
                stRes.deployment_mode ||
                dispatchRes.deployment_mode ||
                snapRb.deployment_mode ||
                "",
              execution_mode: dispatchRes.execution_mode || state.restoreExecutionMode,
              recovery_method: snapRb.recovery_method || "",
              recovery_method_label: snapRb.recovery_method_label || "",
              primary_node: snapRb.primary_node || snapReq.target_vm_hostname || "",
              secondary_node: snapRb.secondary_node || "",
              os_distro: snapRb.os_distro || "",
              instance_number: snapRb.instance_number || "",
              elapsed_seconds: elapsedS,
              progress_pct: pct,
              stages_completed: Number(stRes.stages_completed || 0),
              stage_total: Number(
                stRes.stage_total || (stRes.stages || []).length || 1
              ),
              summary_banner: failMsg,
              stages: stRes.stages || [],
              worker_log_lines: workerLines,
              hana_log_lines: combinedHana,
              plan_summary: {
                source_sid: snapReq.source_sid || sid,
                target_sid: snapReq.target_sid || sid,
                restore_target_type: snapRb.restore_target_type || "",
                recovery_method_label: snapRb.recovery_method_label || "",
                selected_step_ids: dispatchRes.selected_step_ids || [],
              },
            });
            return;
          }
        }
      } catch (_err) {
        // Keep polling on transient network blip
      }
      if (elapsedS < 2700 && token === state.activeRestorePollToken) {
        window.setTimeout(pollOnce, 3000);
      }
    };

    window.setTimeout(pollOnce, 2500);
  }

  /* ------------------------------------------------------------------ */
  /* Tab 3 Focused View Switcher & Complete-Screen Recovery Archival    */
  /* ------------------------------------------------------------------ */

  function setRestoreViewMode(viewMode) {
    state.restoreViewMode = viewMode;
    const setupCard = $("restore-setup-card");
    const wsCard = $("restore-workspace-card");
    const archDetailCard = $("restore-archive-detail-card");
    const archListCard = $("restore-archives-card");

    if (setupCard) {
      setupCard.classList.toggle("hidden", viewMode !== "setup");
    }
    if (wsCard) {
      wsCard.classList.toggle("hidden", viewMode !== "workspace");
    }
    if (archDetailCard) {
      archDetailCard.classList.toggle("hidden", viewMode !== "archived_detail");
    }
    if (archListCard) {
      // During focused Plan & Step-by-Step Recovery, ONLY the plan & recovery steps are visible
      archListCard.classList.toggle("hidden", viewMode === "workspace");
    }
  }

  function resetRestoreToSetup(opts) {
    const keepBanner = Boolean(opts && opts.keepBanner);
    state.activeRestorePollToken += 1;
    state.lastRestorePlan = null;
    state.activeArchiveRecord = null;
    const liveBox = $("restore-live-progress");
    const resBox = $("restore-result-box");
    const bannerEl = $("restore-last-archived-banner");
    if (liveBox) {
      liveBox.replaceChildren();
      liveBox.classList.add("hidden");
    }
    if (resBox) {
      resBox.replaceChildren();
      resBox.classList.add("hidden");
    }
    if (bannerEl && !keepBanner) {
      bannerEl.replaceChildren();
      bannerEl.classList.add("hidden");
    }
    setRestoreViewMode("setup");
    const targetStep = opts && opts.step ? opts.step : 1;
    setRestoreWizardStep(targetStep, { validateBeforeAdvance: false });
  }

  function renderLastArchivedNoticeOnSetup(arch) {
    const bannerEl = $("restore-last-archived-banner");
    if (!bannerEl || !arch) {
      return;
    }
    const isOk = String(arch.overall_state || "").toLowerCase() === "succeeded";
    bannerEl.className = isOk ? "callout callout-ok" : "callout callout-err";
    const viewBtn = el("button", {
      type: "button",
      className: "btn btn-secondary btn-sm",
      text: "View Archived Screen",
    });
    viewBtn.addEventListener("click", () => openRestoreArchiveDetail(arch));
    const rcaBtn = !isOk
      ? el("button", {
          type: "button",
          className: "btn btn-primary btn-sm",
          text: "Troubleshoot Failure in RCA",
        })
      : null;
    if (rcaBtn) {
      rcaBtn.addEventListener("click", () => openFailedRestoreInRca(arch));
    }
    const dismissBtn = el("button", {
      type: "button",
      className: "btn btn-ghost btn-sm",
      text: "Dismiss",
    });
    dismissBtn.addEventListener("click", () => {
      bannerEl.replaceChildren();
      bannerEl.classList.add("hidden");
    });

    bannerEl.replaceChildren(
      el("div", { className: "info-row-top" }, [
        el("div", null, [
          el("strong", {
            text: isOk
              ? `Previous recovery SUCCEEDED for ${arch.sid || ""}/${arch.target_tenant_db || arch.sid || ""} and has been archived.`
              : `Previous recovery FAILED for ${arch.sid || ""}/${arch.target_tenant_db || arch.sid || ""} and has been archived for RCA.`,
          }),
          el("div", {
            className: "cell-sub mono",
            text: `Archive: ${arch.archive_id || "—"} · Stage ${arch.stages_completed || 0}/${arch.stage_total || 1} · ${arch.elapsed_seconds || 0}s · Ready for a new recovery below.`,
          }),
        ]),
        el("div", { className: "row-actions" }, [rcaBtn, viewBtn, dismissBtn]),
      ])
    );
    bannerEl.classList.remove("hidden");
  }

  function escapeHtmlText(raw) {
    return String(raw || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function triggerFileDownload(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.setAttribute("href", url);
    a.setAttribute("download", filename);
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function downloadRestoreArchiveJson(arch) {
    const fname = `${arch.archive_id || arch.restore_job_id || "restore-archive"}.json`;
    triggerFileDownload(fname, JSON.stringify(arch, null, 2), "application/json");
  }

  function downloadRestoreArchiveHtml(arch) {
    const outcome = String(arch.overall_state || "unknown").toUpperCase();
    const stagesHtml = (arch.stages || [])
      .map(
        (st) =>
          `<div class="stage"><h3>${escapeHtmlText(st.title || `Stage ${st.stage_index}`)} — [${escapeHtmlText(String(st.state || "").toUpperCase())}] (${escapeHtmlText(st.target_vm_hostname || "")})</h3>` +
          `<p>${escapeHtmlText(st.current_step || "")}${st.message ? " — " + escapeHtmlText(st.message) : ""}</p></div>`
      )
      .join("\n");
    const workerLogs = escapeHtmlText((arch.worker_log_lines || []).join("\n"));
    const hanaLogs = escapeHtmlText((arch.hana_log_lines || []).join("\n"));
    const doc = [
      "<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8'>",
      `<title>SAP HANA Recovery Archive — ${escapeHtmlText(arch.archive_id || arch.restore_job_id)}</title>`,
      "<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:1000px;margin:24px auto;padding:0 16px;color:#0f172a;line-height:1.5}",
      ".hdr{border-bottom:2px solid #cbd5e1;padding-bottom:12px;margin-bottom:16px}",
      ".badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:700}",
      ".ok{background:#dcfce7;color:#166534}.err{background:#fee2e2;color:#991b1b}",
      ".banner{padding:12px 14px;border-radius:8px;margin:12px 0;border:1px solid #cbd5e1}",
      ".stage{border:1px solid #e2e8f0;border-radius:8px;padding:10px 14px;margin:8px 0;background:#f8fafc}",
      "pre{background:#0f172a;color:#e2e8f0;padding:12px;border-radius:8px;overflow:auto;font-size:12px;white-space:pre-wrap}</style></head><body>",
      `<div class="hdr"><h1>SAP HANA Recovery Archive — ${escapeHtmlText(arch.sid)} / ${escapeHtmlText(arch.target_tenant_db || arch.sid)} `,
      `<span class="badge ${outcome === "SUCCEEDED" ? "ok" : "err"}">ARCHIVED · ${escapeHtmlText(outcome)}</span></h1>`,
      `<p><strong>Archive ID:</strong> ${escapeHtmlText(arch.archive_id || "—")} · <strong>Job ID:</strong> ${escapeHtmlText(arch.restore_job_id || "—")} · <strong>Plan Hash:</strong> ${escapeHtmlText(arch.restore_plan_hash || "—")}</p>`,
      `<p><strong>Archived At:</strong> ${escapeHtmlText(arch.archived_at_utc || "—")} · <strong>Operator:</strong> ${escapeHtmlText(arch.archived_by || "—")} · <strong>Elapsed:</strong> ${escapeHtmlText(arch.elapsed_seconds)}s · <strong>Stages:</strong> ${escapeHtmlText(arch.stages_completed)}/${escapeHtmlText(arch.stage_total)}</p>`,
      `<p><strong>Primary:</strong> ${escapeHtmlText(arch.primary_node || "—")} · <strong>Secondary:</strong> ${escapeHtmlText(arch.secondary_node || "—")} · <strong>Mode:</strong> ${escapeHtmlText(arch.deployment_mode || "—")} (${escapeHtmlText(arch.os_distro || "")}) · <strong>Method:</strong> ${escapeHtmlText(arch.recovery_method_label || arch.recovery_method || "—")}</p></div>`,
      `<div class="banner ${outcome === "SUCCEEDED" ? "ok" : "err"}">${escapeHtmlText(arch.summary_banner || "")}</div>`,
      `<h2>Step-by-Step Recovery Stages (${escapeHtmlText(arch.stages_completed)}/${escapeHtmlText(arch.stage_total)})</h2>`,
      stagesHtml,
      "<h2>VM Worker Execution Log (sap_restore_jobs)</h2>",
      `<pre>${workerLogs || "(no worker log lines)"}</pre>`,
      "<h2>HANA backup.log / backint.log</h2>",
      `<pre>${hanaLogs || "(no HANA log lines)"}</pre>`,
      "</body></html>",
    ].join("\n");
    const fname = `${arch.archive_id || arch.restore_job_id || "restore-archive"}.html`;
    triggerFileDownload(fname, doc, "text/html;charset=utf-8");
  }

  async function archiveCompletedRestoreScreen(payload) {
    let savedRecord = {
      ...payload,
      archive_id: `arch-local-${Date.now()}`,
      archived_at_utc: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
      archived_by: "console-operator",
    };
    try {
      const res = await apiRequest("/api/restore/archives", {
        method: "POST",
        body: payload,
      });
      if (res && res.archive) {
        savedRecord = res.archive;
      }
    } catch (_err) {
      // Keep local snapshot rendered even if transient archive API blip occurs
    }

    // Clear active recovery screen, archive it cleanly, and return to the default New Recovery screen
    resetRestoreToSetup({ keepBanner: true });
    renderLastArchivedNoticeOnSetup(savedRecord);
    loadRestoreArchives({ silent: true });

    const setupCard = $("restore-setup-card");
    if (setupCard) {
      setupCard.scrollIntoView({ behavior: "smooth", block: "start" });
    }

    const isOk = String(savedRecord.overall_state || "").toLowerCase() === "succeeded";
    showToast(
      isOk
        ? `Recovery succeeded for ${savedRecord.sid}/${savedRecord.target_tenant_db} and archived (${savedRecord.archive_id}). Returned to New Recovery screen.`
        : `Recovery failed for ${savedRecord.sid}/${savedRecord.target_tenant_db} and archived (${savedRecord.archive_id}). Returned to New Recovery screen.`,
      isOk ? "ok" : "err"
    );
  }

  function openRestoreArchiveDetail(arch) {
    state.activeArchiveRecord = arch;
    const card = $("restore-archive-detail-card");
    const body = $("restore-archive-detail-body");
    if (!card || !body) {
      return;
    }
    const ov = String(arch.overall_state || "unknown").toLowerCase();
    const isOk = ov === "succeeded";
    card.classList.toggle("is-succeeded", isOk);
    card.classList.toggle("is-failed", !isOk);
    body.replaceChildren();

    const dlHtmlBtn = el("button", {
      type: "button",
      className: "btn btn-secondary btn-sm",
      text: "Download HTML Archive",
    });
    dlHtmlBtn.addEventListener("click", () => downloadRestoreArchiveHtml(arch));

    const dlJsonBtn = el("button", {
      type: "button",
      className: "btn btn-ghost btn-sm",
      text: "Download JSON",
    });
    dlJsonBtn.addEventListener("click", () => downloadRestoreArchiveJson(arch));

    const rcaDetailBtn = !isOk
      ? el("button", {
          type: "button",
          id: "btn-archive-troubleshoot-rca",
          className: "btn btn-primary btn-sm",
          text: "Troubleshoot Failure in RCA",
        })
      : null;
    if (rcaDetailBtn) {
      rcaDetailBtn.addEventListener("click", () => openFailedRestoreInRca(arch));
    }

    const newBtn = el("button", {
      type: "button",
      id: "btn-archive-start-new",
      className: isOk ? "btn btn-primary btn-sm" : "btn btn-secondary btn-sm",
      text: "Start New Recovery",
    });
    newBtn.addEventListener("click", () => resetRestoreToSetup());

    const stageNodes = (arch.stages || []).map((st) => {
      const stState = String(st.state || "unknown").toLowerCase();
      const tone =
        stState === "succeeded" ? "ok" : stState === "failed" ? "err" : "neutral";
      return el("div", { className: "info-row-card" }, [
        el("div", { className: "info-row-top" }, [
          el("strong", { text: st.title || `Stage ${st.stage_index}` }),
          el("div", { className: "row-actions" }, [
            statusBadge(st.target_vm_hostname || "node", "neutral"),
            statusBadge(stState.toUpperCase(), tone),
          ]),
        ]),
        el("div", {
          className: "cell-sub",
          text: `${st.current_step || ""}${st.message ? " — " + st.message : ""}`,
        }),
      ]);
    });

    body.append(
      ...[
        el("div", { className: "info-row-top" }, [
          el("div", null, [
            el("h2", {
              className: "card-title",
              text: `Archived Recovery Screen — ${arch.sid || ""} / ${arch.target_tenant_db || arch.sid || ""}`,
            }),
            el("p", {
              className: "muted-text mono",
              text: `Archive ID: ${arch.archive_id || "—"} · Job: ${arch.restore_job_id || "—"} · Archived: ${arch.archived_at_utc || "—"} · By: ${arch.archived_by || "—"}`,
            }),
          ]),
          el("div", { className: "row-actions" }, [
            statusBadge(
              isOk ? "ARCHIVED · SUCCEEDED" : "ARCHIVED · FAILED",
              isOk ? "ok" : "err"
            ),
            rcaDetailBtn,
            dlHtmlBtn,
            dlJsonBtn,
            newBtn,
          ]),
        ]),
        el("div", { className: "kv-grid" }, [
          el("div", { className: "kv-item" }, [
            el("span", { className: "kv-key", text: "Outcome & Elapsed" }),
            el("span", {
              className: "kv-val mono",
              text: `${ov.toUpperCase()} · ${arch.progress_pct || 0}% · Stage ${arch.stages_completed || 0}/${arch.stage_total || 1} · ${arch.elapsed_seconds || 0}s`,
            }),
          ]),
          el("div", { className: "kv-item" }, [
            el("span", { className: "kv-key", text: "Nodes & Topology" }),
            el("span", {
              className: "kv-val mono",
              text: `${arch.primary_node || "—"}${arch.secondary_node ? " / " + arch.secondary_node : ""} · ${arch.deployment_mode || "—"}`,
            }),
          ]),
          el("div", { className: "kv-item" }, [
            el("span", { className: "kv-key", text: "Recovery Method & Plan Hash" }),
            el("span", {
              className: "kv-val mono",
              text: `${arch.recovery_method_label || arch.recovery_method || "—"} · ${arch.restore_plan_hash || "—"}`,
            }),
          ]),
        ]),
        el("progress", {
          className: "log-progress",
          max: "100",
          value: String(arch.progress_pct || (isOk ? 100 : 0)),
        }),
        arch.summary_banner
          ? el("div", {
              className: isOk ? "callout callout-ok" : "callout callout-err",
              text: arch.summary_banner,
            })
          : null,
        el("div", { className: "stack-list" }, stageNodes),
        el("details", { className: "rca-log-details", open: !isOk }, [
          el("summary", {
            text: `Archived VM Worker Log (${(arch.worker_log_lines || []).length} lines)`,
          }),
          el("pre", {
            className: "code-block rca-log-block",
            text:
              (arch.worker_log_lines || []).join("\n") ||
              "No VM worker log lines captured.",
          }),
        ]),
        el("details", { className: "rca-log-details", open: false }, [
          el("summary", {
            text: `Archived HANA backup.log / backint.log (${(arch.hana_log_lines || []).length} lines)`,
          }),
          el("pre", {
            className: "code-block rca-log-block",
            text:
              (arch.hana_log_lines || []).join("\n") ||
              "No HANA backup/backint log lines captured.",
          }),
        ]),
      ].filter(Boolean)
    );

    setRestoreViewMode("archived_detail");
    card.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  async function loadRestoreArchives(opts) {
    const silent = Boolean(opts && opts.silent);
    if (!state.authenticated) {
      return;
    }
    const proj =
      ($("res-tgt-project") && $("res-tgt-project").value.trim()) ||
      ($("st-project") && $("st-project").value.trim()) ||
      state.defaultProjectId ||
      "";
    const outcome =
      ($("restore-archive-filter-outcome") &&
        $("restore-archive-filter-outcome").value) ||
      "";

    const params = new URLSearchParams();
    if (proj) {
      params.set("gcp_project_id", proj);
    }
    if (outcome) {
      params.set("outcome", outcome);
    }
    params.set("limit", "30");

    try {
      const res = await apiRequest(`/api/restore/archives?${params.toString()}`, {
        method: "GET",
      });
      state.restoreArchives = Array.isArray(res.archives) ? res.archives : [];
      renderRestoreArchivesList(res);
      renderExecutiveOverview();
    } catch (err) {
      if (!silent) {
        showToast(err.message, "warn");
      }
    }
  }

  function setRestoreArchivesExpanded(expanded) {
    state.restoreArchivesExpanded = Boolean(expanded);
    const card = $("restore-archives-card");
    const body = $("restore-archives-body");
    const btn = $("btn-restore-archives-toggle");
    const lbl = $("restore-archives-toggle-label");
    if (card) {
      card.classList.toggle("is-expanded", state.restoreArchivesExpanded);
    }
    if (body) {
      body.classList.toggle("hidden", !state.restoreArchivesExpanded);
    }
    if (btn) {
      btn.setAttribute(
        "aria-expanded",
        state.restoreArchivesExpanded ? "true" : "false"
      );
    }
    if (lbl) {
      lbl.textContent = state.restoreArchivesExpanded ? "Collapse" : "Expand";
    }
  }

  function renderRestoreArchivesList(res) {
    const list = $("restore-archives-list");
    const badge = $("restore-archives-badge");
    const barBadge = $("restore-archives-bar-badge");
    const sumPill = $("restore-archives-summary-pill");
    const meta = $("restore-archives-meta");
    const link = $("link-restore-archives-cloud-logging");
    const sidFilterRaw = (
      ($("restore-archive-filter-sid") && $("restore-archive-filter-sid").value) ||
      ""
    )
      .trim()
      .toUpperCase();
    const allArchives = state.restoreArchives || [];
    const archives = sidFilterRaw
      ? allArchives.filter(
          (a) =>
            String(a.target_sid || "").toUpperCase().includes(sidFilterRaw) ||
            String(a.source_sid || "").toUpperCase().includes(sidFilterRaw)
        )
      : allArchives;

    if (badge) {
      badge.textContent = String(archives.length);
    }
    if (barBadge) {
      barBadge.textContent = String(archives.length);
    }
    if (sumPill) {
      const okCnt = archives.filter(
        (a) => String(a.overall_state || "").toLowerCase() === "succeeded"
      ).length;
      const failCnt = archives.filter(
        (a) => String(a.overall_state || "").toLowerCase() === "failed"
      ).length;
      if (archives.length > 0) {
        sumPill.textContent = `${okCnt} Succeeded · ${failCnt} Failed`;
        sumPill.className =
          failCnt > 0 ? "badge badge-warn" : "badge badge-ok";
        sumPill.classList.remove("hidden");
      } else {
        sumPill.classList.add("hidden");
      }
    }
    if (meta && res) {
      const srcLabel =
        res.source === "cloud_logging"
          ? "Cloud Logging (live)"
          : "In-Memory Buffer";
      meta.textContent = `Log: ${res.log_name || "sap_restore_archives"} · Source: ${srcLabel} · ${archives.length} archived run(s)`;
    }
    if (link && res) {
      const url = String(res.cloud_logging_url || "");
      if (url.startsWith("https://console.cloud.google.com/")) {
        link.setAttribute("href", url);
        link.classList.remove("hidden");
      } else {
        link.classList.add("hidden");
      }
    }
    if (!list) {
      return;
    }
    list.replaceChildren();
    if (!archives.length) {
      list.append(
        el("p", {
          className: "muted-text",
          text: "No archived recovery runs match this filter yet. Completed recoveries (Succeeded or Failed) are archived here automatically.",
        })
      );
      return;
    }

    archives.forEach((arch) => {
      const ov = String(arch.overall_state || "unknown").toLowerCase();
      const isOk = ov === "succeeded";
      const rcaRowBtn = !isOk
        ? el("button", {
            type: "button",
            className: "btn btn-primary btn-sm",
            text: "Troubleshoot in RCA",
          })
        : null;
      if (rcaRowBtn) {
        rcaRowBtn.addEventListener("click", () => openFailedRestoreInRca(arch));
      }

      const viewBtn = el("button", {
        type: "button",
        className: isOk ? "btn btn-primary btn-sm" : "btn btn-secondary btn-sm",
        text: "View Archived Screen",
      });
      viewBtn.addEventListener("click", () => openRestoreArchiveDetail(arch));

      const htmlBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-sm",
        text: "HTML",
      });
      htmlBtn.addEventListener("click", () => downloadRestoreArchiveHtml(arch));

      const jsonBtn = el("button", {
        type: "button",
        className: "btn btn-ghost btn-sm",
        text: "JSON",
      });
      jsonBtn.addEventListener("click", () => downloadRestoreArchiveJson(arch));

      list.append(
        el("div", { className: `archive-row-card ${isOk ? "is-ok" : "is-err"}` }, [
          el("div", { className: "info-row-top" }, [
            el("div", { className: "row-actions" }, [
              el("strong", {
                text: `${arch.sid || ""} / ${arch.target_tenant_db || arch.sid || ""}`,
              }),
              statusBadge(
                isOk ? "ARCHIVED · SUCCEEDED" : "ARCHIVED · FAILED",
                isOk ? "ok" : "err"
              ),
              statusBadge(
                `Stage ${arch.stages_completed || 0}/${arch.stage_total || 1} · ${arch.elapsed_seconds || 0}s`,
                "neutral"
              ),
            ]),
            el("div", { className: "row-actions" }, [rcaRowBtn, viewBtn, htmlBtn, jsonBtn]),
          ]),
          el("div", {
            className: "cell-sub mono",
            text: `Archive: ${arch.archive_id || "—"} · Job: ${arch.restore_job_id || "—"} · By: ${arch.archived_by || "—"} · ${arch.archived_at_utc || ""}`,
          }),
          arch.summary_banner
            ? el("div", { className: "cell-sub", text: arch.summary_banner })
            : null,
        ])
      );
    });
  }

  /* ------------------------------------------------------------------ */
  /* Wire Events & Init                                                 */
  /* ------------------------------------------------------------------ */

  function bindEvents() {
    $("btn-auth-toggle").addEventListener("click", () =>
      state.authenticated ? signOut() : signIn()
    );
    $("btn-signin").addEventListener("click", signIn);
    $("btn-toast-close").addEventListener("click", hideToast);

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) {
          return;
        }
        e.preventDefault();
        switchTab(btn.dataset.tab);
        if (window.history && window.history.replaceState) {
          window.history.replaceState(
            null,
            "",
            `?tab=${encodeURIComponent(btn.dataset.tab || "overview")}`
          );
        }
      });
    });

    // Tab 1: Multi-Database Saved Configurations Sub-Tab + 4-Step Configure Wizard
    document.querySelectorAll("[data-cfg-subtab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        setConfigureSubtab(btn.getAttribute("data-cfg-subtab") || "saved");
      });
    });
    const openNewDbWizard = () => {
      resetConfigForm();
      if ($("cfg-sid")) {
        $("cfg-sid").value = "";
      }
      setConfigureSubtab("wizard");
      setWizardStep(1);
      if ($("cfg-sid")) {
        $("cfg-sid").focus();
      }
    };
    $("btn-new-config").addEventListener("click", openNewDbWizard);
    if ($("btn-saved-add-db")) {
      $("btn-saved-add-db").addEventListener("click", openNewDbWizard);
    }
    if ($("btn-wizard-back-saved")) {
      $("btn-wizard-back-saved").addEventListener("click", () => {
        setConfigureSubtab("saved");
      });
    }
    if ($("saved-search-input")) {
      $("saved-search-input").addEventListener("input", (e) => {
        state.savedFilter.search = e.target.value || "";
        renderSavedConfigs();
      });
    }
    if ($("saved-status-filter")) {
      $("saved-status-filter").addEventListener("change", (e) => {
        state.savedFilter.status = e.target.value || "all";
        renderSavedConfigs();
      });
    }
    if ($("saved-project-filter")) {
      $("saved-project-filter").addEventListener("change", (e) => {
        state.savedFilter.project = e.target.value || "all";
        renderSavedConfigs();
      });
    }
    if ($("btn-saved-bulk-export")) {
      $("btn-saved-bulk-export").addEventListener("click", exportSelectedSavedConfigsJson);
    }
    if ($("btn-saved-bulk-delete")) {
      $("btn-saved-bulk-delete").addEventListener("click", confirmBulkDeleteSavedConfigs);
    }
    if ($("btn-saved-bulk-clear")) {
      $("btn-saved-bulk-clear").addEventListener("click", () => {
        state.savedFilter.selectedKeys.clear();
        renderSavedConfigs();
      });
    }
    if ($("btn-refresh-configs")) {
      $("btn-refresh-configs").addEventListener("click", () =>
        loadSavedConfigs({ forceSync: true })
      );
    }
    $("btn-reset-form").addEventListener("click", resetConfigForm);
    document.querySelectorAll("#cfg-wizard-stepper .wizard-step-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = Number(btn.getAttribute("data-wiz-step")) || 1;
        setWizardStep(target, { validateBeforeAdvance: target > state.wizardStep });
      });
    });
    document.querySelectorAll("[data-wiz-next]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = Number(btn.getAttribute("data-wiz-next")) || 2;
        setWizardStep(target, { validateBeforeAdvance: true });
      });
    });
    document.querySelectorAll("[data-wiz-prev]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = Number(btn.getAttribute("data-wiz-prev")) || 1;
        setWizardStep(target, { validateBeforeAdvance: false });
      });
    });
    document.querySelectorAll(".wizard-strategy-card").forEach((card) => {
      card.addEventListener("click", () => {
        if (card.disabled) {
          return;
        }
        const strategyVal = card.getAttribute("data-strategy") || "";
        if (strategyVal && $("cfg-strategy")) {
          $("cfg-strategy").value = strategyVal;
          syncStrategyAndEngineControls({ userInitiated: true });
        }
      });
    });
    document.querySelectorAll(".btn-save-config-trigger").forEach((btn) => {
      if (btn.id === "btn-save-and-add-another") {
        btn.addEventListener("click", () => saveConfigExplicitly({ addAnother: true }));
      } else {
        btn.addEventListener("click", () => saveConfigExplicitly({ addAnother: false }));
      }
    });
    $("cfg-preset").addEventListener("change", (e) => applyPreset(e.target.value));
    if ($("cfg-db-engine")) {
      $("cfg-db-engine").addEventListener("change", () =>
        syncStrategyAndEngineControls({ userInitiated: true })
      );
    }
    if ($("cfg-strategy")) {
      $("cfg-strategy").addEventListener("change", () =>
        syncStrategyAndEngineControls({ userInitiated: true })
      );
    }
    $("btn-find-vms").addEventListener("click", autoFindVmsBySid);
    [
      "tier-daily-enabled",
      "tier-weekly-enabled",
      "tier-monthly-enabled",
      "cfg-weekly-bkt-mode",
      "cfg-monthly-bkt-mode",
    ].forEach((id) => $(id).addEventListener("change", syncTierControls));
    [
      "cfg-daily-time",
      "cfg-weekly-day",
      "cfg-weekly-time",
      "cfg-monthly-day",
      "cfg-monthly-time",
    ].forEach((id) => {
      const node = $(id);
      if (node) {
        node.addEventListener("change", syncHumanSchedulesToCron);
        node.addEventListener("input", syncHumanSchedulesToCron);
      }
    });
    $("form-configure").addEventListener("submit", validateAndPreviewPlan);

    // Tab 2: Backup Status + Auto-Refresh
    $("btn-refresh-status").addEventListener("click", () =>
      refreshBackupStatus({ silent: false })
    );
    $("st-auto-refresh").addEventListener("change", (e) =>
      setStatusAutoRefresh(e.target.value)
    );
    $("btn-trigger-all").addEventListener("click", () => {
      const sids = (state.lastStatus && state.lastStatus.discovered_sids) || [];
      if (!sids.length) {
        showToast("Load backup status first.", "warn");
        return;
      }
      openTriggerModal(sids[0].sid, "ALL");
    });

    // Notification Center & Alert Strip
    $("btn-notif-toggle").addEventListener("click", (e) => {
      e.stopPropagation();
      toggleNotifPanel();
    });
    $("btn-notif-desktop").addEventListener("click", toggleDesktopAlerts);
    $("btn-notif-mark-read").addEventListener("click", () => {
      const keys = [];
      state.notifications.forEach((n) => {
        n.read = true;
        n.dismissed = true;
        if (n.dedupeKey) {
          keys.push(n.dedupeKey);
        }
      });
      const failed = (state.lastRcaScan && state.lastRcaScan.failed_backups) || [];
      failed.forEach((item) => {
        const fk = rcaFailureDedupeKey(item);
        if (fk) {
          keys.push(fk);
        }
      });
      persistDismissedAlerts(keys);
      renderNotifications();
      renderFailureAlertStrip();
      syncRcaTabBadgeFromState();
    });
    $("btn-notif-clear").addEventListener("click", () => {
      const keys = state.notifications
        .map((n) => n.dedupeKey)
        .filter(Boolean);
      const failed = (state.lastRcaScan && state.lastRcaScan.failed_backups) || [];
      failed.forEach((item) => {
        const fk = rcaFailureDedupeKey(item);
        if (fk) {
          keys.push(fk);
        }
      });
      state.notifications = [];
      state.alertStripDismissedKey = "";
      persistDismissedAlerts(keys);
      renderNotifications();
      renderFailureAlertStrip();
      syncRcaTabBadgeFromState();
    });
    $("btn-alert-open-rca").addEventListener("click", () => {
      switchTab("rca");
      if (!state.rcaInFlight) {
        scanFailedBackupsRca({ silent: true });
      }
    });
    $("btn-alert-dismiss").addEventListener("click", () => {
      const activeAlerts = getUnreadBannerAlerts();
      const keys = [];
      activeAlerts.forEach((a) => {
        a.read = true;
        a.dismissed = true;
        if (a.dedupeKey) {
          keys.push(a.dedupeKey);
        }
      });
      const failed = (state.lastRcaScan && state.lastRcaScan.failed_backups) || [];
      failed.forEach((item) => {
        const fk = rcaFailureDedupeKey(item);
        if (
          fk &&
          activeAlerts.some(
            (a) =>
              a.dedupeKey === fk ||
              (a.sid && a.sid === item.sid && (!a.database || a.database === item.database))
          )
        ) {
          keys.push(fk);
        }
      });
      state.alertStripDismissedKey = activeAlerts
        .map((a) => a.dedupeKey || a.id)
        .join("|");
      persistDismissedAlerts(keys);
      hideToast();
      renderNotifications();
      renderFailureAlertStrip();
      syncRcaTabBadgeFromState();
    });
    document.addEventListener("click", (e) => {
      const wrap = document.querySelector(".notif-wrap");
      if (wrap && !wrap.contains(e.target)) {
        closeNotifPanel();
      }
    });

    // Tab 4: AI-Native Failure RCA Workbench + Auto-Refresh + Gemini Investigator
    $("btn-scan-rca").addEventListener("click", () =>
      scanFailedBackupsRca({ silent: false })
    );
    $("rca-auto-refresh").addEventListener("change", (e) =>
      setRcaAutoRefresh(e.target.value)
    );
    if ($("btn-rca-synthesis-dismiss")) {
      $("btn-rca-synthesis-dismiss").addEventListener("click", () => {
        const failed = (state.lastRcaScan && state.lastRcaScan.failed_backups) || [];
        const synKey = rcaSynthesisDismissKey(failed);
        state.dismissedAlertKeys.add(synKey);
        const allKeys = [synKey];
        failed.forEach((item) => {
          const fk = rcaFailureDedupeKey(item);
          if (fk) {
            state.dismissedAlertKeys.add(fk);
            allKeys.push(fk);
          }
        });
        state.notifications.forEach((n) => {
          if (n.dedupeKey && state.dismissedAlertKeys.has(n.dedupeKey)) {
            n.read = true;
            n.dismissed = true;
          }
        });
        persistDismissedAlerts(allKeys);
        const banner = $("rca-fleet-synthesis-banner");
        if (banner) {
          banner.classList.add("hidden");
        }
        renderNotifications();
        renderFailureAlertStrip();
        syncRcaTabBadgeFromState();
      });
    }
    if ($("btn-rca-filter-all")) {
      $("btn-rca-filter-all").addEventListener("click", () => setRcaQueueFilter("all"));
    }
    if ($("btn-rca-filter-active")) {
      $("btn-rca-filter-active").addEventListener("click", () => setRcaQueueFilter("active"));
    }
    if ($("btn-rca-filter-backup")) {
      $("btn-rca-filter-backup").addEventListener("click", () => setRcaQueueFilter("backup"));
    }
    if ($("btn-rca-filter-restore")) {
      $("btn-rca-filter-restore").addEventListener("click", () => setRcaQueueFilter("restore"));
    }
    document.querySelectorAll(".rca-subtab-btn").forEach((btn) => {
      btn.addEventListener("click", () =>
        setRcaSubtab(btn.getAttribute("data-subtab") || "diagnosis")
      );
    });
    document.querySelectorAll("[data-rca-mode]").forEach((btn) => {
      btn.addEventListener("click", () =>
        setRcaWorkspaceMode(btn.getAttribute("data-rca-mode") || "workbench")
      );
    });
    document.querySelectorAll(".rca-scen-filter-btn").forEach((btn) => {
      btn.addEventListener("click", () =>
        setRcaScenarioFilter(btn.getAttribute("data-scen-domain") || "all")
      );
    });
    document.querySelectorAll(".rca-log-sample-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const sampleId = btn.getAttribute("data-sample") || "";
        if (!state.rcaWorkbench.scenariosLoaded) {
          await loadRcaScenarios({ silent: true });
        }
        const match = (state.rcaWorkbench.scenarios || []).find(
          (s) => s.scenario_id === sampleId
        );
        if (!match) {
          showToast("Sample scenario not loaded yet.", "warn");
          return;
        }
        if ($("rca-sid")) {
          $("rca-sid").value = match.default_sid || "";
        }
        if ($("rca-backup-type")) {
          $("rca-backup-type").value = match.backup_type || "unknown";
        }
        if ($("rca-error-snippet")) {
          $("rca-error-snippet").value = (match.log_excerpt || []).join("\n");
          $("rca-error-snippet").focus();
        }
      });
    });
    if ($("btn-rca-open-scenarios")) {
      $("btn-rca-open-scenarios").addEventListener("click", () =>
        setRcaWorkspaceMode("scenarios")
      );
    }
    if ($("btn-rca-open-manual")) {
      $("btn-rca-open-manual").addEventListener("click", () => {
        setRcaWorkspaceMode("analyzer");
      });
    }
    if ($("btn-rca-archives-reload")) {
      $("btn-rca-archives-reload").addEventListener("click", () =>
        loadRcaArchives({ silent: false })
      );
    }
    if ($("rca-archive-filter-status")) {
      $("rca-archive-filter-status").addEventListener("change", () =>
        loadRcaArchives({ silent: false })
      );
    }
    if ($("rca-archive-filter-sid")) {
      $("rca-archive-filter-sid").addEventListener("input", () => {
        const sel = getSelectedRcaItem();
        const bundle = sel ? state.rcaWorkbench.investigationsByKey[rcaItemKey(sel)] || null : null;
        renderRcaArchiveView(sel, bundle);
      });
    }
    if ($("res-saved-sid-filter")) {
      $("res-saved-sid-filter").addEventListener("input", () => renderRestoreSavedSystemPicks());
    }
    if ($("restore-archive-filter-sid")) {
      $("restore-archive-filter-sid").addEventListener("input", () => renderRestoreArchivesList(null));
    }
    $("form-rca").addEventListener("submit", runTroubleshootRca);
    document.querySelectorAll(".ai-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        const prompt = chip.getAttribute("data-prompt") || "";
        if (prompt) {
          askGeminiAiPilot(prompt, false);
        }
      });
    });
    $("form-ai-pilot").addEventListener("submit", (e) => {
      e.preventDefault();
      const input = $("ai-pilot-input");
      const q = input.value.trim();
      if (!q) {
        return;
      }
      input.value = "";
      askGeminiAiPilot(q, false);
    });
    $("btn-ai-pilot-reset").addEventListener("click", () => {
      const item = state.aiPilot.selectedItem;
      if (!item) {
        return;
      }
      state.aiPilot.messagesByKey[aiPilotKey(item)] = [];
      renderAiPilotMessages();
      showToast(`Reset Gemini AI Pilot conversation for ${item.sid}/${item.database}.`, "ok");
    });

    // Tab 3: Restore & Recovery Wizard
    document
      .querySelectorAll("#res-wizard-stepper .wizard-step-btn")
      .forEach((btn) => {
        btn.addEventListener("click", () => {
          const target = Number(btn.getAttribute("data-res-wiz-step")) || 1;
          setRestoreWizardStep(target, {
            validateBeforeAdvance: target > state.restoreWizardStep,
          });
        });
      });
    document.querySelectorAll("[data-res-wiz-next]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = Number(btn.getAttribute("data-res-wiz-next")) || 2;
        setRestoreWizardStep(target, { validateBeforeAdvance: true });
      });
    });
    document.querySelectorAll("[data-res-wiz-prev]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = Number(btn.getAttribute("data-res-wiz-prev")) || 1;
        setRestoreWizardStep(target, { validateBeforeAdvance: false });
      });
    });
    if ($("btn-refresh-sid-snapshots")) {
      $("btn-refresh-sid-snapshots").addEventListener("click", async () => {
        state.restoreSnapshotManuallyPicked = false;
        state.restoreSnapshotAutoFilledFor = "";
        const btn = $("btn-refresh-sid-snapshots");
        setBusy(btn, true, "Scanning...");
        try {
          const res = await loadProjectSnapshots({
            force: true,
            autoSelectLatest: true,
          });
          if (res && res.recommended_latest_snapshot && res.recommended_latest_snapshot.name) {
            showToast(
              `Identified latest snapshot '${res.recommended_latest_snapshot.name}'.`,
              "ok"
            );
          } else {
            showToast("Snapshot scan complete.", "ok");
          }
        } finally {
          setBusy(btn, false);
        }
      });
    }
    if ($("btn-toggle-other-snapshots")) {
      $("btn-toggle-other-snapshots").addEventListener("click", () => {
        state.showOtherProjectSnapshots = !state.showOtherProjectSnapshots;
        if (state.lastSnapshotDiscovery) {
          renderProjectSnapshotQuickPicks(state.lastSnapshotDiscovery);
        }
      });
    }
    $("scope-btn-db").addEventListener("click", () => setRestoreScope("db_only"));
    $("scope-btn-vmdb").addEventListener("click", () => setRestoreScope("vm_and_db"));
    if ($("mode-btn-automated")) {
      $("mode-btn-automated").addEventListener("click", () =>
        setRestoreExecutionMode("automated")
      );
    }
    if ($("mode-btn-manual")) {
      $("mode-btn-manual").addEventListener("click", () =>
        setRestoreExecutionMode("manual")
      );
    }
    if ($("src-btn-backint")) {
      $("src-btn-backint").addEventListener("click", () => {
        state.restoreSourceManuallyPicked = true;
        setRestoreBackupSource("backint");
      });
    }
    if ($("src-btn-snapshot")) {
      $("src-btn-snapshot").addEventListener("click", () => {
        state.restoreSourceManuallyPicked = true;
        setRestoreBackupSource("disk_snapshot");
      });
    }
    if ($("res-src-sid")) {
      $("res-src-sid").addEventListener("change", () => {
        state.restoreSnapshotManuallyPicked = false;
        state.restoreSnapshotAutoFilledFor = "";
        syncRestoreDefaultsFromSavedConfig();
        renderRestoreSavedSystemPicks();
        if (state.restoreBackupSource === "disk_snapshot") {
          loadProjectSnapshots({ autoSelectLatest: true });
        }
      });
    }
    if ($("res-src-project")) {
      $("res-src-project").addEventListener("change", () => {
        state.restoreSnapshotManuallyPicked = false;
        state.restoreSnapshotAutoFilledFor = "";
        renderRestoreSavedSystemPicks();
        if (state.restoreBackupSource === "disk_snapshot") {
          loadProjectSnapshots({ autoSelectLatest: true });
        }
      });
    }
    if ($("res-src-vm")) {
      $("res-src-vm").addEventListener("change", () => {
        state.restoreSnapshotManuallyPicked = false;
        state.restoreSnapshotAutoFilledFor = "";
        if (state.restoreBackupSource === "disk_snapshot") {
          loadProjectSnapshots({ autoSelectLatest: true });
        }
      });
    }
    if ($("res-snapshot-name")) {
      $("res-snapshot-name").addEventListener("input", () => {
        const v = $("res-snapshot-name").value.trim();
        state.restoreSnapshotManuallyPicked = Boolean(v && v.toLowerCase() !== "latest");
        updateSnapshotChipSelectionHighlight();
        if (state.lastSnapshotDiscovery) {
          renderSidSnapshotSummary(state.lastSnapshotDiscovery, "");
        }
      });
    }
    if ($("res-data-disk")) {
      $("res-data-disk").addEventListener("input", () => {
        state.restoreDataDiskAutoFilled = false;
      });
    }
    if ($("res-recovery-method")) {
      $("res-recovery-method").addEventListener("change", syncRestoreMethodControls);
      syncRestoreMethodControls();
    }
    $("btn-resolve-src-vm").addEventListener("click", () => resolveRestoreVm("src"));
    $("btn-resolve-tgt-vm").addEventListener("click", () => resolveRestoreVm("tgt"));
    $("btn-copy-src-target").addEventListener("click", () => {
      $("res-tgt-project").value = $("res-src-project").value;
      $("res-tgt-sid").value = $("res-src-sid").value;
      $("res-tgt-vm").value = $("res-src-vm").value;
      showToast("Copied Source fields into Target for in-place recovery.", "ok");
    });
    $("form-restore").addEventListener("submit", validateRestorePlan);
    if ($("btn-restore-back-to-form")) {
      $("btn-restore-back-to-form").addEventListener("click", () =>
        resetRestoreToSetup({ step: 4 })
      );
    }
    if ($("btn-restore-archives-toggle")) {
      $("btn-restore-archives-toggle").addEventListener("click", () => {
        const nextOpen = !state.restoreArchivesExpanded;
        setRestoreArchivesExpanded(nextOpen);
        if (nextOpen && !(state.restoreArchives || []).length) {
          loadRestoreArchives({ silent: true });
        }
      });
    }
    if ($("btn-restore-refresh-archives")) {
      $("btn-restore-refresh-archives").addEventListener("click", () => {
        setRestoreArchivesExpanded(true);
        loadRestoreArchives({ silent: false });
        const card = $("restore-archives-card");
        if (card) {
          card.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      });
    }
    if ($("btn-restore-archives-reload")) {
      $("btn-restore-archives-reload").addEventListener("click", () =>
        loadRestoreArchives({ silent: false })
      );
    }
    if ($("restore-archive-filter-outcome")) {
      $("restore-archive-filter-outcome").addEventListener("change", () =>
        loadRestoreArchives({ silent: false })
      );
    }

    // Audit Log Drawer & Enterprise Sidebar Shell
    if ($("btn-sidebar-collapse")) {
      $("btn-sidebar-collapse").addEventListener("click", toggleSidebarCollapsed);
    }
    if ($("btn-mobile-nav")) {
      $("btn-mobile-nav").addEventListener("click", () =>
        setMobileSidebarOpen(!state.mobileSidebarOpen)
      );
    }
    if ($("sidebar-backdrop")) {
      $("sidebar-backdrop").addEventListener("click", () =>
        setMobileSidebarOpen(false)
      );
    }
    if ($("btn-sidebar-audit")) {
      $("btn-sidebar-audit").addEventListener("click", (e) => {
        if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) {
          return;
        }
        e.preventDefault();
        setMobileSidebarOpen(false);
        openAuditDrawer();
      });
    }
    if ($("btn-ov-refresh")) {
      $("btn-ov-refresh").addEventListener("click", async () => {
        const btn = $("btn-ov-refresh");
        setBusy(btn, true, "Refreshing...");
        try {
          await Promise.all([
            loadSavedConfigs({ forceSync: true }),
            refreshBackupStatus({ silent: true }),
            loadRestoreArchives({ silent: true }),
          ]);
          renderExecutiveOverview();
          showToast("Refreshed enterprise fleet posture.", "ok");
        } finally {
          setBusy(btn, false);
        }
      });
    }
    if ($("btn-ov-add-db")) {
      $("btn-ov-add-db").addEventListener("click", () => {
        resetConfigForm();
        switchTab("configure");
        setConfigureSubtab("wizard", { userTriggered: true });
        setWizardStep(1);
      });
    }
    if ($("btn-ov-start-restore")) {
      $("btn-ov-start-restore").addEventListener("click", () => {
        resetRestoreToSetup({ step: 1 });
        switchTab("restore");
      });
    }
    if ($("btn-ov-open-aihub")) {
      $("btn-ov-open-aihub").addEventListener("click", () => switchTab("aihub"));
    }
    document.querySelectorAll("[data-aihub-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        setAiHubSubtab(btn.getAttribute("data-aihub-tab") || "copilot");
      });
    });
    document.querySelectorAll(".aihub-quick-prompt").forEach((btn) => {
      btn.addEventListener("click", () => {
        const p = btn.getAttribute("data-prompt") || "";
        const fastAction = btn.getAttribute("data-fast-action") || "";
        if (p) {
          sendAiHubChat(p, { fastAction });
        }
      });
    });
    if ($("form-aihub-chat")) {
      $("form-aihub-chat").addEventListener("submit", (e) => {
        e.preventDefault();
        sendAiHubChat();
      });
    }
    if ($("btn-aihub-chat-clear")) {
      $("btn-aihub-chat-clear").addEventListener("click", resetAiHubCopilotThread);
    }
    if ($("btn-aihub-reload-finops")) {
      $("btn-aihub-reload-finops").addEventListener("click", () =>
        loadEnterpriseAiFinops({ forceSync: true })
      );
    }
    if ($("btn-aihub-jump-gov")) {
      $("btn-aihub-jump-gov").addEventListener("click", () =>
        setAiHubSubtab("governance")
      );
    }
    if ($("btn-aihub-jump-skills")) {
      $("btn-aihub-jump-skills").addEventListener("click", () =>
        setAiHubSubtab("rbac")
      );
    }
    if ($("btn-aihub-run-all-audits")) {
      $("btn-aihub-run-all-audits").addEventListener("click", runAllZeroTokenAudits);
    }
    if ($("btn-aihub-exec-brief")) {
      $("btn-aihub-exec-brief").addEventListener(
        "click",
        generateExecutiveAiBriefFromAudits
      );
    }
    if ($("form-ai-finops-policy")) {
      $("form-ai-finops-policy").addEventListener(
        "submit",
        saveEnterpriseAiFinopsPolicy
      );
    }
    if ($("btn-ai-finops-refresh")) {
      $("btn-ai-finops-refresh").addEventListener("click", () =>
        loadEnterpriseAiFinops({ forceSync: true })
      );
    }
    if ($("btn-aihub-reload-skills")) {
      $("btn-aihub-reload-skills").addEventListener("click", loadEnterpriseSkills);
    }
    if ($("form-enterprise-gov")) {
      $("form-enterprise-gov").addEventListener("submit", saveEnterpriseGovernance);
    }
    if ($("btn-mfa-enroll")) {
      $("btn-mfa-enroll").addEventListener("click", startTotpEnrollment);
    }
    if ($("form-mfa-confirm")) {
      $("form-mfa-confirm").addEventListener("submit", confirmTotpEnrollment);
    }
    if ($("form-sid-owners")) {
      $("form-sid-owners").addEventListener("submit", saveSidOwners);
    }
    if ($("form-gov-approval-create")) {
      $("form-gov-approval-create").addEventListener("submit", submitDualApprovalRequest);
    }
    if ($("btn-gov-refresh-approvals")) {
      $("btn-gov-refresh-approvals").addEventListener("click", () =>
        loadEnterpriseGovernance({ forceSync: true })
      );
    }
    if ($("btn-run-sla-audit")) {
      $("btn-run-sla-audit").addEventListener("click", runEnterpriseSlaAudit);
    }
    if ($("btn-export-sla-csv")) {
      $("btn-export-sla-csv").addEventListener("click", exportSlaComplianceCsv);
    }
    if ($("btn-run-cyber-scan")) {
      $("btn-run-cyber-scan").addEventListener("click", runEnterpriseCyberScan);
    }
    if ($("form-dr-drill")) {
      $("form-dr-drill").addEventListener("submit", runEnterpriseDrDrillPlan);
    }
    if ($("btn-run-finops-audit")) {
      $("btn-run-finops-audit").addEventListener("click", runEnterpriseFinopsAudit);
    }
    if ($("form-rbac-binding")) {
      $("form-rbac-binding").addEventListener("submit", saveRbacBinding);
    }
    if ($("btn-rbac-generate-iam")) {
      $("btn-rbac-generate-iam").addEventListener("click", generateGcpIamSnippet);
    }
    if ($("btn-rbac-sync-iam")) {
      $("btn-rbac-sync-iam").addEventListener("click", () =>
        loadEnterpriseRbac({ forceSync: true })
      );
    }
    if ($("form-rbac-check")) {
      $("form-rbac-check").addEventListener("submit", runRbacPolicyCheck);
    }
    if ($("btn-rbac-refresh")) {
      $("btn-rbac-refresh").addEventListener("click", () =>
        loadEnterpriseRbac({ forceSync: true })
      );
    }
    document.querySelectorAll("[data-prot-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        setProtectionSubtab(btn.getAttribute("data-prot-tab") || "vault");
      });
    });
    if ($("btn-prot-refresh-templates")) {
      $("btn-prot-refresh-templates").addEventListener("click", loadProtectionTemplates);
    }
    if ($("btn-prot-check-drift")) {
      $("btn-prot-check-drift").addEventListener("click", runProtectionDriftCheck);
    }
    if ($("btn-prot-run-32110")) {
      $("btn-prot-run-32110").addEventListener("click", runProtection32110Audit);
    }
    if ($("btn-prot-32110-ai-plan")) {
      $("btn-prot-32110-ai-plan").addEventListener("click", askCopilotFix32110Gaps);
    }
    if ($("form-prot-legal-hold")) {
      $("form-prot-legal-hold").addEventListener("submit", placeLegalHold);
    }
    if ($("btn-prot-refresh-holds")) {
      $("btn-prot-refresh-holds").addEventListener("click", () =>
        loadLegalHolds({ forceSync: true })
      );
    }
    if ($("btn-prot-open-freeze")) {
      $("btn-prot-open-freeze").addEventListener("click", () => {
        switchTab("aihub");
        setAiHubSubtab("governance");
      });
    }
    if ($("form-prot-maint")) {
      $("form-prot-maint").addEventListener("submit", createMaintenanceWindow);
    }
    if ($("btn-prot-refresh-maint")) {
      $("btn-prot-refresh-maint").addEventListener("click", () =>
        loadMaintenanceWindows({ forceSync: true })
      );
    }
    if ($("btn-prot-generate-pack")) {
      $("btn-prot-generate-pack").addEventListener(
        "click",
        generateAndDownloadCompliancePack
      );
    }
    if ($("form-prot-hook")) {
      $("form-prot-hook").addEventListener("submit", saveCustomHook);
    }
    if ($("btn-prot-refresh-hooks")) {
      $("btn-prot-refresh-hooks").addEventListener("click", () =>
        loadCustomHooks({ forceSync: true })
      );
    }
    if ($("btn-ov-view-status")) {
      $("btn-ov-view-status").addEventListener("click", () => switchTab("status"));
    }
    if ($("btn-ov-open-rca")) {
      $("btn-ov-open-rca").addEventListener("click", () => switchTab("rca"));
    }
    if ($("ov-kpi-incidents-card")) {
      $("ov-kpi-incidents-card").addEventListener("click", () => switchTab("rca"));
    }
    if ($("btn-ov-view-archives")) {
      $("btn-ov-view-archives").addEventListener("click", () => {
        switchTab("restore");
        setRestoreArchivesExpanded(true);
        const card = $("restore-archives-card");
        if (card) {
          card.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      });
    }
    if ($("ov-quick-configure")) {
      $("ov-quick-configure").addEventListener("click", () => {
        resetConfigForm();
        switchTab("configure");
        setConfigureSubtab("wizard", { userTriggered: true });
        setWizardStep(1);
      });
    }
    if ($("ov-quick-status")) {
      $("ov-quick-status").addEventListener("click", () => switchTab("status"));
    }
    if ($("ov-quick-restore")) {
      $("ov-quick-restore").addEventListener("click", () => {
        resetRestoreToSetup({ step: 1 });
        switchTab("restore");
      });
    }
    if ($("ov-quick-rca")) {
      $("ov-quick-rca").addEventListener("click", () => switchTab("rca"));
    }
    if ($("btn-audit-open")) {
      $("btn-audit-open").addEventListener("click", openAuditDrawer);
    }
    if ($("btn-audit-close")) {
      $("btn-audit-close").addEventListener("click", closeAuditDrawer);
    }
    if ($("audit-backdrop")) {
      $("audit-backdrop").addEventListener("click", closeAuditDrawer);
    }
    if ($("btn-audit-refresh")) {
      $("btn-audit-refresh").addEventListener("click", loadAuditLogs);
    }
    if ($("audit-filter-category")) {
      $("audit-filter-category").addEventListener("change", loadAuditLogs);
    }
    if ($("audit-filter-hours")) {
      $("audit-filter-hours").addEventListener("change", loadAuditLogs);
    }
    if ($("audit-filter-sid")) {
      $("audit-filter-sid").addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          loadAuditLogs();
        }
      });
    }

    // Modal
    $("btn-modal-close").addEventListener("click", closeConfirmModal);
    $("btn-modal-cancel").addEventListener("click", closeConfirmModal);
    $("btn-modal-confirm").addEventListener("click", async () => {
      if (typeof state.modalAction === "function") {
        await state.modalAction();
      }
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeConfirmModal();
        closeAuditDrawer();
        setMobileSidebarOpen(false);
      }
    });
  }

  document.addEventListener("DOMContentLoaded", async () => {
    bindEvents();
    syncStrategyAndEngineControls();
    syncTierControls();
    setConfigureSubtab("saved", { userTriggered: false });
    setWizardStep(1);
    setRestoreScope("db_only");
    setRestoreExecutionMode("automated");
    setRestoreBackupSource("backint");
    setRestoreWizardStep(1, { validateBeforeAdvance: false });
    const urlParams = new URLSearchParams(window.location.search);
    const requestedTab = (urlParams.get("tab") || "").trim().toLowerCase();
    const requestedSub = (urlParams.get("sub") || "").trim().toLowerCase();
    const allowedTabs = [
      "overview",
      "status",
      "configure",
      "protection",
      "restore",
      "rca",
      "aihub",
    ];
    const startTab = allowedTabs.includes(requestedTab) ? requestedTab : "overview";
    switchTab(startTab);
    if (startTab === "aihub" && requestedSub) {
      setAiHubSubtab(requestedSub);
    } else if (startTab === "protection" && requestedSub) {
      setProtectionSubtab(requestedSub);
    } else if (startTab === "configure" && requestedSub) {
      setConfigureSubtab(requestedSub, { userTriggered: false });
    } else if (startTab === "rca" && requestedSub) {
      setRcaWorkspaceMode(requestedSub, { skipUrlSync: true, skipFocus: true });
    }
    setStatusAutoRefresh($("st-auto-refresh").value);
    setRcaAutoRefresh($("rca-auto-refresh").value);
    await bootstrapSession();
    if (urlParams.get("audit") === "1") {
      openAuditDrawer();
    }
  });
})();
