const el = (id) => document.getElementById(id);

let currentUser = null;
let csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";
let cachedCustomers = [];
let cachedAdmins = [];
let activeDashTab = "all";
let currentPage = 1;
let totalPages = 1;
let pendingConfirmAction = null;
let toastTimer = null;
let sseSource = null;
let sseRefreshTimer = null;

function formatINR(value) {
  return "₹" + Number(value || 0).toLocaleString("en-IN", { maximumFractionDigits: 0 });
}

function maskPreview(raw) {
  const digits = (raw || "").replace(/\D/g, "");
  const last4 = digits.length >= 4 ? digits.slice(-4) : (digits || "0000").padStart(4, "0");
  return `XXXX-XXXX-XXXX-${last4}`;
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function verdictStyle(verdict) {
  if (verdict === "Potential Fraud") return { pillClass: "pill-danger", alertClass: "alert-danger" };
  if (verdict === "Suspicious") return { pillClass: "pill-warn", alertClass: "alert-warn" };
  return { pillClass: "pill-safe", alertClass: "alert-safe" };
}

function setVisible(element, show) {
  if (!element) return;
  element.classList.toggle("hidden", !show);
}

function showToast(message, kind = "ok") {
  const banner = el("toast-banner");
  if (!banner) return;
  banner.textContent = message;
  banner.className = `toast-banner ${kind === "err" ? "toast-err" : "toast-ok"}`;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => setVisible(banner, false), 4500);
}

function askConfirm(title, message, onConfirm) {
  el("confirm-title").textContent = title;
  el("confirm-message").textContent = message;
  pendingConfirmAction = onConfirm;
  setVisible(el("confirm-modal"), true);
}

function closeAllModals() {
  ["add-modal", "edit-modal", "confirm-modal", "password-modal", "otp-modal", "notif-modal", "sessions-modal"].forEach((id) =>
    setVisible(el(id), false)
  );
  pendingConfirmAction = null;
}

function disconnectSse() {
  if (sseRefreshTimer) {
    clearTimeout(sseRefreshTimer);
    sseRefreshTimer = null;
  }
  if (sseSource) {
    sseSource.close();
    sseSource = null;
  }
}

function connectSse() {
  if (typeof EventSource === "undefined" || sseSource) return;
  sseSource = new EventSource("/api/events");
  const pill = el("sse-pill");
  sseSource.addEventListener("connected", () => {
    if (pill) {
      pill.textContent = "Live Feed";
      pill.className = "pill pill-safe";
    }
  });
  sseSource.addEventListener("refresh", () => {
    if (!currentUser) return;
    if (sseRefreshTimer) clearTimeout(sseRefreshTimer);
    sseRefreshTimer = setTimeout(() => {
      fetchDashboard();
    }, 350);
  });
  sseSource.onerror = () => {
    if (sseSource && sseSource.readyState === EventSource.CLOSED) {
      sseSource.close();
      sseSource = null;
      if (pill) {
        pill.textContent = "Standard Mode";
        pill.className = "pill pill-safe";
      }
      return;
    }
    if (pill) {
      pill.textContent = "Reconnecting";
      pill.className = "pill pill-warn";
    }
  };
}

async function apiFetch(url, options = {}) {
  const opts = { ...options };
  const method = (opts.method || "GET").toUpperCase();
  opts.headers = { ...(opts.headers || {}) };
  if (["POST", "PATCH", "PUT", "DELETE"].includes(method) && csrfToken) {
    opts.headers["X-CSRF-Token"] = csrfToken;
  }
  const res = await fetch(url, opts);
  let data = {};
  try {
    data = await res.json();
  } catch {
    data = { error: `Unexpected server response (${res.status}).` };
  }
  if (data.csrf_token) csrfToken = data.csrf_token;
  return { ok: res.ok, status: res.status, data };
}

function setDashboardTab(tabName) {
  activeDashTab = tabName || "all";
  document.querySelectorAll(".dash-tab").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.dashTab === activeDashTab);
  });
  document.querySelectorAll("[data-section-group]").forEach((sec) => {
    const show = activeDashTab === "all" || sec.dataset.sectionGroup === activeDashTab;
    sec.classList.toggle("tab-hidden", !show);
  });
}

function applyRoleVisibility(role) {
  const isSuper = role === "super_admin";
  const isStaff = role === "admin" || role === "super_admin";
  const isCustomer = role === "customer";
  document.querySelectorAll(".super-only").forEach((n) => setVisible(n, isSuper));
  document.querySelectorAll(".staff-only").forEach((n) => setVisible(n, isStaff));
  document.querySelectorAll(".customer-only").forEach((n) => setVisible(n, isCustomer));
  document.querySelectorAll(".simulator-allowed").forEach((n) => setVisible(n, isSuper || isCustomer));

  const activeBtn = document.querySelector(`.dash-tab[data-dash-tab="${activeDashTab}"]`);
  if (!activeBtn || activeBtn.classList.contains("hidden")) {
    setDashboardTab("all");
  } else {
    setDashboardTab(activeDashTab);
  }
}

function switchAuthTab(tab) {
  const isLogin = tab === "login";
  el("tab-login").classList.toggle("active", isLogin);
  el("tab-register").classList.toggle("active", !isLogin);
  setVisible(el("pane-login"), isLogin);
  setVisible(el("pane-register"), !isLogin);
}

function renderAssessment(result) {
  const gaugeArc = el("risk-gauge-arc");
  const circumference = 238.76;
  if (!result) {
    el("verdict-pill").className = "pill pill-info";
    el("verdict-pill").textContent = "No Transactions";
    el("alert-banner").className = "alert-box alert-safe";
    el("combined-risk-score").textContent = "--";
    if (gaugeArc) {
      gaugeArc.style.strokeDashoffset = String(circumference);
      gaugeArc.style.stroke = "var(--safe)";
    }
    el("verdict-title").textContent = "Run a transaction check";
    el("verdict-action").textContent = "No transactions recorded yet.";
    el("ml-prob").textContent = "--%";
    el("rule-score").textContent = "--/100";
    el("card-token").textContent = "tok_...";
    el("pipeline-steps").innerHTML = "";
    el("signals-list").innerHTML = "";
    return;
  }

  const { pillClass, alertClass } = verdictStyle(result.verdict);
  el("verdict-pill").className = `pill ${pillClass}`;
  el("verdict-pill").textContent = `${result.verdict} (${result.risk_level})`;

  el("alert-banner").className = `alert-box ${alertClass}`;
  const riskVal = Math.max(0, Math.min(100, Number(result.combined_risk || 0)));
  el("combined-risk-score").textContent = Math.round(riskVal);
  if (gaugeArc) {
    gaugeArc.style.strokeDashoffset = String(circumference * (1 - riskVal / 100));
    gaugeArc.style.stroke =
      result.verdict === "Potential Fraud"
        ? "var(--danger)"
        : result.verdict === "Suspicious"
        ? "var(--warn)"
        : "var(--safe)";
  }
  el("verdict-title").textContent = `${result.cardholder} — ${result.verdict}`;
  const otpInfo = result.otp_preview ? ` • Simulated Bank SMS OTP: ${result.otp_preview}` : "";
  el("verdict-action").textContent = result.recommended_action + otpInfo;
  el("ml-prob").textContent = `${result.ml_probability}%`;
  el("rule-score").textContent = `${result.heuristic_score}/100`;
  el("card-token").textContent = result.card_token;

  el("pipeline-steps").innerHTML = result.pipeline_steps
    .map(
      (step) => `
      <div class="pipeline-item ${step.status === "alert" ? "is-alert" : ""}">
        <strong>${step.step}. ${escapeHtml(step.name)}</strong>
        <span>${escapeHtml(step.summary)}</span>
      </div>`
    )
    .join("");

  el("signals-list").innerHTML = result.signals
    .map(
      (sig) => `
      <div class="signal-card sev-${sig.severity}">
        <div>
          <strong>${escapeHtml(sig.title)}</strong>
          <p>${escapeHtml(sig.detail)}</p>
        </div>
        <span class="pill pill-info">${escapeHtml(sig.concept)}</span>
      </div>`
    )
    .join("");
}

function renderCharts(charts) {
  if (!charts) return;
  const v = charts.verdicts || { Genuine: 0, Suspicious: 0, "Potential Fraud": 0 };
  const rawTotal = (v.Genuine || 0) + (v.Suspicious || 0) + (v["Potential Fraud"] || 0);
  const total = Math.max(1, rawTotal);
  const vRows = [
    ["Genuine", v.Genuine || 0, "bar-fill-safe", "var(--safe)"],
    ["Suspicious (2FA)", v.Suspicious || 0, "bar-fill-warn", "var(--warn)"],
    ["Potential Fraud", v["Potential Fraud"] || 0, "bar-fill-danger", "var(--danger)"],
  ];

  const donutSvg = el("verdict-donut-svg");
  if (donutSvg) {
    const r = 40;
    const c = 2 * Math.PI * r;
    let offset = 0;
    const segments = rawTotal === 0
      ? `<circle cx="55" cy="55" r="${r}" fill="none" stroke="var(--border)" stroke-width="12"></circle>`
      : vRows
          .map(([, count, , color]) => {
            if (!count) return "";
            const len = (count / total) * c;
            const seg = `<circle cx="55" cy="55" r="${r}" fill="none" stroke="${color}" stroke-width="12" stroke-dasharray="${len} ${c - len}" stroke-dashoffset="${-offset}" transform="rotate(-90 55 55)"></circle>`;
            offset += len;
            return seg;
          })
          .join("");
    donutSvg.innerHTML =
      segments +
      `<text x="55" y="53" text-anchor="middle" fill="var(--text)" font-size="16" font-weight="800">${rawTotal}</text>` +
      `<text x="55" y="67" text-anchor="middle" fill="var(--muted)" font-size="8" font-weight="600">TXNS</text>`;
  }

  el("chart-verdicts").innerHTML = vRows
    .map(([label, count, cls]) => {
      const pct = rawTotal ? Math.round((count / total) * 100) : 0;
      return `
      <div class="bar-row">
        <div class="bar-label-line"><span>${label}</span><strong>${count} (${pct}%)</strong></div>
        <div class="bar-track"><div class="bar-fill ${cls}" style="width: ${pct}%"></div></div>
      </div>`;
    })
    .join("");

  const trendSvg = el("trend-chart-svg");
  if (trendSvg) {
    const trend = charts.daily_trend || [];
    if (trend.length === 0) {
      trendSvg.innerHTML = `<text x="180" y="62" text-anchor="middle" fill="var(--muted)" font-size="11">Run transactions to populate daily trend chart</text>`;
    } else {
      const maxDay = Math.max(
        1,
        ...trend.map((d) => Math.max(d.genuine || 0, d.suspicious || 0, d.fraud || 0))
      );
      const slotW = 340 / trend.length;
      const barW = Math.min(14, Math.max(5, slotW * 0.24));
      const baseLine = 92;
      const maxH = 74;
      const bars = trend
        .map((d, i) => {
          const x0 = 14 + i * slotW + (slotW - barW * 3 - 4) / 2;
          const hG = Math.max(d.genuine ? 4 : 0, (d.genuine / maxDay) * maxH);
          const hS = Math.max(d.suspicious ? 4 : 0, (d.suspicious / maxDay) * maxH);
          const hF = Math.max(d.fraud ? 4 : 0, (d.fraud / maxDay) * maxH);
          const label = escapeHtml(d.date.slice(5));
          return `
            <rect x="${x0}" y="${baseLine - hG}" width="${barW}" height="${hG}" rx="2" fill="var(--safe)"></rect>
            <rect x="${x0 + barW + 2}" y="${baseLine - hS}" width="${barW}" height="${hS}" rx="2" fill="var(--warn)"></rect>
            <rect x="${x0 + (barW + 2) * 2}" y="${baseLine - hF}" width="${barW}" height="${hF}" rx="2" fill="var(--danger)"></rect>
            <text x="${x0 + barW * 1.5}" y="109" text-anchor="middle" fill="var(--muted)" font-size="8.5">${label}</text>
          `;
        })
        .join("");
      trendSvg.innerHTML =
        `<line x1="10" y1="${baseLine}" x2="350" y2="${baseLine}" stroke="var(--border)" stroke-width="1"></line>` +
        bars;
    }
  }

  const locs = charts.top_locations || [];
  const maxAmt = Math.max(1, ...locs.map((l) => l.amount));
  el("chart-locations").innerHTML =
    locs.length === 0
      ? `<span class="muted-note">No location exposure data yet.</span>`
      : locs
          .map(
            (l) => `
          <div class="bar-row">
            <div class="bar-label-line"><span>${escapeHtml(l.label)}</span><strong>${formatINR(l.amount)}</strong></div>
            <div class="bar-track"><div class="bar-fill" style="width: ${Math.round((l.amount / maxAmt) * 100)}%"></div></div>
          </div>`
          )
          .join("");
}

function renderModelMetrics(m) {
  if (!m || m.accuracy === undefined) return;
  el("model-badge").textContent = `ML Active • ${m.accuracy}% Acc`;
  const fbNote = m.feedback_samples_used ? ` (+${m.feedback_samples_used} feedback)` : "";
  el("dataset-meta").textContent = `${m.dataset_size.toLocaleString("en-IN")} samples${fbNote} • ${m.algorithm}`;
  el("m-accuracy").textContent = `${m.accuracy}%`;
  el("m-precision").textContent = `${m.precision}%`;
  el("m-recall").textContent = `${m.recall}%`;
  el("m-auc").textContent = `${m.roc_auc}%`;

  const compBox = el("model-comparison-box");
  if (compBox) {
    const comps = m.model_comparison || [];
    compBox.innerHTML = comps.length === 0
      ? `<span class="muted-note">Retrain model to generate multi-model benchmark.</span>`
      : comps
          .map(
            (c) => `
          <div class="comp-card">
            <strong>${escapeHtml(c.name)}</strong>
            <div class="comp-metrics">
              <span>Acc: <b>${c.accuracy}%</b></span>
              <span>F1: <b>${c.f1_score}%</b></span>
              <span>AUC: <b>${c.roc_auc}%</b></span>
            </div>
          </div>`
          )
          .join("");
  }

  el("feature-bars").innerHTML = m.feature_importances
    .map(
      (f) => `
      <div class="bar-row">
        <div class="bar-label-line">
          <span>${escapeHtml(f.label)}</span>
          <strong>${f.importance}%</strong>
        </div>
        <div class="bar-track">
          <div class="bar-fill" style="width: ${Math.min(100, f.importance * 2)}%"></div>
        </div>
      </div>`
    )
    .join("");

  const cm = m.confusion_matrix;
  el("confusion-grid").innerHTML = `
    <div class="cm-cell"><span>True Negative</span><strong>${cm.true_negative}</strong></div>
    <div class="cm-cell"><span>False Positive</span><strong>${cm.false_positive}</strong></div>
    <div class="cm-cell"><span>False Negative</span><strong>${cm.false_negative}</strong></div>
    <div class="cm-cell"><span>True Positive</span><strong>${cm.true_positive}</strong></div>
  `;
}

function renderNotifications(notifs, unread) {
  el("notif-badge").textContent = unread ?? 0;
  el("notif-list").innerHTML =
    !notifs || notifs.length === 0
      ? `<p class="muted-note">No alerts or notifications yet.</p>`
      : notifs
          .map(
            (n) => `
          <div class="signal-card sev-${n.level === "danger" ? "high" : n.level === "warn" ? "medium" : "low"}">
            <div>
              <strong>${escapeHtml(n.title)} ${n.is_read ? "" : "(New)"}</strong>
              <p>${escapeHtml(n.message)}</p>
            </div>
            <span class="muted-note">${escapeHtml(n.created_at.slice(11, 16))}</span>
          </div>`
          )
          .join("");
}

function renderDashboard(data) {
  const { user, kpis, transactions, pagination, charts, model_metrics: m } = data;
  currentUser = user;
  const isSuper = user.role === "super_admin";
  const isStaff = user.role === "admin" || isSuper;
  applyRoleVisibility(user.role);

  const roleLabels = {
    super_admin: "Super Admin Dashboard",
    admin: "Admin Dashboard",
    customer: "Customer Dashboard",
  };
  el("user-role-pill").textContent = roleLabels[user.role] || user.role;
  el("topbar-subtitle").textContent = isSuper
    ? "Super Admin Dashboard — Full Control, Bulk Scanner, Feedback ML & Audit Logs"
    : isStaff
    ? "Admin Dashboard — View Customers & Accept/Reject Customer Requests (No Edit/Delete)"
    : `Customer Dashboard — ${user.full_name} (Balance: ${formatINR(user.balance)})`;

  el("banner-tag").textContent = roleLabels[user.role].toUpperCase();
  el("banner-name").textContent = user.full_name;
  el("banner-details").textContent = isSuper
    ? `${user.email} • ${user.phone} • Single Protected Super Admin Root Account`
    : isStaff
    ? `${user.email} • ${user.phone} • View-only customer directory & shared customer approval queue`
    : `${user.email} • ${user.phone} • Home City: ${user.home_city} • Balance: ${formatINR(user.balance)}`;
  el("banner-acct-no").textContent = user.account_number;
  el("banner-card").textContent = user.masked_card;
  el("banner-card-status").textContent = isStaff ? "Staff Active" : `Card ${user.card_status}`;
  el("banner-card-status").className = `pill ${user.card_status === "Frozen" ? "pill-danger" : "pill-safe"}`;

  el("kpi-total-label").textContent = isStaff ? "All Customer Transactions" : "My Transactions";
  el("kpi-total").textContent = kpis.total_scanned;
  el("kpi-genuine").textContent = kpis.genuine_count;
  el("kpi-suspicious").textContent = kpis.suspicious_count;
  el("kpi-fraud").textContent = kpis.fraud_count;
  el("kpi-protected").textContent = formatINR(kpis.protected_amount);

  if (isSuper) {
    el("kpi-admins").textContent = kpis.total_admins ?? 0;
    el("kpi-pending-admins").textContent = `${kpis.pending_admin_requests ?? 0} pending • ${kpis.rejected_admin_requests ?? 0} rejected`;
    cachedAdmins = data.admins || [];
    renderSuperAdminTables(
      data.pending_admin_requests || [],
      data.rejected_admin_requests || [],
      cachedAdmins
    );
    renderSuperOps(data);
  }

  if (isStaff) {
    el("kpi-customers").textContent = kpis.total_customers ?? 0;
    el("kpi-pending-customers").textContent = `${kpis.pending_customer_requests ?? 0} pending • ${kpis.rejected_customer_requests ?? 0} rejected`;
    el("customers-dir-tag").textContent = isSuper ? "SUPER ADMIN • CUSTOMER CRUD" : "ADMIN • VIEW-ONLY DIRECTORY";
    el("customers-dir-title").textContent = isSuper
      ? "Approved Customers (Add / Edit / Delete)"
      : "Approved Customers (View-Only)";
    el("feed-tag").textContent = isSuper ? "ALL TRANSACTIONS (MANAGE)" : "ALL CUSTOMER TRANSACTIONS (VIEW-ONLY)";
    el("feed-title").textContent = "Customer Transactions & Fraud Alerts";
    el("sim-title").textContent = "Simulate Transaction for Selected Customer";

    cachedCustomers = data.customers || [];
    renderCustomerRequests(data.pending_customer_requests || [], data.rejected_customer_requests || []);
    renderCustomersTable(cachedCustomers, isSuper);
    renderAuditLogs(data.audit_logs || []);
    if (isSuper && data.bank_integration) {
      el("bank-api-key").textContent = data.bank_integration.api_key;
    }
  } else {
    el("kpi-balance").textContent = formatINR(user.balance);
    el("feed-tag").textContent = "MY ACCOUNT TRANSACTIONS ONLY";
    el("feed-title").textContent = `${user.full_name}'s Transactions`;
    el("sim-title").textContent = "Make / Simulate My Card Transaction";
    el("sim-card-preview").textContent = user.masked_card;
    renderCustomerProfile(user, data.whitelist || []);
  }

  renderSessionsTable(data.active_sessions || []);

  if (pagination) {
    currentPage = pagination.page;
    totalPages = pagination.total_pages;
    el("page-indicator").textContent = `Page ${pagination.page} of ${pagination.total_pages} (${pagination.total_items} items)`;
    el("btn-prev-page").disabled = pagination.page <= 1;
    el("btn-next-page").disabled = pagination.page >= pagination.total_pages;
  }

  renderNotifications(data.notifications, data.unread_notifications);
  renderCharts(charts);
  renderModelMetrics(m);
  renderTransactionsTable(transactions, user.role);
  if (isSuper || !isStaff) {
    renderAssessment(transactions && transactions.length > 0 ? transactions[0] : null);
  }
}

function renderCustomerProfile(user, whitelist = []) {
  if (el("vc-number")) {
    el("vc-number").textContent = user.masked_card.replace(/-/g, " ");
    el("vc-holder").textContent = user.full_name.toUpperCase();
    el("vc-acct").textContent = user.account_number;
    el("vc-balance").textContent = formatINR(user.balance);
    el("vc-status-badge").textContent = user.card_status.toUpperCase();
    el("vc-status-badge").className = `pill ${user.card_status === "Frozen" ? "pill-danger" : "pill-safe"}`;
  }
  const dailySpent = Number(user.daily_spent || 0);
  const dailyLimit = Math.max(1, Number(user.daily_spend_limit || user.credit_limit || 150000));
  if (el("daily-cap-label")) {
    el("daily-cap-label").textContent = `${formatINR(dailySpent)} / ${formatINR(dailyLimit)}`;
    const pct = Math.min(100, Math.round((dailySpent / dailyLimit) * 100));
    el("daily-cap-bar").style.width = `${pct}%`;
    el("daily-cap-bar").className = `bar-fill ${pct >= 90 ? "bar-fill-danger" : pct >= 70 ? "bar-fill-warn" : ""}`;
  }
  if (el("ctrl-card-frozen")) {
    el("ctrl-card-frozen").checked = user.card_status === "Frozen";
    el("ctrl-online-enabled").checked = user.online_enabled !== false;
    el("ctrl-intl-enabled").checked = user.intl_enabled !== false;
    el("ctrl-daily-limit").value = user.daily_spend_limit || user.credit_limit;
    el("ctrl-daily-limit").max = user.credit_limit;
  }
  if (el("whitelist-items")) {
    el("whitelist-items").innerHTML =
      whitelist.length === 0
        ? `<span class="muted-note">No trusted merchants or payees whitelisted yet.</span>`
        : whitelist
            .map(
              (w) => `
            <span class="wl-chip">
              <small>${escapeHtml(w.entry_type)}</small>
              <strong>${escapeHtml(w.entry_value)}</strong>
              <button type="button" data-action="remove-wl" data-id="${w.id}" title="Remove">×</button>
            </span>`
            )
            .join("");
  }

  const items = [
    ["Account Number", user.account_number],
    ["Available Balance", formatINR(user.balance)],
    ["Daily Spend Cap", formatINR(dailyLimit)],
    ["Account Holder", user.full_name],
    ["Email Address", user.email],
    ["Phone Number", user.phone],
    ["Home City", user.home_city],
    ["Masked Card", user.masked_card],
    ["Card Token (PCI-DSS)", user.card_token],
    ["Historical Avg Spend", formatINR(user.avg_spend)],
    ["Credit Limit", formatINR(user.credit_limit)],
    ["Card Status", user.card_status],
  ];
  el("customer-profile-grid").innerHTML = items
    .map(
      ([label, val]) => `
      <div class="profile-item">
        <span>${escapeHtml(label)}</span>
        <strong>${escapeHtml(val)}</strong>
      </div>`
    )
    .join("");
}

function renderSessionsTable(sessions) {
  const tbody = el("sessions-table-body");
  if (!tbody) return;
  tbody.innerHTML =
    sessions.length === 0
      ? `<tr><td colspan="4" class="muted-note">No active sessions recorded.</td></tr>`
      : sessions
          .map(
            (s) => `
          <tr>
            <td><strong>${escapeHtml(s.full_name)}</strong><br /><span class="muted-note">${escapeHtml(s.email)} (${escapeHtml(s.role)})</span></td>
            <td><code>${escapeHtml(s.ip_address)}</code><br /><span class="muted-note">${escapeHtml(s.user_agent.slice(0, 48))}</span></td>
            <td class="muted-note">${escapeHtml(s.last_seen_at.replace("T", " ").slice(0, 19))} UTC</td>
            <td>
              ${s.is_current ? `<span class="pill pill-safe">Current</span> ` : ""}
              <button type="button" class="triage-btn btn-danger-outline" data-action="revoke-session" data-sid="${escapeHtml(s.session_id)}">Revoke</button>
            </td>
          </tr>`
          )
          .join("");
}

function renderSuperOps(data) {
  const rc = data.risk_config;
  if (rc && el("cfg-otp-thr")) {
    el("cfg-otp-thr").value = rc.otp_threshold;
    el("cfg-blk-thr").value = rc.block_threshold;
    el("cfg-ml-weight").value = Math.round((rc.ml_weight || 0.6) * 100);
    el("lbl-otp-thr").textContent = rc.otp_threshold;
    el("lbl-blk-thr").textContent = rc.block_threshold;
    el("lbl-ml-weight").textContent = `${Math.round((rc.ml_weight || 0.6) * 100)}%`;
    el("lbl-rule-weight").textContent = `${100 - Math.round((rc.ml_weight || 0.6) * 100)}%`;
    document.querySelectorAll(".rule-toggle").forEach((cb) => {
      if (rc.rules && cb.dataset.rule in rc.rules) {
        cb.checked = Boolean(rc.rules[cb.dataset.rule]);
      }
    });
  }

  const locked = data.locked_accounts || [];
  if (el("locked-accounts-body")) {
    el("locked-accounts-body").innerHTML =
      locked.length === 0
        ? `<tr><td colspan="4" class="muted-note">No accounts currently locked by brute-force protection.</td></tr>`
        : locked
            .map(
              (a) => `
            <tr>
              <td><strong>${escapeHtml(a.email)}</strong><br /><code>${escapeHtml(a.ip_address)}</code></td>
              <td>${a.failures} failed</td>
              <td>${a.remaining_seconds}s</td>
              <td><button type="button" class="triage-btn btn-safe-outline" data-action="unlock-acct" data-id="${escapeHtml(a.identifier)}">Unlock</button></td>
            </tr>`
            )
            .join("");
  }

  const ac = data.alert_channels;
  if (ac && el("ch-webhook-enabled")) {
    el("ch-webhook-enabled").checked = Boolean(ac.webhook_enabled);
    el("ch-webhook-url").value = ac.webhook_url || "";
    el("ch-smtp-enabled").checked = Boolean(ac.smtp_enabled);
    el("ch-smtp-host").value = ac.smtp_host || "";
    el("ch-smtp-port").value = ac.smtp_port || 587;
    el("ch-smtp-user").value = ac.smtp_user || "";
    el("ch-smtp-from").value = ac.smtp_from || "alerts@sentinelbank.in";
    el("ch-smtp-pass").placeholder = ac.has_smtp_password ? "Configured (leave blank to keep)" : "SMTP app password";
  }
}

function renderSuperAdminTables(pendingAdmins, rejectedAdmins, admins) {
  el("admin-pending-body").innerHTML =
    pendingAdmins.length === 0
      ? `<tr><td colspan="4" class="muted-note">No pending admin requests.</td></tr>`
      : pendingAdmins
          .map(
            (r) => `
          <tr>
            <td><strong>${escapeHtml(r.full_name)}</strong><br /><span class="muted-note">${escapeHtml(r.email)}</span></td>
            <td>${escapeHtml(r.phone)}<br /><span class="muted-note">${escapeHtml(r.home_city)}</span></td>
            <td><span class="pill pill-warn">pending</span></td>
            <td>
              <div class="triage-btns">
                <button type="button" class="triage-btn btn-safe-outline" data-action="review" data-id="${r.id}" data-decision="approve">Accept</button>
                <button type="button" class="triage-btn btn-danger-outline" data-action="review" data-id="${r.id}" data-decision="reject">Reject</button>
              </div>
            </td>
          </tr>`
          )
          .join("");

  el("admin-rejected-body").innerHTML =
    rejectedAdmins.length === 0
      ? `<tr><td colspan="3" class="muted-note">No rejected admin requests.</td></tr>`
      : rejectedAdmins
          .map(
            (r) => `
          <tr>
            <td><strong>${escapeHtml(r.full_name)}</strong> (${escapeHtml(r.email)})</td>
            <td>${escapeHtml(r.reviewed_by_name || "Super Admin")}</td>
            <td><span class="pill pill-danger">rejected</span></td>
          </tr>`
          )
          .join("");

  el("admins-table-body").innerHTML =
    admins.length === 0
      ? `<tr><td colspan="4" class="muted-note">No active bank admins yet.</td></tr>`
      : admins
          .map(
            (a) => `
          <tr>
            <td><code>${escapeHtml(a.account_number)}</code><br /><strong>${escapeHtml(a.full_name)}</strong></td>
            <td>${escapeHtml(a.email)}<br /><span class="muted-note">${escapeHtml(a.phone)}</span></td>
            <td>${escapeHtml(a.home_city)}</td>
            <td>
              <div class="triage-btns">
                <button type="button" class="triage-btn" data-action="edit" data-id="${a.id}" data-role="admin">Edit</button>
                <button type="button" class="triage-btn btn-danger-outline" data-action="delete-user" data-id="${a.id}" data-name="${escapeHtml(a.full_name)}">Delete</button>
              </div>
            </td>
          </tr>`
          )
          .join("");
}

function renderCustomerRequests(pendingReqs, rejectedReqs) {
  el("customer-pending-body").innerHTML =
    pendingReqs.length === 0
      ? `<tr><td colspan="4" class="muted-note">No pending customer registration requests.</td></tr>`
      : pendingReqs
          .map(
            (r) => `
          <tr>
            <td><strong>${escapeHtml(r.full_name)}</strong> (${escapeHtml(r.email)})<br /><code>${escapeHtml(r.masked_card)}</code></td>
            <td>${escapeHtml(r.phone)} • ${escapeHtml(r.home_city)}<br /><span class="muted-note">Bal ${formatINR(r.balance)}</span></td>
            <td><span class="pill pill-warn">pending</span></td>
            <td>
              <div class="triage-btns">
                <button type="button" class="triage-btn btn-safe-outline" data-action="review" data-id="${r.id}" data-decision="approve">Accept</button>
                <button type="button" class="triage-btn btn-danger-outline" data-action="review" data-id="${r.id}" data-decision="reject">Reject</button>
              </div>
            </td>
          </tr>`
          )
          .join("");

  el("customer-rejected-body").innerHTML =
    rejectedReqs.length === 0
      ? `<tr><td colspan="4" class="muted-note">No rejected customer requests.</td></tr>`
      : rejectedReqs
          .map(
            (r) => `
          <tr>
            <td><strong>${escapeHtml(r.full_name)}</strong></td>
            <td>${escapeHtml(r.email)}</td>
            <td>${escapeHtml(r.reviewed_by_name || "Admin")}</td>
            <td><span class="pill pill-danger">rejected</span></td>
          </tr>`
          )
          .join("");
}

function renderCustomersTable(customers, isSuper) {
  const prevSim = el("sim-customer-id").value;
  const prevFilter = el("filter-customer").value;

  if (isSuper) {
    if (customers.length === 0) {
      el("sim-customer-id").innerHTML = `<option value="">-- Add or approve a customer first --</option>`;
      el("sim-card-preview").textContent = "No Customer";
    } else {
      el("sim-customer-id").innerHTML = customers
        .map((c) => `<option value="${c.id}">${escapeHtml(c.full_name)} (${escapeHtml(c.account_number)} • Bal ${formatINR(c.balance)})</option>`)
        .join("");
      if (prevSim && customers.some((c) => String(c.id) === prevSim)) {
        el("sim-customer-id").value = prevSim;
      }
      updateSelectedCardPreview();
    }
  }

  el("filter-customer").innerHTML =
    `<option value="">All Customers (${customers.length})</option>` +
    customers.map((c) => `<option value="${c.id}">${escapeHtml(c.full_name)} (${escapeHtml(c.email)})</option>`).join("");
  if (prevFilter && customers.some((c) => String(c.id) === prevFilter)) {
    el("filter-customer").value = prevFilter;
  }

  el("customers-table-body").innerHTML =
    customers.length === 0
      ? `<tr><td colspan="5" class="muted-note">No approved customers yet.</td></tr>`
      : customers
          .map((c) => {
            const nextStatus = c.card_status === "Frozen" ? "Active" : "Frozen";
            const toggleLabel = c.card_status === "Frozen" ? "Unfreeze" : "Freeze";
            const actions = isSuper
              ? `
                <div class="triage-btns">
                  <button type="button" class="triage-btn" data-action="edit" data-id="${c.id}" data-role="customer">Edit</button>
                  <button type="button" class="triage-btn" data-action="card-status" data-id="${c.id}" data-status="${nextStatus}">${toggleLabel}</button>
                  <button type="button" class="triage-btn" data-action="filter-customer" data-id="${c.id}">Txns</button>
                  <button type="button" class="triage-btn btn-danger-outline" data-action="delete-user" data-id="${c.id}" data-name="${escapeHtml(c.full_name)}">Delete</button>
                </div>`
              : `
                <div class="triage-btns">
                  <button type="button" class="triage-btn" data-action="filter-customer" data-id="${c.id}">View Txns</button>
                </div>`;
            return `
          <tr>
            <td><code>${escapeHtml(c.account_number)}</code><br /><strong>${escapeHtml(c.full_name)}</strong><br /><span class="muted-note">${escapeHtml(c.email)}</span></td>
            <td><code>${escapeHtml(c.masked_card)}</code><br /><span class="muted-note">Bal: <strong>${formatINR(c.balance)}</strong> • ${escapeHtml(c.home_city)}</span></td>
            <td><strong>${c.txn_count} txns</strong><br /><span class="muted-note">${c.fraud_count} fraud • ${c.suspicious_count} 2FA</span></td>
            <td><span class="pill ${c.card_status === "Frozen" ? "pill-danger" : "pill-safe"}">${c.card_status}</span></td>
            <td>${actions}</td>
          </tr>`;
          })
          .join("");
}

function updateSelectedCardPreview() {
  const cid = el("sim-customer-id").value;
  const cust = cachedCustomers.find((c) => String(c.id) === cid);
  el("sim-card-preview").textContent = cust ? cust.masked_card : "No Customer";
}

function renderTransactionsTable(transactions, role) {
  if (!transactions || transactions.length === 0) {
    el("txn-table-body").innerHTML = `<tr><td colspan="6" class="muted-note">No transactions found.</td></tr>`;
    return;
  }

  el("txn-table-body").innerHTML = transactions
    .map((t) => {
      const style = verdictStyle(t.verdict);
      let actions = `<span class="muted-note">View-Only</span>`;
      if (role === "super_admin") {
        actions = `
          <button type="button" class="triage-btn" data-action="triage" data-id="${escapeHtml(t.id)}" data-triage="block">Block</button>
          <button type="button" class="triage-btn" data-action="triage" data-id="${escapeHtml(t.id)}" data-triage="otp">2FA</button>
          <button type="button" class="triage-btn" data-action="triage" data-id="${escapeHtml(t.id)}" data-triage="approve">Safe</button>
          <button type="button" class="triage-btn btn-danger-outline" data-action="delete-txn" data-id="${escapeHtml(t.id)}">Delete</button>
        `;
      } else if (role === "customer") {
        const otpAttr = t.otp_preview ? `data-otp="${escapeHtml(t.otp_preview)}"` : "";
        actions = `
          ${t.verdict === "Suspicious" ? `<button type="button" class="triage-btn btn-safe-outline" data-action="open-otp" data-id="${escapeHtml(t.id)}" ${otpAttr}>Verify OTP</button>` : ""}
          <button type="button" class="triage-btn btn-danger-outline" data-action="triage" data-id="${escapeHtml(t.id)}" data-triage="report_fraud">Report Fraud</button>
        `;
      }
      const recipientNote = t.transfer_recipient_name ? ` → ${escapeHtml(t.transfer_recipient_name)}` : "";
      return `
      <tr>
        <td><strong>${escapeHtml(t.id)}</strong><br /><span class="muted-note">${escapeHtml(t.timestamp)} (${escapeHtml(t.source)})</span></td>
        <td><strong>${escapeHtml(t.cardholder)}${recipientNote}</strong><br /><code>${escapeHtml(t.masked_card)}</code></td>
        <td><strong>${formatINR(t.amount)}</strong> (${t.amount_ratio}x)<br /><span class="muted-note">${escapeHtml(t.location)} • ${escapeHtml(t.frequency)} • ${escapeHtml(t.merchant)}</span></td>
        <td>ML: <strong>${t.ml_probability}%</strong><br /><span class="muted-note">Risk: ${t.combined_risk}/100</span></td>
        <td><span class="pill ${style.pillClass}">${escapeHtml(t.verdict)}</span><br /><span class="muted-note">${escapeHtml(t.alert_status)}</span></td>
        <td><div class="triage-btns">${actions}</div></td>
      </tr>`;
    })
    .join("");
}

function renderAuditLogs(logs) {
  el("audit-log-body").innerHTML =
    logs.length === 0
      ? `<tr><td colspan="5" class="muted-note">No audit events recorded yet.</td></tr>`
      : logs
          .map(
            (l) => `
          <tr>
            <td class="muted-note">${escapeHtml(l.created_at.replace("T", " ").slice(0, 19))} UTC</td>
            <td><strong>${escapeHtml(l.actor_name)}</strong><br /><span class="muted-note">${escapeHtml(l.actor_role)}</span></td>
            <td><code>${escapeHtml(l.action)}</code></td>
            <td>${escapeHtml(l.target_type)} #${escapeHtml(l.target_id)}</td>
            <td>${escapeHtml(l.details)}</td>
          </tr>`
          )
          .join("");
}

async function fetchDashboard() {
  const params = new URLSearchParams();
  params.set("page", String(currentPage));
  params.set("page_size", "8");
  const q = el("txn-search").value.trim();
  if (q) params.set("search", q);

  if (currentUser && (currentUser.role === "admin" || currentUser.role === "super_admin")) {
    const cid = el("filter-customer").value;
    const verdict = el("filter-verdict").value;
    if (cid) params.set("customer_id", cid);
    if (verdict && verdict !== "ALL") params.set("verdict", verdict);
  }
  const { ok, status, data } = await apiFetch(`/api/dashboard?${params.toString()}`);
  if (status === 401) {
    showLoginScreen();
    return;
  }
  if (!ok) {
    showToast(data.error || "Failed to load dashboard.", "err");
    return;
  }
  showPortalScreen();
  renderDashboard(data);
}

function showLoginScreen() {
  disconnectSse();
  currentUser = null;
  cachedCustomers = [];
  cachedAdmins = [];
  currentPage = 1;
  closeAllModals();
  setVisible(el("toast-banner"), false);
  el("filter-customer").value = "";
  el("filter-verdict").value = "ALL";
  el("txn-search").value = "";
  el("login-password").value = "";
  setVisible(el("login-error"), false);
  setVisible(el("forgot-pw-box"), false);
  setVisible(el("login-form"), true);
  setDashboardTab("all");
  setVisible(el("login-view"), true);
  setVisible(el("portal-view"), false);
  setVisible(el("topbar-user-area"), false);
}

function showPortalScreen() {
  setVisible(el("login-view"), false);
  setVisible(el("portal-view"), true);
  setVisible(el("topbar-user-area"), true);
  connectSse();
}

async function handleLogin(email, password) {
  const errBox = el("login-error");
  setVisible(errBox, false);
  const { ok, data } = await apiFetch("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  if (!ok) {
    errBox.textContent = data.error || "Login failed.";
    setVisible(errBox, true);
    return;
  }
  currentUser = data.user;
  currentPage = 1;
  setDashboardTab("all");
  await fetchDashboard();
}

function setRegistrationRole(role) {
  el("reg-role").value = role;
  const isCust = role === "customer";
  setVisible(el("reg-customer-fields"), isCust);
  el("reg-masked-preview").textContent = isCust ? maskPreview(el("reg-card").value) : "BANK-ADMIN-SOC";
  document.querySelectorAll(".role-option").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.role === role);
  });
}

function openAddModal(role) {
  el("add-role").value = role;
  el("add-modal-title").textContent = role === "admin" ? "Add New Bank Admin" : "Add New Customer Account";
  setVisible(el("add-customer-fields"), role === "customer");
  setVisible(el("add-error"), false);
  setVisible(el("add-modal"), true);
}

function openEditModal(userId, role) {
  const target = role === "admin"
    ? cachedAdmins.find((a) => a.id === userId)
    : cachedCustomers.find((c) => c.id === userId);
  if (!target) {
    showToast("Account record not found.", "err");
    return;
  }

  el("edit-user-id").value = target.id;
  el("edit-user-role").value = role;
  el("edit-modal-title").textContent = `Edit ${role === "admin" ? "Bank Admin" : "Customer"}: ${target.full_name}`;
  el("edit-full-name").value = target.full_name;
  el("edit-phone").value = target.phone;

  const citySelect = el("edit-home-city");
  if (![...citySelect.options].some((opt) => opt.value === target.home_city)) {
    const extraOpt = document.createElement("option");
    extraOpt.value = target.home_city;
    extraOpt.textContent = target.home_city;
    citySelect.appendChild(extraOpt);
  }
  citySelect.value = target.home_city;

  setVisible(el("edit-customer-only-fields"), role === "customer");
  if (role === "customer") {
    el("edit-balance").value = target.balance;
    el("edit-avg-spend").value = target.avg_spend;
    el("edit-credit-limit").value = target.credit_limit;
    el("edit-card-status").value = target.card_status;
  }
  setVisible(el("edit-error"), false);
  setVisible(el("edit-modal"), true);
}

// ---------------- Event Listeners ----------------
el("tab-login").addEventListener("click", () => switchAuthTab("login"));
el("tab-register").addEventListener("click", () => switchAuthTab("register"));

document.querySelectorAll(".role-option").forEach((btn) => {
  btn.addEventListener("click", () => setRegistrationRole(btn.dataset.role));
});
el("reg-role").addEventListener("change", () => setRegistrationRole(el("reg-role").value));
el("reg-card").addEventListener("input", () => {
  el("reg-masked-preview").textContent = maskPreview(el("reg-card").value);
});

el("register-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  setVisible(el("reg-message"), false);
  setVisible(el("reg-error"), false);

  const payload = {
    full_name: el("reg-name").value,
    phone: el("reg-phone").value,
    email: el("reg-email").value,
    password: el("reg-password").value,
    requested_role: el("reg-role").value,
    home_city: el("reg-city").value,
    card_number: el("reg-card").value,
    balance: Number(el("reg-balance").value),
    avg_spend: Number(el("reg-avg-spend").value),
    credit_limit: Number(el("reg-credit-limit").value),
  };
  const { ok, data } = await apiFetch("/api/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!ok) {
    el("reg-error").textContent = data.error || "Registration failed.";
    setVisible(el("reg-error"), true);
    return;
  }
  el("reg-message").textContent = data.message;
  setVisible(el("reg-message"), true);
  el("register-form").reset();
  setRegistrationRole("customer");
  el("reg-masked-preview").textContent = "XXXX-XXXX-XXXX-0000";
  el("reg-balance").value = "50000";
  el("reg-avg-spend").value = "3000";
  el("reg-credit-limit").value = "150000";
});

el("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  await handleLogin(el("login-email").value, el("login-password").value);
});

el("btn-logout").addEventListener("click", async () => {
  await apiFetch("/api/auth/logout", { method: "POST" });
  showLoginScreen();
});

document.querySelectorAll(".dash-tab").forEach((btn) => {
  btn.addEventListener("click", () => setDashboardTab(btn.dataset.dashTab));
});

el("btn-add-admin").addEventListener("click", () => openAddModal("admin"));
el("btn-add-customer").addEventListener("click", () => openAddModal("customer"));
el("btn-close-add").addEventListener("click", () => setVisible(el("add-modal"), false));
el("btn-close-modal").addEventListener("click", () => setVisible(el("edit-modal"), false));
el("btn-change-password").addEventListener("click", () => {
  setVisible(el("pw-error"), false);
  el("password-form").reset();
  setVisible(el("password-modal"), true);
});
el("btn-close-pw").addEventListener("click", () => setVisible(el("password-modal"), false));
el("btn-close-otp").addEventListener("click", () => setVisible(el("otp-modal"), false));
el("btn-notifications").addEventListener("click", () => setVisible(el("notif-modal"), true));
el("btn-close-notif").addEventListener("click", () => setVisible(el("notif-modal"), false));
el("btn-mark-read").addEventListener("click", async () => {
  const { ok, data } = await apiFetch("/api/notifications/read", { method: "POST" });
  if (ok) {
    renderDashboard(data.dashboard);
    showToast("All notifications marked read.");
  }
});

el("btn-export-csv").addEventListener("click", () => {
  window.location.href = "/api/transactions/export";
});
el("btn-export-pdf").addEventListener("click", () => {
  window.location.href = "/api/transactions/statement";
});

el("btn-sessions").addEventListener("click", async () => {
  const { ok, data } = await apiFetch("/api/auth/sessions");
  if (ok) renderSessionsTable(data.sessions || []);
  setVisible(el("sessions-modal"), true);
});
el("btn-close-sessions").addEventListener("click", () => setVisible(el("sessions-modal"), false));

async function revokeBatchSessions(keepCurrent) {
  const { ok, data } = await apiFetch("/api/auth/sessions/revoke-all", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ keep_current: keepCurrent }),
  });
  if (!ok) {
    showToast(data.error || "Could not revoke sessions.", "err");
    return;
  }
  if (data.logged_out_self) {
    showLoginScreen();
    return;
  }
  renderDashboard(data.dashboard);
  showToast(`Revoked ${data.revoked_count} active session(s).`);
}

el("btn-revoke-others").addEventListener("click", () => revokeBatchSessions(true));
el("btn-revoke-all").addEventListener("click", () =>
  askConfirm("Logout All Devices", "This will terminate every active session including this browser. Continue?", () =>
    revokeBatchSessions(false)
  )
);

// Forgot Password OTP Flow
el("btn-open-forgot").addEventListener("click", () => {
  setVisible(el("login-form"), false);
  setVisible(el("forgot-pw-box"), true);
  setVisible(el("forgot-reset-form"), false);
  setVisible(el("fp-status"), false);
  setVisible(el("fp-error"), false);
});
el("btn-close-forgot").addEventListener("click", () => {
  setVisible(el("forgot-pw-box"), false);
  setVisible(el("login-form"), true);
});
el("forgot-request-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  setVisible(el("fp-status"), false);
  setVisible(el("fp-error"), false);
  const { ok, data } = await apiFetch("/api/auth/forgot-password", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: el("fp-email").value }),
  });
  if (!ok) {
    el("fp-error").textContent = data.error || "Could not request password reset.";
    setVisible(el("fp-error"), true);
    return;
  }
  el("fp-otp-hint").textContent = `Simulated SMS/Email Reset OTP: ${data.otp_preview} (valid ${data.expires_minutes} min)`;
  setVisible(el("forgot-reset-form"), true);
  el("fp-status").textContent = data.message;
  setVisible(el("fp-status"), true);
});
el("forgot-reset-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  setVisible(el("fp-error"), false);
  const { ok, data } = await apiFetch("/api/auth/reset-password", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email: el("fp-email").value,
      otp_code: el("fp-otp").value,
      new_password: el("fp-new-pw").value,
    }),
  });
  if (!ok) {
    el("fp-error").textContent = data.error || "Reset failed.";
    setVisible(el("fp-error"), true);
    return;
  }
  setVisible(el("forgot-pw-box"), false);
  setVisible(el("login-form"), true);
  el("login-email").value = el("fp-email").value;
  el("login-error").textContent = "";
  setVisible(el("login-error"), false);
  showToast(data.message);
});

el("btn-confirm-cancel").addEventListener("click", () => closeAllModals());
el("btn-confirm-no").addEventListener("click", () => closeAllModals());
el("btn-confirm-ok").addEventListener("click", async () => {
  const fn = pendingConfirmAction;
  setVisible(el("confirm-modal"), false);
  pendingConfirmAction = null;
  if (typeof fn === "function") await fn();
});

el("password-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  setVisible(el("pw-error"), false);
  const { ok, data } = await apiFetch("/api/auth/change-password", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      old_password: el("pw-old").value,
      new_password: el("pw-new").value,
    }),
  });
  if (!ok) {
    el("pw-error").textContent = data.error || "Password update failed.";
    setVisible(el("pw-error"), true);
    return;
  }
  setVisible(el("password-modal"), false);
  showToast("Password changed successfully.");
});

el("otp-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  setVisible(el("otp-error"), false);
  const txnId = el("otp-txn-id").value;
  const otpCode = el("otp-code-input").value.trim();
  const { ok, data } = await apiFetch(`/api/alerts/${txnId}/action`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action: "confirm_otp", otp_code: otpCode }),
  });
  if (!ok) {
    el("otp-error").textContent = data.error || "OTP verification failed.";
    setVisible(el("otp-error"), true);
    return;
  }
  setVisible(el("otp-modal"), false);
  renderDashboard(data.dashboard);
  renderAssessment(data.transaction);
  showToast(`Transaction ${txnId} verified & settled!`);
});

el("add-user-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  setVisible(el("add-error"), false);
  const role = el("add-role").value;
  const payload = {
    role,
    full_name: el("add-full-name").value,
    phone: el("add-phone").value,
    email: el("add-email").value,
    password: el("add-password").value,
    home_city: el("add-home-city").value,
    card_number: el("add-card-number").value,
    balance: Number(el("add-balance").value),
    avg_spend: Number(el("add-avg-spend").value),
    credit_limit: Number(el("add-credit-limit").value),
  };
  const { ok, data } = await apiFetch("/api/users", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!ok) {
    el("add-error").textContent = data.error || "Could not create account.";
    setVisible(el("add-error"), true);
    return;
  }
  setVisible(el("add-modal"), false);
  el("add-user-form").reset();
  el("add-balance").value = "50000";
  el("add-avg-spend").value = "3500";
  el("add-credit-limit").value = "150000";
  renderDashboard(data.dashboard);
  showToast(`${role === "admin" ? "Bank Admin" : "Customer"} account created: ${data.user.full_name}`);
});

el("edit-user-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const uid = el("edit-user-id").value;
  const role = el("edit-user-role").value;
  const payload = {
    full_name: el("edit-full-name").value,
    phone: el("edit-phone").value,
    home_city: el("edit-home-city").value,
  };
  if (role === "customer") {
    payload.balance = Number(el("edit-balance").value);
    payload.avg_spend = Number(el("edit-avg-spend").value);
    payload.credit_limit = Number(el("edit-credit-limit").value);
    payload.card_status = el("edit-card-status").value;
  }
  const { ok, data } = await apiFetch(`/api/users/${uid}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!ok) {
    el("edit-error").textContent = data.error || "Update failed.";
    setVisible(el("edit-error"), true);
    return;
  }
  setVisible(el("edit-modal"), false);
  renderDashboard(data.dashboard);
  showToast(`Updated ${role === "admin" ? "Bank Admin" : "Customer"} account: ${data.user.full_name}`);
});

el("transfer-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  setVisible(el("txf-error"), false);
  const { ok, data } = await apiFetch("/api/transfers", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      recipient: el("txf-recipient").value,
      amount: Number(el("txf-amount").value),
      location: el("txf-location").value,
      device: el("txf-device").value,
      hour: Number(el("txf-hour").value),
    }),
  });
  if (!ok) {
    el("txf-error").textContent = data.error || "Transfer failed.";
    setVisible(el("txf-error"), true);
    return;
  }
  renderDashboard(data.dashboard);
  renderAssessment(data.result);
  if (data.result.verdict === "Suspicious" && data.result.otp_preview) {
    el("otp-txn-id").value = data.result.id;
    el("otp-hint").textContent = `Simulated Bank SMS OTP: ${data.result.otp_preview}`;
    el("otp-code-input").value = "";
    setVisible(el("otp-error"), false);
    setVisible(el("otp-modal"), true);
  }
  showToast(`Transfer ${data.result.verdict}: ₹${data.result.amount.toLocaleString("en-IN")}`);
});

el("portal-view").addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn) return;
  const action = btn.dataset.action;

  if (action === "review") {
    const reqId = Number(btn.dataset.id);
    const decision = btn.dataset.decision;
    const { ok, data } = await apiFetch(`/api/requests/${reqId}/review`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision }),
    });
    if (!ok) {
      showToast(data.error || "Could not process request.", "err");
      await fetchDashboard();
      return;
    }
    renderDashboard(data.dashboard);
    showToast(`Request ${decision === "approve" ? "approved" : "rejected"} successfully.`);
  } else if (action === "edit") {
    openEditModal(Number(btn.dataset.id), btn.dataset.role);
  } else if (action === "card-status") {
    const uid = Number(btn.dataset.id);
    const status = btn.dataset.status;
    const { ok, data } = await apiFetch(`/api/users/${uid}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ card_status: status }),
    });
    if (!ok) {
      showToast(data.error || "Card status update failed.", "err");
      return;
    }
    renderDashboard(data.dashboard);
    showToast(`Card status updated to ${status}.`);
  } else if (action === "filter-customer") {
    el("filter-customer").value = btn.dataset.id;
    currentPage = 1;
    if (activeDashTab === "accounts") setDashboardTab("transactions");
    await fetchDashboard();
    el("transactions-section").scrollIntoView({ behavior: "smooth" });
  } else if (action === "delete-user") {
    const uid = Number(btn.dataset.id);
    const name = btn.dataset.name;
    askConfirm(
      "Delete Account",
      `Are you sure you want to permanently delete '${name}' and its associated records?`,
      async () => {
        const { ok, data } = await apiFetch(`/api/users/${uid}`, { method: "DELETE" });
        if (!ok) {
          showToast(data.error || "Delete failed.", "err");
          return;
        }
        renderDashboard(data.dashboard);
        showToast(`Account '${name}' deleted.`);
      }
    );
  } else if (action === "open-otp") {
    el("otp-txn-id").value = btn.dataset.id;
    const preview = btn.dataset.otp || "Check Notifications";
    el("otp-hint").textContent = `Simulated Bank SMS OTP for ${btn.dataset.id}: ${preview}`;
    el("otp-code-input").value = "";
    setVisible(el("otp-error"), false);
    setVisible(el("otp-modal"), true);
  } else if (action === "triage") {
    const txnId = btn.dataset.id;
    const triage = btn.dataset.triage;
    const { ok, data } = await apiFetch(`/api/alerts/${txnId}/action`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: triage }),
    });
    if (!ok) {
      showToast(data.error || "Action not permitted.", "err");
      return;
    }
    renderDashboard(data.dashboard);
    renderAssessment(data.transaction);
    showToast(`Transaction ${txnId} updated: ${data.transaction.alert_status}`);
  } else if (action === "delete-txn") {
    const txnId = btn.dataset.id;
    askConfirm("Delete Transaction", `Delete transaction record ${txnId}?`, async () => {
      const { ok, data } = await apiFetch(`/api/transactions/${txnId}`, { method: "DELETE" });
      if (!ok) {
        showToast(data.error || "Could not delete transaction.", "err");
        return;
      }
      renderDashboard(data.dashboard);
      showToast(`Transaction ${txnId} deleted.`);
    });
  } else if (action === "revoke-session") {
    const sid = btn.dataset.sid;
    const { ok, data } = await apiFetch(`/api/auth/sessions/${sid}`, { method: "DELETE" });
    if (!ok) {
      showToast(data.error || "Could not revoke session.", "err");
      return;
    }
    if (data.logged_out_self) {
      showLoginScreen();
      return;
    }
    renderDashboard(data.dashboard);
    showToast("Session revoked.");
  } else if (action === "remove-wl") {
    const wid = Number(btn.dataset.id);
    const { ok, data } = await apiFetch(`/api/customer/whitelist/${wid}`, { method: "DELETE" });
    if (!ok) {
      showToast(data.error || "Could not remove whitelist entry.", "err");
      return;
    }
    renderDashboard(data.dashboard);
    showToast("Whitelist entry removed.");
  } else if (action === "unlock-acct") {
    const ident = btn.dataset.id;
    const { ok, data } = await apiFetch("/api/admin/unlock-account", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: ident }),
    });
    if (!ok) {
      showToast(data.error || "Unlock failed.", "err");
      return;
    }
    renderDashboard(data.dashboard);
    showToast("Account lockout cleared.");
  }
});

el("sim-customer-id").addEventListener("change", updateSelectedCardPreview);

document.querySelectorAll(".preset-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    if (currentUser && currentUser.role === "super_admin" && !el("sim-customer-id").value) {
      el("txn-error").textContent = "Create or approve a Customer account first before running a simulation.";
      setVisible(el("txn-error"), true);
      showToast("No approved customers available yet.", "err");
      return;
    }
    let homeCity = currentUser ? currentUser.home_city : "Ahmedabad";
    if (currentUser && currentUser.role === "super_admin") {
      const cust = cachedCustomers.find((c) => String(c.id) === el("sim-customer-id").value);
      if (cust) homeCity = cust.home_city;
    }
    const presetMap = {
      normal: { amount: 2000, location: homeCity, frequency: "Normal", merchant: "Retail", device: "trusted", hour: 10 },
      attack: { amount: 85000, location: "International", frequency: "Very High", merchant: "Crypto", device: "new", hour: 12 },
      legit_big: { amount: 85000, location: homeCity, frequency: "Normal", merchant: "Electronics", device: "trusted", hour: 15 },
      velocity: { amount: 14500, location: "Delhi", frequency: "Very High", merchant: "Gaming", device: "new", hour: 2 },
    };
    const p = presetMap[btn.dataset.preset];
    if (!p) return;
    Object.entries(p).forEach(([k, v]) => {
      if (el(k)) el(k).value = v;
    });
    el("txn-form").requestSubmit();
  });
});

el("txn-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  setVisible(el("txn-error"), false);
  if (currentUser && currentUser.role === "super_admin" && !el("sim-customer-id").value) {
    el("txn-error").textContent = "Please create or approve a Customer account first.";
    setVisible(el("txn-error"), true);
    return;
  }

  const btn = el("btn-submit");
  btn.disabled = true;
  try {
    const payload = {
      amount: Number(el("amount").value),
      location: el("location").value,
      frequency: el("frequency").value,
      merchant: el("merchant").value,
      device: el("device").value,
      hour: Number(el("hour").value),
    };
    if (currentUser && currentUser.role === "super_admin") {
      payload.customer_id = Number(el("sim-customer-id").value);
    }
    const { ok, data } = await apiFetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!ok) {
      el("txn-error").textContent = data.error || "Transaction failed.";
      setVisible(el("txn-error"), true);
      return;
    }
    renderDashboard(data.dashboard);
    renderAssessment(data.result);
    if (currentUser.role === "customer" && data.result.verdict === "Suspicious" && data.result.otp_preview) {
      el("otp-txn-id").value = data.result.id;
      el("otp-hint").textContent = `Simulated Bank SMS OTP: ${data.result.otp_preview}`;
      el("otp-code-input").value = "";
      setVisible(el("otp-error"), false);
      setVisible(el("otp-modal"), true);
    }
    showToast(`Transaction analyzed: ${data.result.verdict} (Risk ${data.result.combined_risk}/100)`);
  } finally {
    btn.disabled = false;
  }
});

// Search, Filters & Pagination
el("txn-search").addEventListener("input", () => {
  currentPage = 1;
  fetchDashboard();
});
el("filter-customer").addEventListener("change", () => {
  currentPage = 1;
  fetchDashboard();
});
el("filter-verdict").addEventListener("change", () => {
  currentPage = 1;
  fetchDashboard();
});
el("btn-clear-filters").addEventListener("click", () => {
  el("txn-search").value = "";
  el("filter-customer").value = "";
  el("filter-verdict").value = "ALL";
  currentPage = 1;
  fetchDashboard();
});
el("btn-prev-page").addEventListener("click", () => {
  if (currentPage > 1) {
    currentPage -= 1;
    fetchDashboard();
  }
});
el("btn-next-page").addEventListener("click", () => {
  if (currentPage < totalPages) {
    currentPage += 1;
    fetchDashboard();
  }
});

// Bulk CSV Scanner
el("btn-load-sample-csv").addEventListener("click", () => {
  el("bulk-csv-input").value =
    "customer_email,amount,location,frequency,merchant,device,hour\n" +
    "user1@bank.in,1800,Ahmedabad,Normal,Retail,trusted,11\n" +
    "user2@bank.in,92000,International,Very High,Crypto,new,2\n" +
    "user3@bank.in,45000,Mumbai,High,Electronics,new,23";
});
el("btn-upload-csv").addEventListener("click", () => el("bulk-csv-file").click());
el("bulk-csv-file").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  el("bulk-csv-input").value = await file.text();
});
el("btn-run-bulk").addEventListener("click", async () => {
  const csvText = el("bulk-csv-input").value.trim();
  if (!csvText) {
    showToast("Paste CSV rows or upload a .csv file first.", "err");
    return;
  }
  const { ok, data } = await apiFetch("/api/bulk-scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ csv_text: csvText }),
  });
  if (!ok) {
    showToast(data.error || "Bulk scan failed.", "err");
    return;
  }
  const s = data.scan;
  el("bulk-summary").textContent = `Scanned ${s.total} rows — Genuine: ${s.genuine}, Suspicious: ${s.suspicious}, Fraud: ${s.fraud}`;
  el("bulk-results-body").innerHTML = s.rows
    .map((r) => {
      const st = verdictStyle(r.verdict);
      return `
      <tr>
        <td>#${r.row}</td>
        <td>${escapeHtml(r.cardholder)}</td>
        <td>${formatINR(r.amount)}</td>
        <td>${escapeHtml(r.location)}</td>
        <td>${r.ml_probability}%</td>
        <td>${r.combined_risk}/100</td>
        <td><span class="pill ${st.pillClass}">${escapeHtml(r.verdict)}</span></td>
      </tr>`;
    })
    .join("");
  renderDashboard(data.dashboard);
  showToast(`Batch scan complete: ${s.fraud} fraud, ${s.suspicious} suspicious out of ${s.total}.`);
});

el("btn-rotate-key").addEventListener("click", async () => {
  const { ok, data } = await apiFetch("/api/admin/rotate-api-key", { method: "POST" });
  if (!ok) {
    showToast(data.error || "Failed to rotate API key.", "err");
    return;
  }
  renderDashboard(data.dashboard);
  showToast(`Core Banking API Key rotated: ${data.api_key}`);
});

el("btn-retrain").addEventListener("click", async () => {
  const btn = el("btn-retrain");
  btn.disabled = true;
  btn.textContent = "Retraining...";
  try {
    const { ok, data } = await apiFetch("/api/admin/retrain", { method: "POST" });
    if (!ok) {
      showToast(data.error || "Retrain failed.", "err");
      return;
    }
    renderDashboard(data.dashboard);
    showToast(`ML Model retrained (Accuracy: ${data.metrics.accuracy}%, Feedback rows: ${data.metrics.feedback_samples_used}).`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Retrain ML";
  }
});

el("btn-reset").addEventListener("click", () => {
  askConfirm(
    "Reset System Database",
    "This will remove all added Admins, Customers, Requests, and Transactions and restore only the single Super Admin account. Continue?",
    async () => {
      const { ok, data } = await apiFetch("/api/admin/reset", { method: "POST" });
      if (!ok) {
        showToast(data.error || "System reset failed.", "err");
        return;
      }
      el("filter-customer").value = "";
      el("filter-verdict").value = "ALL";
      el("txn-search").value = "";
      currentPage = 1;
      renderDashboard(data.dashboard);
      showToast("System reset to clean single Super Admin state.");
    }
  );
});

// Customer Card Controls & Trusted Whitelist
el("btn-save-card-controls")?.addEventListener("click", async () => {
  const { ok, data } = await apiFetch("/api/customer/card-controls", {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      card_status: el("ctrl-card-frozen").checked ? "Frozen" : "Active",
      online_enabled: el("ctrl-online-enabled").checked,
      intl_enabled: el("ctrl-intl-enabled").checked,
      daily_spend_limit: Number(el("ctrl-daily-limit").value),
    }),
  });
  if (!ok) {
    showToast(data.error || "Could not update card controls.", "err");
    return;
  }
  renderDashboard(data.dashboard);
  showToast("Card controls & spend cap saved.");
});

el("whitelist-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const { ok, data } = await apiFetch("/api/customer/whitelist", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      entry_type: el("wl-type").value,
      entry_value: el("wl-value").value,
    }),
  });
  if (!ok) {
    showToast(data.error || "Could not add trusted entry.", "err");
    return;
  }
  el("wl-value").value = "";
  renderDashboard(data.dashboard);
  showToast("Added to trusted whitelist.");
});

// Super Admin: Risk Thresholds, Custom CSV Training, Alert Channels & DB Backup/Restore
el("cfg-otp-thr")?.addEventListener("input", () => {
  el("lbl-otp-thr").textContent = el("cfg-otp-thr").value;
});
el("cfg-blk-thr")?.addEventListener("input", () => {
  el("lbl-blk-thr").textContent = el("cfg-blk-thr").value;
});
el("cfg-ml-weight")?.addEventListener("input", () => {
  const w = Number(el("cfg-ml-weight").value);
  el("lbl-ml-weight").textContent = `${w}%`;
  el("lbl-rule-weight").textContent = `${100 - w}%`;
});

el("risk-config-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const rules = {};
  document.querySelectorAll(".rule-toggle").forEach((cb) => {
    rules[cb.dataset.rule] = cb.checked;
  });
  const { ok, data } = await apiFetch("/api/admin/risk-config", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      otp_threshold: Number(el("cfg-otp-thr").value),
      block_threshold: Number(el("cfg-blk-thr").value),
      ml_weight: Number(el("cfg-ml-weight").value) / 100,
      rules,
    }),
  });
  if (!ok) {
    showToast(data.error || "Failed to save risk config.", "err");
    return;
  }
  renderDashboard(data.dashboard);
  showToast("Fraud risk thresholds & rules updated live.");
});

el("btn-load-sample-ml")?.addEventListener("click", () => {
  const rows = ["amount,avg_spend,home_city,location,frequency,merchant,device,hour,label"];
  for (let i = 0; i < 15; i += 1) {
    rows.push(`${1200 + i * 250},2500,Ahmedabad,Ahmedabad,Normal,Retail,trusted,${10 + (i % 10)},0`);
  }
  for (let i = 0; i < 15; i += 1) {
    rows.push(`${55000 + i * 3500},2500,Ahmedabad,International,Very High,Crypto,new,${i % 5},1`);
  }
  el("custom-ml-input").value = rows.join("\n");
});
el("btn-upload-ml-csv")?.addEventListener("click", () => el("custom-ml-file").click());
el("custom-ml-file")?.addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  el("custom-ml-input").value = await file.text();
});
el("btn-train-custom-ml")?.addEventListener("click", async () => {
  const csvText = el("custom-ml-input").value.trim();
  if (!csvText) {
    showToast("Paste or upload a labeled CSV dataset first.", "err");
    return;
  }
  const btn = el("btn-train-custom-ml");
  btn.disabled = true;
  btn.textContent = "Training...";
  try {
    const { ok, data } = await apiFetch("/api/admin/train-custom", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ csv_text: csvText }),
    });
    if (!ok) {
      showToast(data.error || "Custom training failed.", "err");
      return;
    }
    renderDashboard(data.dashboard);
    showToast(`Trained on custom dataset (Acc: ${data.metrics.accuracy}%, AUC: ${data.metrics.roc_auc}%).`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Train & Compare Models";
  }
});

el("alert-channels-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const { ok, data } = await apiFetch("/api/admin/alert-channels", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      webhook_enabled: el("ch-webhook-enabled").checked,
      webhook_url: el("ch-webhook-url").value,
      smtp_enabled: el("ch-smtp-enabled").checked,
      smtp_host: el("ch-smtp-host").value,
      smtp_port: Number(el("ch-smtp-port").value || 587),
      smtp_user: el("ch-smtp-user").value,
      smtp_password: el("ch-smtp-pass").value,
      smtp_from: el("ch-smtp-from").value,
    }),
  });
  if (!ok) {
    showToast(data.error || "Failed to save alert channels.", "err");
    return;
  }
  el("ch-smtp-pass").value = "";
  renderDashboard(data.dashboard);
  showToast("SMTP / Webhook alert channels saved.");
});

async function testAlertChannel(channel) {
  const { ok, data } = await apiFetch("/api/admin/alert-channels/test", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ channel }),
  });
  showToast(ok ? `${channel.toUpperCase()} test succeeded: ${data.message}` : (data.error || "Test failed"), ok ? "ok" : "err");
}
el("btn-test-webhook")?.addEventListener("click", () => testAlertChannel("webhook"));
el("btn-test-smtp")?.addEventListener("click", () => testAlertChannel("smtp"));

el("btn-db-backup")?.addEventListener("click", () => {
  window.location.href = "/api/admin/backup";
});
el("btn-db-restore")?.addEventListener("click", () => el("restore-db-file").click());
el("restore-db-file")?.addEventListener("change", (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  askConfirm("Restore SQLite Backup", `Restore database from '${file.name}'? Current state will be replaced.`, async () => {
    const fd = new FormData();
    fd.append("backup_file", file);
    const { ok, data } = await apiFetch("/api/admin/restore", { method: "POST", body: fd });
    e.target.value = "";
    if (!ok) {
      showToast(data.error || "Restore failed.", "err");
      return;
    }
    renderDashboard(data.dashboard);
    showToast("SQLite database restored cleanly.");
  });
});

// Theme Switcher Pills (persisted in localStorage)
function applyThemeChoice(themeName) {
  if (themeName === "aurora") {
    document.documentElement.removeAttribute("data-theme");
  } else {
    document.documentElement.setAttribute("data-theme", themeName);
  }
  localStorage.setItem("sb_theme", themeName);
  document.querySelectorAll(".theme-pill").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.themeChoice === themeName);
  });
}

applyThemeChoice(localStorage.getItem("sb_theme") || "aurora");
document.querySelectorAll(".theme-pill").forEach((btn) => {
  btn.addEventListener("click", () => applyThemeChoice(btn.dataset.themeChoice));
});

(async function init() {
  const { ok, data } = await apiFetch("/api/auth/me");
  if (ok && data.authenticated) {
    currentUser = data.user;
    await fetchDashboard();
  } else {
    showLoginScreen();
  }
})();
