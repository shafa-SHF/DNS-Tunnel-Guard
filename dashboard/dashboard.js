const API_BASE_URL = "http://127.0.0.1:5000/api/dns-queries";
const TUNNEL_PRONE_TYPES = new Set(["TXT", "NULL", "CNAME"]);

const state = {
  queries: [],
  statusFilter: "all",
  recordTypeFilter: "ALL",
  searchText: "",
  limit: 50,
  refreshIntervalMs: 5000,
  chartBucketMode: "auto",
  timerId: null,
  toastTimerId: null,
  chart: null,
  selectedQuery: null,
};

const els = {
  apiStatus: document.getElementById("api-status"),
  apiStatusText: document.getElementById("api-status-text"),
  errorBanner: document.getElementById("error-banner"),
  errorMessage: document.getElementById("error-message"),
  refreshInterval: document.getElementById("refresh-interval"),
  refreshBtn: document.getElementById("refresh-btn"),
  kpiTotal: document.getElementById("kpi-total"),
  kpiTotalSub: document.getElementById("kpi-total-sub"),
  kpiSuspicious: document.getElementById("kpi-suspicious"),
  kpiSuspiciousRate: document.getElementById("kpi-suspicious-rate"),
  kpiNormal: document.getElementById("kpi-normal"),
  kpiNormalRate: document.getElementById("kpi-normal-rate"),
  kpiPeakEntropy: document.getElementById("kpi-peak-entropy"),
  kpiPeakSub: document.getElementById("kpi-peak-sub"),
  chartCanvas: document.getElementById("query-volume-chart"),
  chartSubtitle: document.getElementById("chart-subtitle"),
  chartBucketSelect: document.getElementById("chart-bucket-select"),
  chartEmpty: document.getElementById("chart-empty"),
  tabCountAll: document.getElementById("tab-count-all"),
  tabCountSuspicious: document.getElementById("tab-count-suspicious"),
  tabCountNormal: document.getElementById("tab-count-normal"),
  filterTabs: document.querySelectorAll(".filter-tab"),
  searchInput: document.getElementById("search-input"),
  recordTypeFilter: document.getElementById("record-type-filter"),
  limitSelect: document.getElementById("limit-select"),
  exportCsvBtn: document.getElementById("export-csv-btn"),
  exportJsonBtn: document.getElementById("export-json-btn"),
  tbody: document.getElementById("queries-tbody"),
  showingSummary: document.getElementById("showing-summary"),
  lastUpdated: document.getElementById("last-updated"),
  detailModal: document.getElementById("detail-modal"),
  modalCard: document.getElementById("modal-card"),
  modalStatusBadge: document.getElementById("modal-status-badge"),
  modalStatusLabel: document.getElementById("modal-status-label"),
  modalSyncBadge: document.getElementById("modal-sync-badge"),
  modalTitle: document.getElementById("modal-title"),
  modalCloseBtn: document.getElementById("modal-close-btn"),
  modalDoneBtn: document.getElementById("modal-done-btn"),
  modalCopyDomain: document.getElementById("modal-copy-domain"),
  modalDomain: document.getElementById("modal-domain"),
  modalSubdomain: document.getElementById("modal-subdomain"),
  modalBaseDomain: document.getElementById("modal-base-domain"),
  modalRiskPill: document.getElementById("modal-risk-pill"),
  modalAnomalyPct: document.getElementById("modal-anomaly-pct"),
  modalAnomalyDecimal: document.getElementById("modal-anomaly-decimal"),
  modalAnomalyBar: document.getElementById("modal-anomaly-bar"),
  modalReasonsCount: document.getElementById("modal-reasons-count"),
  modalReasonsList: document.getElementById("modal-reasons-list"),
  modalEntropyValue: document.getElementById("modal-entropy-value"),
  modalLengthValue: document.getElementById("modal-length-value"),
  modalClientIp: document.getElementById("modal-client-ip"),
  modalRecordType: document.getElementById("modal-record-type"),
  modalTimestamp: document.getElementById("modal-timestamp"),
  modalEncodingHint: document.getElementById("modal-encoding-hint"),
  modalUniqueChars: document.getElementById("modal-unique-chars"),
  modalHostActivity: document.getElementById("modal-host-activity"),
  modalFilterIpBtn: document.getElementById("modal-filter-ip-btn"),
  toast: document.getElementById("toast"),
};

function setApiStatus(status, label) {
  els.apiStatus.className = `status-pill status-${status}`;
  els.apiStatusText.textContent = label;
}

function showError(message) {
  els.errorMessage.textContent = message;
  els.errorBanner.classList.remove("hidden");
}

function hideError() {
  els.errorBanner.classList.add("hidden");
}

function showToast(message) {
  els.toast.textContent = message;
  els.toast.classList.remove("hidden");
  if (state.toastTimerId !== null) {
    clearTimeout(state.toastTimerId);
  }
  state.toastTimerId = setTimeout(() => {
    els.toast.classList.add("hidden");
    state.toastTimerId = null;
  }, 2600);
}

function formatTimestamp(isoString) {
  if (!isoString) return "--";
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return isoString;
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function splitDomainParts(domain) {
  const cleaned = String(domain || "").trim().replace(/\.+$/, "");
  const labels = cleaned.split(".").filter(Boolean);
  if (labels.length <= 2) {
    return { subdomain: "", baseDomain: cleaned || "--" };
  }
  return {
    subdomain: labels.slice(0, -2).join("."),
    baseDomain: labels.slice(-2).join("."),
  };
}

function detectEncodingHint(subdomain) {
  if (!subdomain) return "None (empty subdomain)";
  const stripped = subdomain.replace(/[.\-_]/g, "");
  if (!stripped) return "Punctuation only";
  if (/^[0-9a-f]+$/i.test(stripped) && stripped.length >= 12) {
    return "Hexadecimal-encoded payload";
  }
  if (/^[A-Z2-7]+$/i.test(stripped) && stripped.length >= 16) {
    return "Base32-like payload";
  }
  if (/^[A-Za-z0-9+/=]+$/.test(stripped) && /[A-Z]/.test(stripped) && /[a-z]/.test(stripped) && /[0-9]/.test(stripped)) {
    return "Mixed-case Base64-like payload";
  }
  if (/^[a-z0-9]+$/i.test(stripped) && /[0-9]/.test(stripped) && stripped.length >= 16) {
    return "High-entropy alphanumeric payload";
  }
  return "Irregular / custom label pattern";
}

function updateKpis(queries) {
  const total = queries.length;
  const suspiciousCount = queries.filter((q) => Boolean(q.is_suspicious)).length;
  const normalCount = total - suspiciousCount;
  const suspiciousPct = total > 0 ? ((suspiciousCount / total) * 100).toFixed(1) : "0.0";
  const normalPct = total > 0 ? ((normalCount / total) * 100).toFixed(1) : "0.0";

  let peakEntropy = 0;
  let peakDomain = "";
  for (const q of queries) {
    const val = Number(q.shannon_entropy) || 0;
    if (val > peakEntropy) {
      peakEntropy = val;
      peakDomain = q.query_domain || "";
    }
  }

  els.kpiTotal.textContent = String(total);
  els.kpiTotalSub.textContent = `Showing latest window (limit ${state.limit})`;

  els.kpiSuspicious.textContent = String(suspiciousCount);
  els.kpiSuspiciousRate.textContent = `${suspiciousPct}% of fetched queries`;

  els.kpiNormal.textContent = String(normalCount);
  els.kpiNormalRate.textContent = `${normalPct}% of fetched queries`;

  els.kpiPeakEntropy.textContent = total > 0 ? peakEntropy.toFixed(4) : "0.0000";
  els.kpiPeakSub.textContent = peakDomain
    ? `Highest: ${peakDomain.length > 28 ? peakDomain.slice(0, 28) + "..." : peakDomain}`
    : "Evaluated dynamically per batch";

  els.tabCountAll.textContent = String(total);
  els.tabCountSuspicious.textContent = String(suspiciousCount);
  els.tabCountNormal.textContent = String(normalCount);
}

/* --------------------------------------------------------------------------
 * Real-Time Query Volume Line Chart (Chart.js)
 * -------------------------------------------------------------------------- */

function resolveBucketUnit(timestampsMs) {
  if (state.chartBucketMode !== "auto") {
    return state.chartBucketMode;
  }
  if (timestampsMs.length < 2) {
    return "minute";
  }
  const spanMs = Math.max(...timestampsMs) - Math.min(...timestampsMs);
  if (spanMs <= 2 * 60 * 1000) return "second";
  if (spanMs <= 3 * 60 * 60 * 1000) return "minute";
  return "hour";
}

function getBucketInfo(date, unit) {
  const bucketDate = new Date(date.getTime());
  if (unit === "second") {
    bucketDate.setMilliseconds(0);
    return {
      key: bucketDate.getTime(),
      label: bucketDate.toLocaleTimeString(undefined, {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      }),
    };
  }
  if (unit === "minute") {
    bucketDate.setSeconds(0, 0);
    return {
      key: bucketDate.getTime(),
      label: bucketDate.toLocaleTimeString(undefined, {
        hour: "2-digit",
        minute: "2-digit",
      }),
    };
  }
  bucketDate.setMinutes(0, 0, 0);
  return {
    key: bucketDate.getTime(),
    label: bucketDate.toLocaleString(undefined, {
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    }),
  };
}

function buildTimeSeries(queries) {
  const valid = [];
  for (const q of queries) {
    if (!q.timestamp) continue;
    const d = new Date(q.timestamp);
    if (!Number.isNaN(d.getTime())) {
      valid.push({ date: d, suspicious: Boolean(q.is_suspicious) });
    }
  }

  if (valid.length === 0) {
    return { labels: [], totalData: [], suspiciousData: [], unit: "minute" };
  }

  const unit = resolveBucketUnit(valid.map((v) => v.date.getTime()));
  const buckets = new Map();

  for (const item of valid) {
    const { key, label } = getBucketInfo(item.date, unit);
    if (!buckets.has(key)) {
      buckets.set(key, { key, label, total: 0, suspicious: 0 });
    }
    const entry = buckets.get(key);
    entry.total += 1;
    if (item.suspicious) entry.suspicious += 1;
  }

  const sorted = Array.from(buckets.values()).sort((a, b) => a.key - b.key);
  return {
    labels: sorted.map((b) => b.label),
    totalData: sorted.map((b) => b.total),
    suspiciousData: sorted.map((b) => b.suspicious),
    unit,
  };
}

function updateVolumeChart(queries) {
  if (typeof Chart === "undefined") {
    els.chartEmpty.textContent = "Chart.js failed to load (check internet connection).";
    els.chartEmpty.classList.remove("hidden");
    return;
  }

  const series = buildTimeSeries(queries);
  const unitLabels = { second: "per second", minute: "per minute", hour: "per hour" };
  els.chartSubtitle.textContent = `Total vs. suspicious DNS queries grouped ${unitLabels[series.unit] || "over time"}`;

  if (series.labels.length === 0) {
    els.chartEmpty.textContent = "No timestamped queries available to plot yet.";
    els.chartEmpty.classList.remove("hidden");
    if (state.chart) {
      state.chart.data.labels = [];
      state.chart.data.datasets[0].data = [];
      state.chart.data.datasets[1].data = [];
      state.chart.update("none");
    }
    return;
  }

  els.chartEmpty.classList.add("hidden");

  if (!state.chart) {
    const ctx = els.chartCanvas.getContext("2d");
    const totalGradient = ctx.createLinearGradient(0, 0, 0, 220);
    totalGradient.addColorStop(0, "rgba(56, 189, 248, 0.30)");
    totalGradient.addColorStop(1, "rgba(56, 189, 248, 0.0)");

    const suspiciousGradient = ctx.createLinearGradient(0, 0, 0, 220);
    suspiciousGradient.addColorStop(0, "rgba(239, 68, 68, 0.28)");
    suspiciousGradient.addColorStop(1, "rgba(239, 68, 68, 0.0)");

    state.chart = new Chart(ctx, {
      type: "line",
      data: {
        labels: series.labels,
        datasets: [
          {
            label: "Total Queries",
            data: series.totalData,
            borderColor: "#38bdf8",
            backgroundColor: totalGradient,
            borderWidth: 2,
            fill: true,
            tension: 0.3,
            pointRadius: 3,
            pointHoverRadius: 5,
            pointBackgroundColor: "#38bdf8",
          },
          {
            label: "Suspicious Queries",
            data: series.suspiciousData,
            borderColor: "#ef4444",
            backgroundColor: suspiciousGradient,
            borderWidth: 2,
            fill: true,
            tension: 0.3,
            pointRadius: 3.5,
            pointHoverRadius: 6,
            pointBackgroundColor: "#ef4444",
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: {
          mode: "index",
          intersect: false,
        },
        plugins: {
          legend: {
            position: "top",
            align: "end",
            labels: {
              color: "#cbd5e1",
              usePointStyle: true,
              boxWidth: 8,
              padding: 16,
              font: { size: 12 },
            },
          },
          tooltip: {
            backgroundColor: "#0f172a",
            titleColor: "#f1f5f9",
            bodyColor: "#cbd5e1",
            borderColor: "#334155",
            borderWidth: 1,
            padding: 10,
          },
        },
        scales: {
          x: {
            ticks: {
              color: "#94a3b8",
              maxRotation: 0,
              autoSkipPadding: 14,
              font: { size: 11 },
            },
            grid: {
              color: "rgba(148, 163, 184, 0.08)",
            },
          },
          y: {
            beginAtZero: true,
            ticks: {
              color: "#94a3b8",
              precision: 0,
              font: { size: 11 },
            },
            grid: {
              color: "rgba(148, 163, 184, 0.10)",
            },
          },
        },
      },
    });
  } else {
    state.chart.data.labels = series.labels;
    state.chart.data.datasets[0].data = series.totalData;
    state.chart.data.datasets[1].data = series.suspiciousData;
    state.chart.update("none");
  }
}

/* --------------------------------------------------------------------------
 * Filtering & Table Rendering
 * -------------------------------------------------------------------------- */

function getFilteredQueries() {
  const search = state.searchText.trim().toLowerCase();

  return state.queries.filter((q) => {
    if (state.statusFilter === "suspicious" && !q.is_suspicious) return false;
    if (state.statusFilter === "normal" && q.is_suspicious) return false;

    if (
      state.recordTypeFilter !== "ALL" &&
      String(q.record_type || "").toUpperCase() !== state.recordTypeFilter
    ) {
      return false;
    }

    if (search) {
      const haystack = `${q.query_domain || ""} ${q.client_ip || ""} ${q.record_type || ""}`.toLowerCase();
      if (!haystack.includes(search)) return false;
    }

    return true;
  });
}

function createTextCell(text, className = "") {
  const td = document.createElement("td");
  if (className) td.className = className;
  td.textContent = text;
  return td;
}

function renderTable() {
  const filtered = getFilteredQueries();
  els.tbody.textContent = "";

  els.exportCsvBtn.disabled = filtered.length === 0;
  els.exportJsonBtn.disabled = filtered.length === 0;

  if (filtered.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 8;
    td.className = "empty-cell";
    td.textContent =
      state.queries.length === 0
        ? "No DNS queries recorded in PostgreSQL yet."
        : "No records match your current filters.";
    tr.appendChild(td);
    els.tbody.appendChild(tr);
  } else {
    const fragment = document.createDocumentFragment();

    for (const q of filtered) {
      const tr = document.createElement("tr");
      const suspicious = Boolean(q.is_suspicious);
      const anomalyScore =
        typeof q.anomaly_score === "number" && !Number.isNaN(q.anomaly_score)
          ? q.anomaly_score
          : null;

      tr.classList.add("row-clickable");
      if (suspicious) {
        tr.classList.add("row-suspicious");
      }
      tr.tabIndex = 0;
      tr.setAttribute("role", "button");
      tr.setAttribute("title", "Click to inspect live anomaly score and detection reasons");
      tr.addEventListener("click", () => openRecordModal(q));
      tr.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          openRecordModal(q);
        }
      });

      // Status badge + Inspect button cell
      const statusTd = document.createElement("td");
      const statusInner = document.createElement("div");
      statusInner.className = "status-cell-inner";

      const badge = document.createElement("span");
      badge.className = suspicious ? "badge badge-suspicious" : "badge badge-normal";
      const dot = document.createElement("span");
      dot.className = "badge-dot";
      badge.appendChild(dot);
      badge.appendChild(document.createTextNode(suspicious ? "SUSPICIOUS" : "NORMAL"));

      const inspectBtn = document.createElement("button");
      inspectBtn.type = "button";
      inspectBtn.className = "inspect-btn";
      inspectBtn.textContent = "Inspect";
      inspectBtn.setAttribute("aria-label", `Inspect query ${q.query_id ?? ""}`);
      inspectBtn.addEventListener("click", (event) => {
        event.stopPropagation();
        openRecordModal(q);
      });

      statusInner.appendChild(badge);
      statusInner.appendChild(inspectBtn);
      statusTd.appendChild(statusInner);
      tr.appendChild(statusTd);

      // Query ID
      tr.appendChild(createTextCell(String(q.query_id ?? "--"), "mono"));

      // Timestamp
      const tsTd = createTextCell(formatTimestamp(q.timestamp), "mono");
      if (q.timestamp) tsTd.title = q.timestamp;
      tr.appendChild(tsTd);

      // Client IP
      tr.appendChild(createTextCell(String(q.client_ip ?? "--"), "mono"));

      // Record Type
      const typeTd = document.createElement("td");
      const recType = String(q.record_type || "--").toUpperCase();
      const typeTag = document.createElement("span");
      typeTag.className = TUNNEL_PRONE_TYPES.has(recType) ? "type-tag type-tag-alert" : "type-tag";
      typeTag.textContent = recType;
      typeTd.appendChild(typeTag);
      tr.appendChild(typeTd);

      // Query Domain (safe textContent prevents XSS from untrusted DNS names)
      tr.appendChild(createTextCell(String(q.query_domain ?? "--"), "mono domain-cell"));

      // Subdomain Length
      const subLen = Number(q.subdomain_length) || 0;
      const lenClass = suspicious ? "mono metric-high" : "mono";
      tr.appendChild(createTextCell(String(subLen), lenClass));

      // Shannon Entropy with visual meter bar
      const entropy = Number(q.shannon_entropy) || 0;
      const entropyTd = document.createElement("td");
      entropyTd.className = "entropy-cell";

      const meter = document.createElement("div");
      meter.className = "entropy-meter";

      const valueSpan = document.createElement("span");
      valueSpan.className = suspicious ? "mono metric-high" : "mono";
      valueSpan.textContent = entropy.toFixed(4);

      const bar = document.createElement("div");
      bar.className = "entropy-bar";
      const fill = document.createElement("div");
      const fillPct = Math.min(100, Math.max(0, (entropy / 6.0) * 100));
      let fillClass = "fill-low";
      if (suspicious) {
        fillClass = "fill-high";
      } else if (anomalyScore !== null && anomalyScore >= 0.35) {
        fillClass = "fill-mid";
      }
      fill.className = `entropy-fill ${fillClass}`;
      fill.style.width = `${fillPct}%`;

      bar.appendChild(fill);
      meter.appendChild(valueSpan);
      meter.appendChild(bar);
      entropyTd.appendChild(meter);
      tr.appendChild(entropyTd);

      fragment.appendChild(tr);
    }

    els.tbody.appendChild(fragment);
  }

  els.showingSummary.textContent = `Showing ${filtered.length} of ${state.queries.length} loaded records — click any row or Inspect for live anomaly details`;
}

/* --------------------------------------------------------------------------
 * Record Inspection Modal (Live anomaly_score & detection_reasons)
 * -------------------------------------------------------------------------- */

function parseAnomalyScore(record) {
  if (record == null || record.anomaly_score === null || record.anomaly_score === undefined || record.anomaly_score === "") {
    return null;
  }
  const num = Number(record.anomaly_score);
  if (Number.isNaN(num)) return null;
  return Math.max(0, Math.min(1, num));
}

function normalizeReasons(rawReasons) {
  if (Array.isArray(rawReasons)) {
    return rawReasons.map((r) => String(r).trim()).filter(Boolean);
  }
  if (typeof rawReasons === "string" && rawReasons.trim()) {
    try {
      const parsed = JSON.parse(rawReasons);
      if (Array.isArray(parsed)) {
        return parsed.map((r) => String(r).trim()).filter(Boolean);
      }
    } catch {
      return [rawReasons.trim()];
    }
  }
  return [];
}

function populateRecordModal(record) {
  state.selectedQuery = record;

  const suspicious = Boolean(record.is_suspicious);
  const domain = String(record.query_domain || "--");
  const { subdomain, baseDomain } = splitDomainParts(domain);
  const entropy = Number(record.shannon_entropy) || 0;
  const subLen = Number(record.subdomain_length) || 0;
  const recType = String(record.record_type || "--").toUpperCase();
  const clientIp = String(record.client_ip || "--");
  const anomalyScore = parseAnomalyScore(record);
  const reasons = normalizeReasons(record.detection_reasons);

  // Header status styling adapts cleanly to suspicious vs normal records
  els.modalCard.className = `modal-card ${suspicious ? "modal-card-suspicious" : "modal-card-normal"}`;
  els.modalStatusBadge.className = suspicious ? "badge badge-suspicious" : "badge badge-normal";
  els.modalStatusLabel.textContent = suspicious ? "SUSPICIOUS ALERT" : "NORMAL QUERY";
  els.modalTitle.textContent = `Query #${record.query_id ?? "--"}`;

  // Domain breakdown
  els.modalDomain.textContent = domain;
  els.modalSubdomain.textContent = subdomain || "(none)";
  els.modalSubdomain.className = `mono ${suspicious ? "text-danger" : ""}`;
  els.modalBaseDomain.textContent = baseDomain;

  // Dynamic anomaly score formatting (percentage + decimal + visual meter)
  if (anomalyScore === null) {
    els.modalAnomalyPct.textContent = "Unavailable";
    els.modalAnomalyPct.className = "anomaly-score-pct mono";
    els.modalAnomalyDecimal.textContent = "Score: --";
    els.modalRiskPill.textContent = "NO SCORE";
    els.modalRiskPill.className = "rule-pill rule-ok";
    els.modalAnomalyBar.style.width = "0%";
    els.modalAnomalyBar.className = "entropy-fill fill-low";
  } else {
    const pct = anomalyScore * 100;
    els.modalAnomalyPct.textContent = `${pct.toFixed(1)}%`;
    els.modalAnomalyDecimal.textContent = `Score: ${anomalyScore.toFixed(4)} / 1.0000`;
    els.modalAnomalyBar.style.width = `${Math.min(100, Math.max(0, pct))}%`;

    if (suspicious || anomalyScore >= 0.7) {
      els.modalRiskPill.textContent = "HIGH RISK";
      els.modalRiskPill.className = "rule-pill rule-exceeded";
      els.modalAnomalyPct.className = "anomaly-score-pct mono text-danger";
      els.modalAnomalyBar.className = "entropy-fill fill-high";
    } else if (anomalyScore >= 0.45) {
      els.modalRiskPill.textContent = "ELEVATED";
      els.modalRiskPill.className = "rule-pill rule-elevated";
      els.modalAnomalyPct.className = "anomaly-score-pct mono text-warning";
      els.modalAnomalyBar.className = "entropy-fill fill-mid";
    } else {
      els.modalRiskPill.textContent = "LOW RISK";
      els.modalRiskPill.className = "rule-pill rule-ok";
      els.modalAnomalyPct.className = "anomaly-score-pct mono text-safe";
      els.modalAnomalyBar.className = "entropy-fill fill-low";
    }
  }

  // Detection reasons list with clean fallback when empty/unavailable
  els.modalReasonsList.textContent = "";
  els.modalReasonsCount.textContent = String(reasons.length);
  els.modalReasonsCount.className = reasons.length > 0 ? "tab-badge badge-danger" : "tab-badge";

  if (reasons.length === 0) {
    const li = document.createElement("li");
    li.className = "reasons-empty";
    li.textContent = suspicious
      ? "Flagged as suspicious, but no detailed detection reasons are available for this record."
      : "No anomaly signals triggered — this query falls within the dynamic traffic baseline.";
    els.modalReasonsList.appendChild(li);
  } else {
    for (const reason of reasons) {
      const li = document.createElement("li");
      li.className = "reason-item";

      const bullet = document.createElement("span");
      bullet.className = "reason-bullet";
      bullet.setAttribute("aria-hidden", "true");

      const textSpan = document.createElement("span");
      textSpan.textContent = reason;

      li.appendChild(bullet);
      li.appendChild(textSpan);
      els.modalReasonsList.appendChild(li);
    }
  }

  // Forensic & lexical details
  els.modalEntropyValue.textContent = `${entropy.toFixed(4)} bits`;
  els.modalLengthValue.textContent = `${subLen} chars`;
  els.modalClientIp.textContent = clientIp;
  els.modalRecordType.textContent = TUNNEL_PRONE_TYPES.has(recType)
    ? `${recType} (commonly used in DNS tunneling)`
    : recType;
  els.modalTimestamp.textContent = `${formatTimestamp(record.timestamp)}${record.timestamp ? ` (${record.timestamp})` : ""}`;
  els.modalEncodingHint.textContent = detectEncodingHint(subdomain);

  const uniqueChars = new Set(subdomain).size;
  const uniqueRatio = subdomain.length > 0 ? Math.round((uniqueChars / subdomain.length) * 100) : 0;
  els.modalUniqueChars.textContent = `${uniqueChars} / ${subdomain.length} (${uniqueRatio}% unique)`;

  const sameHost = state.queries.filter((q) => q.client_ip === record.client_ip);
  const sameHostSuspicious = sameHost.filter((q) => Boolean(q.is_suspicious)).length;
  els.modalHostActivity.textContent = `${sameHostSuspicious} suspicious of ${sameHost.length} total queries`;
}

async function openRecordModal(record) {
  const targetId = record.query_id;
  populateRecordModal(record);

  els.modalSyncBadge.textContent = "Syncing live...";
  els.detailModal.classList.remove("hidden");
  document.body.classList.add("modal-open");
  els.modalCloseBtn.focus();

  // Fetch the freshest anomaly_score & detection_reasons from /api/dns-queries
  try {
    const url = `${API_BASE_URL}?limit=${encodeURIComponent(state.limit)}`;
    const response = await fetch(url, { cache: "no-store" });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    const data = await response.json();
    const freshQueries = Array.isArray(data.queries) ? data.queries : [];
    state.queries = freshQueries;
    updateKpis(state.queries);
    updateVolumeChart(state.queries);
    renderTable();

    // Only update the modal if it is still open on the same record
    if (!state.selectedQuery || state.selectedQuery.query_id !== targetId) {
      return;
    }

    const latestRecord = freshQueries.find((item) => item.query_id === targetId);
    if (latestRecord) {
      populateRecordModal(latestRecord);
      els.modalSyncBadge.textContent = "Live backend";
    } else {
      els.modalSyncBadge.textContent = "Loaded snapshot";
    }
  } catch {
    if (state.selectedQuery && state.selectedQuery.query_id === targetId) {
      els.modalSyncBadge.textContent = "Cached snapshot";
    }
  }
}

function closeRecordModal() {
  els.detailModal.classList.add("hidden");
  document.body.classList.remove("modal-open");
  state.selectedQuery = null;
}

/* --------------------------------------------------------------------------
 * Export Logs (CSV & JSON)
 * -------------------------------------------------------------------------- */

function buildExportFilename(ext) {
  const now = new Date();
  const pad = (n) => String(n).padStart(2, "0");
  const stamp =
    `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-` +
    `${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
  return `dns-tunnel-guard-logs-${stamp}.${ext}`;
}

function triggerFileDownload(content, mimeType, filename) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function escapeCsvCell(value) {
  let str = value === null || value === undefined ? "" : String(value);
  // Neutralize CSV formula injection on untrusted network strings
  if (/^[=+\-@]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function exportLogsAsCsv() {
  const rows = getFilteredQueries();
  if (rows.length === 0) {
    showToast("No records available to export.");
    return;
  }

  const headers = [
    "query_id",
    "timestamp",
    "client_ip",
    "query_domain",
    "record_type",
    "subdomain_length",
    "shannon_entropy",
    "is_suspicious",
    "anomaly_score",
    "detection_reasons",
  ];

  const lines = [headers.join(",")];
  for (const q of rows) {
    lines.push(
      headers
        .map((h) => {
          const val = h === "detection_reasons" ? normalizeReasons(q[h]).join("; ") : q[h];
          return escapeCsvCell(val);
        })
        .join(",")
    );
  }

  const filename = buildExportFilename("csv");
  triggerFileDownload(lines.join("\r\n"), "text/csv;charset=utf-8;", filename);
  showToast(`Exported ${rows.length} records to ${filename}`);
}

function exportLogsAsJson() {
  const rows = getFilteredQueries();
  if (rows.length === 0) {
    showToast("No records available to export.");
    return;
  }

  const payload = {
    exported_at: new Date().toISOString(),
    source: API_BASE_URL,
    filters: {
      status: state.statusFilter,
      record_type: state.recordTypeFilter,
      search: state.searchText.trim(),
      limit: state.limit,
    },
    count: rows.length,
    queries: rows,
  };

  const filename = buildExportFilename("json");
  triggerFileDownload(JSON.stringify(payload, null, 2), "application/json;charset=utf-8;", filename);
  showToast(`Exported ${rows.length} records to ${filename}`);
}

/* --------------------------------------------------------------------------
 * API Fetching & Events
 * -------------------------------------------------------------------------- */

async function fetchDnsQueries() {
  els.refreshBtn.disabled = true;
  try {
    const url = `${API_BASE_URL}?limit=${encodeURIComponent(state.limit)}`;
    const response = await fetch(url, { cache: "no-store" });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status} ${response.statusText}`);
    }

    const data = await response.json();
    state.queries = Array.isArray(data.queries) ? data.queries : [];

    hideError();
    setApiStatus("online", "API Online");
    updateKpis(state.queries);
    updateVolumeChart(state.queries);
    renderTable();
    els.lastUpdated.textContent = `Last updated: ${new Date().toLocaleTimeString()}`;
  } catch (err) {
    setApiStatus("offline", "API Offline");
    showError(
      `${err.message}. Make sure Flask is running (py -3.11 app.py) at ${API_BASE_URL}.`
    );
  } finally {
    els.refreshBtn.disabled = false;
  }
}

function resetAutoRefreshTimer() {
  if (state.timerId !== null) {
    clearInterval(state.timerId);
    state.timerId = null;
  }
  if (state.refreshIntervalMs > 0) {
    state.timerId = setInterval(fetchDnsQueries, state.refreshIntervalMs);
  }
}

function bindEvents() {
  els.refreshBtn.addEventListener("click", fetchDnsQueries);

  els.refreshInterval.addEventListener("change", (event) => {
    state.refreshIntervalMs = Number(event.target.value) || 0;
    resetAutoRefreshTimer();
  });

  els.chartBucketSelect.addEventListener("change", (event) => {
    state.chartBucketMode = event.target.value || "auto";
    updateVolumeChart(state.queries);
  });

  els.limitSelect.addEventListener("change", (event) => {
    state.limit = Number(event.target.value) || 50;
    fetchDnsQueries();
  });

  els.searchInput.addEventListener("input", (event) => {
    state.searchText = event.target.value;
    renderTable();
  });

  els.recordTypeFilter.addEventListener("change", (event) => {
    state.recordTypeFilter = event.target.value;
    renderTable();
  });

  els.filterTabs.forEach((button) => {
    button.addEventListener("click", () => {
      els.filterTabs.forEach((btn) => btn.classList.remove("active"));
      button.classList.add("active");
      state.statusFilter = button.dataset.filter || "all";
      renderTable();
    });
  });

  // Export buttons
  els.exportCsvBtn.addEventListener("click", exportLogsAsCsv);
  els.exportJsonBtn.addEventListener("click", exportLogsAsJson);

  // Modal interactions
  els.modalCloseBtn.addEventListener("click", closeRecordModal);
  els.modalDoneBtn.addEventListener("click", closeRecordModal);
  els.detailModal.addEventListener("click", (event) => {
    if (event.target === els.detailModal) {
      closeRecordModal();
    }
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !els.detailModal.classList.contains("hidden")) {
      closeRecordModal();
    }
  });

  els.modalCopyDomain.addEventListener("click", async () => {
    if (!state.selectedQuery) return;
    const domain = String(state.selectedQuery.query_domain || "");
    try {
      await navigator.clipboard.writeText(domain);
      showToast("Domain copied to clipboard.");
    } catch {
      showToast("Clipboard copy unavailable in this browser context.");
    }
  });

  els.modalFilterIpBtn.addEventListener("click", () => {
    if (!state.selectedQuery || !state.selectedQuery.client_ip) return;
    const ip = String(state.selectedQuery.client_ip);
    state.searchText = ip;
    els.searchInput.value = ip;
    closeRecordModal();
    renderTable();
    showToast(`Filtered table by Client IP ${ip}`);
  });
}

bindEvents();
fetchDnsQueries();
resetAutoRefreshTimer();
