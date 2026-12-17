const RAW_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";
export const API_BASE = RAW_BASE.replace(/\/+$/, "");

async function request(path, options = {}) {
  const url = `${API_BASE}${path}`;
  const res = await fetch(url, options);
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const data = await res.json();
      message = data.detail || data.message || message;
    } catch {
      try {
        const text = await res.text();
        if (text) message = text;
      } catch {
        // ignore
      }
    }
    throw new Error(message);
  }
  const contentType = res.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    return res.json();
  }
  return res;
}

export const api = {
  health: () => request("/health"),

  getInboxStatus: () => request("/api/inbox/status"),
  connectInbox: (payload) =>
    request("/api/inbox/connect", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  pollInboxNow: () => request("/api/inbox/poll-now", { method: "POST" }),
  disconnectInbox: () => request("/api/inbox/disconnect", { method: "DELETE" }),

  scanEmlFile: (file, maskPii) => {
    const fd = new FormData();
    fd.append("file", file);
    const q = maskPii === undefined ? "" : `?mask_pii=${maskPii}`;
    return request(`/api/scan/eml${q}`, { method: "POST", body: fd });
  },
  scanRawEmail: (rawEmail, maskPii) =>
    request("/api/scan/raw", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ raw_email: rawEmail, mask_pii: maskPii }),
    }),
  scanSample: (sampleKey, maskPii) => {
    const q = maskPii === undefined ? "" : `?mask_pii=${maskPii}`;
    return request(`/api/scan/sample/${encodeURIComponent(sampleKey)}${q}`, { method: "POST" });
  },
  runUrlscan: (url, caseCode) =>
    request("/api/scan/urlscan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, case_code: caseCode }),
    }),

  getCases: (params = {}) => {
    const sp = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== "" && v !== "all") {
        sp.set(k, String(v));
      }
    });
    const qs = sp.toString();
    return request(`/api/cases${qs ? `?${qs}` : ""}`);
  },
  getCaseDetail: (caseCode, maskPii) => {
    const q = maskPii === undefined ? "" : `?mask_pii=${maskPii}`;
    return request(`/api/cases/${encodeURIComponent(caseCode)}${q}`);
  },
  deleteCase: (caseCode) =>
    request(`/api/cases/${encodeURIComponent(caseCode)}`, { method: "DELETE" }),
  getCasePdfUrl: (caseCode, maskPii) => {
    const q = maskPii === undefined ? "" : `?mask_pii=${maskPii}`;
    return `${API_BASE}/api/cases/${encodeURIComponent(caseCode)}/report.pdf${q}`;
  },
  generateTakedown: (caseCode) =>
    request(`/api/cases/${encodeURIComponent(caseCode)}/takedown`, { method: "POST" }),
  assignCampaign: (caseCode, payload) =>
    request(`/api/cases/${encodeURIComponent(caseCode)}/assign-campaign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  getCampaigns: () => request("/api/campaigns"),
  getGraph: (params = {}) => {
    const sp = new URLSearchParams();
    if (params.caseCode) sp.set("case_code", params.caseCode);
    if (params.campaignId) sp.set("campaign_id", String(params.campaignId));
    const qs = sp.toString();
    return request(`/api/graph${qs ? `?${qs}` : ""}`);
  },
  getThreatIntel: () => request("/api/threat-intel"),

  getSettings: () => request("/api/settings"),
  updateSettings: (payload) =>
    request("/api/settings", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  seedDemo: () => request("/api/demo/seed", { method: "POST" }),
  clearDemo: () => request("/api/demo/clear", { method: "DELETE" }),

  getAuditLogs: (limit = 100) => request(`/api/audit-logs?limit=${limit}`),
  logUiAudit: (eventType, summary, caseCode = null) =>
    request("/api/audit-logs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ event_type: eventType, summary, case_code: caseCode }),
    }).catch(() => {}),
};
