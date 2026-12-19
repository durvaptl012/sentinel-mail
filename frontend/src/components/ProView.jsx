import React, { useState } from "react";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  FileUp,
  Globe,
  Info,
  Maximize2,
  Search,
  ShieldCheck,
} from "lucide-react";
import CampaignGraph from "./CampaignGraph";
import OriginMap from "./OriginMap";
import PayloadPanel from "./PayloadPanel";
import SpotlightCard from "./SpotlightCard";
import XRayEmailView from "./XRayEmailView";

function RingGauge({ value = 0, color = "#3B82F6", label }) {
  const clamped = Math.max(0, Math.min(100, Number(value) || 0));
  const r = 24;
  const circ = 2 * Math.PI * r;
  const dashOffset = circ - (clamped / 100) * circ;

  return (
    <div className="relative flex h-16 w-16 shrink-0 items-center justify-center">
      <svg className="h-16 w-16 -rotate-90" viewBox="0 0 60 60">
        <circle
          cx="30"
          cy="30"
          r={r}
          fill="none"
          stroke="rgba(255,255,255,0.08)"
          strokeWidth="5"
        />
        <circle
          cx="30"
          cy="30"
          r={r}
          fill="none"
          stroke={color}
          strokeWidth="5"
          strokeLinecap="round"
          strokeDasharray={circ}
          strokeDashoffset={dashOffset}
          style={{ transition: "stroke-dashoffset 0.6s ease" }}
        />
      </svg>
      <span className="absolute font-mono text-xs font-bold text-white">
        {label ?? `${clamped}`}
      </span>
    </div>
  );
}

function AuthBadge({ name, status }) {
  const st = (status || "UNKNOWN").toUpperCase();
  const cls =
    st === "PASS"
      ? "border-emerald-500/35 bg-emerald-500/15 text-emerald-300"
      : st === "FAIL"
      ? "border-red-500/40 bg-red-500/15 text-red-300"
      : st === "SOFTFAIL"
      ? "border-amber-500/35 bg-amber-500/15 text-amber-300"
      : "border-white/10 bg-white/[0.04] text-slate-400";

  return (
    <div className={`flex items-center justify-between rounded-lg border px-2.5 py-1.5 font-mono text-[11px] ${cls}`}>
      <span className="text-slate-300">{name}</span>
      <span className="font-semibold">{st}</span>
    </div>
  );
}

function daysUntil(isoStr) {
  if (!isoStr) return 30;
  const diff = new Date(isoStr).getTime() - Date.now();
  return Math.max(0, Math.ceil(diff / (1000 * 60 * 60 * 24)));
}

export default function ProView({
  caseData,
  cases = [],
  graphData = { nodes: [], edges: [] },
  onSelectCase,
  onOpenEmlUpload,
  onOpenCampaigns,
}) {
  const [feedSearch, setFeedSearch] = useState("");
  const [copiedSha, setCopiedSha] = useState(false);
  const [openHeaderInfo, setOpenHeaderInfo] = useState("");
  const [hopsExpanded, setHopsExpanded] = useState(false);
  const [anomaliesExpanded, setAnomaliesExpanded] = useState(false);
  const [dnsExpanded, setDnsExpanded] = useState(false);

  const filteredFeed = cases.filter((c) => {
    if (!feedSearch.trim()) return true;
    const q = feedSearch.toLowerCase();
    return (
      (c.subject || "").toLowerCase().includes(q) ||
      (c.sender_email || "").toLowerCase().includes(q) ||
      (c.case_code || "").toLowerCase().includes(q)
    );
  });

  if (!caseData) {
    return (
      <SpotlightCard className="p-8 text-center">
        <p className="text-sm text-slate-400">
          Select a case or upload a <code className="text-slate-200">.eml</code> file to inspect forensic intelligence.
        </p>
      </SpotlightCard>
    );
  }

  const scores = caseData.scores || {};
  const meta = caseData.metadata || {};
  const headers = caseData.headers || {};
  const origin = caseData.origin || {};
  const domIntel = origin.domain_intel || {};
  const ai = caseData.ai_analysis || {};
  const custody = caseData.chain_of_custody || {};
  const tz = headers.timezone_check || {};
  const abuse = caseData.payloads?.abuseipdb || {};

  const fraudScore = scores.fraud_score ?? 0;
  const attrScore = scores.attribution_score ?? 50;
  const fraudColor = fraudScore >= 70 ? "#EF4444" : fraudScore >= 40 ? "#F59E0B" : "#10B981";
  const attrColor = attrScore >= 70 ? "#10B981" : attrScore >= 45 ? "#F59E0B" : "#EF4444";

  const copySha = () => {
    if (!custody.sha256) return;
    navigator.clipboard.writeText(custody.sha256);
    setCopiedSha(true);
    setTimeout(() => setCopiedSha(false), 1800);
  };

  return (
    <div className="space-y-4">
      {/* Top 4 Executive Scorecards */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <SpotlightCard tint={fraudScore >= 70 ? "red" : fraudScore >= 40 ? "amber" : "green"} className="flex items-center gap-4 p-4">
          <RingGauge value={fraudScore} color={fraudColor} label={`${fraudScore}`} />
          <div>
            <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
              Fraud Risk Score
            </p>
            <p className="mt-0.5 text-lg font-bold text-white">{fraudScore} / 100</p>
            <p className="text-[11px] text-slate-400">
              {fraudScore >= 70 ? "Critical Threat Signals" : fraudScore >= 40 ? "Suspicious Indicators" : "Clean / Low Risk"}
            </p>
          </div>
        </SpotlightCard>

        <SpotlightCard tint={attrScore < 45 ? "amber" : "blue"} className="flex items-center gap-4 p-4">
          <RingGauge value={attrScore} color={attrColor} label={`${attrScore}%`} />
          <div>
            <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
              Attribution Confidence
            </p>
            <p className="mt-0.5 text-lg font-bold text-white">{attrScore}%</p>
            <p className="text-[11px] text-slate-400">
              {origin.is_vpn_or_hosting
                ? "LOW CONFIDENCE — VPN / VPS"
                : attrScore >= 75
                ? "HIGH CONFIDENCE — VERIFIED"
                : "MODERATE CONFIDENCE"}
            </p>
          </div>
        </SpotlightCard>

        <SpotlightCard tint={fraudScore >= 70 ? "red" : "blue"} className="flex flex-col justify-center p-4">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            Classification (5-Class)
          </p>
          <div className="mt-2 flex items-center gap-2">
            <span
              className={`rounded-lg border px-2.5 py-1 text-sm font-bold ${
                scores.classification === "Legitimate"
                  ? "border-emerald-500/35 bg-emerald-500/15 text-emerald-300"
                  : scores.classification === "Suspicious"
                  ? "border-amber-500/35 bg-amber-500/15 text-amber-300"
                  : "border-red-500/35 bg-red-500/15 text-red-300"
              }`}
            >
              {scores.classification}
            </span>
          </div>
          <p className="mt-1.5 text-[11px] text-slate-400 truncate">
            Tactics: {(ai.tactics_detected || []).slice(0, 2).join(", ") || "None"}
          </p>
        </SpotlightCard>

        <SpotlightCard tint="blue" className="flex flex-col justify-center p-4">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            Source Type (4-Class)
          </p>
          <div className="mt-2">
            <span className="inline-block rounded-lg border border-blue-500/30 bg-blue-500/15 px-2.5 py-1 text-xs font-semibold text-blue-200">
              {scores.source_type}
            </span>
          </div>
          <p className="mt-1.5 font-mono text-[11px] text-slate-400 truncate">
            Origin IP: {origin.origin_ip || "Not exposed"}
          </p>
        </SpotlightCard>
      </div>

      {/* 3-Column Desktop Forensic Grid */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Left Column (xl:col-span-3): Case Feed */}
        <SpotlightCard tint="blue" className="xl:col-span-3 flex flex-col p-4">
          <div className="mb-3 flex items-center justify-between gap-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Recent Cases ({filteredFeed.length})
            </h3>
            <button
              type="button"
              onClick={onOpenEmlUpload}
              className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-blue-500/30 bg-blue-500/10 px-2 py-1 text-[11px] font-medium text-blue-300 hover:bg-blue-500/20"
            >
              <FileUp className="h-3 w-3" />
              Scan
            </button>
          </div>

          <div className="relative mb-3">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={feedSearch}
              onChange={(e) => setFeedSearch(e.target.value)}
              placeholder="Filter cases..."
              className="w-full rounded-lg border border-white/10 bg-[#07090e] py-1.5 pl-8 pr-3 text-xs text-white placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="max-h-[700px] space-y-2 overflow-y-auto pr-1">
            {filteredFeed.map((item) => {
              const active = item.case_code === caseData.case_code;
              const s = item.fraud_score ?? 0;
              const pillCls =
                s >= 70
                  ? "border-red-500/40 bg-red-500/15 text-red-300"
                  : s >= 40
                  ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                  : "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
              const pillTag = s >= 70 ? "CRITICAL" : s >= 40 ? "SUSPICIOUS" : "SAFE";

              return (
                <button
                  key={item.case_code}
                  type="button"
                  onClick={() => onSelectCase(item.case_code)}
                  className={`w-full cursor-pointer rounded-xl border p-2.5 text-left transition ${
                    active
                      ? "border-blue-500/50 bg-blue-500/15 shadow-[0_0_16px_rgba(59,130,246,0.18)]"
                      : "border-white/[0.07] bg-[#07090e]/80 hover:border-white/20"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[10px] text-slate-400">
                      {item.case_code}
                    </span>
                    <span className={`rounded border px-1.5 py-0.5 font-mono text-[9px] font-bold ${pillCls}`}>
                      {s}% {pillTag}
                    </span>
                  </div>
                  <p className="mt-1 truncate text-xs font-medium text-white">
                    {item.subject}
                  </p>
                  <p className="mt-0.5 truncate font-mono text-[10px] text-slate-400">
                    {item.sender_email}
                  </p>
                </button>
              );
            })}
          </div>
        </SpotlightCard>

        {/* Center Column (xl:col-span-5): Interactive Email X-Ray & Payload Forensics */}
        <div className="xl:col-span-5 space-y-4">
          <SpotlightCard tint={fraudScore >= 70 ? "red" : "blue"} className="p-4">
            <div className="mb-3 border-b border-white/[0.07] pb-3">
              <div>
                <h3 className="text-sm font-semibold text-white">
                  Interactive Email X-Ray
                </h3>
                <p className="text-[11px] text-slate-400">
                  Psychological manipulation &amp; regional scam phrase detector
                </p>
              </div>
              <p className="mt-2 text-xs">
                <span className="text-slate-400">Languages detected:</span>{" "}
                <span className="text-slate-100">
                  {ai.detected_languages?.length ? ai.detected_languages.join(", ") : "Unknown"}
                </span>
              </p>
            </div>

            {ai.translation_summary && (
              <div className="mb-3 rounded-xl border border-white/[0.08] bg-white/[0.03] px-3 py-2 text-xs text-slate-300">
                <strong className="font-medium text-slate-200">Language / Context Summary:</strong>{" "}
                {ai.translation_summary}
              </div>
            )}

            {/* Header Strip */}
            <div className="mb-3 space-y-1.5 rounded-xl border border-white/[0.07] bg-[#07090e] p-3 text-xs">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="w-16 shrink-0 text-slate-400">From:</span>
                <span className="font-mono text-white">
                  {meta.sender_display ? `${meta.sender_display} <${meta.sender_email}>` : meta.sender_email}
                </span>
                {domIntel.lookalike_match && (
                  <span className="rounded border border-red-500/40 bg-red-500/15 px-1.5 py-0.5 font-mono text-[10px] text-red-300">
                    LOOKALIKE: {domIntel.lookalike_match}
                  </span>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <span className="w-16 shrink-0 text-slate-400">Reply-To:</span>
                <span className="font-mono text-slate-200">
                  {meta.reply_to_email || "Same as From"}
                </span>
                {headers.reply_to_mismatch && (
                  <span className="rounded border border-red-500/40 bg-red-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-red-300">
                    MISMATCH
                  </span>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <span className="w-16 shrink-0 text-slate-400">Subject:</span>
                <span className="font-medium text-white">{meta.subject}</span>
              </div>
            </div>

            <XRayEmailView
              bodyText={caseData.body_text}
              highlights={ai.xray_highlights || []}
            />
          </SpotlightCard>

          <PayloadPanel caseData={caseData} />
        </div>

        {/* Right Column (xl:col-span-4): Origin Map, Protocols, Graph & Custody */}
        <div className="xl:col-span-4 space-y-4">
          <SpotlightCard tint="blue" className="p-4">
            <OriginMap origin={origin} />
          </SpotlightCard>

          <SpotlightCard tint={headers.spf === "FAIL" || tz.mismatch_flagged ? "amber" : "blue"} className="p-4">
            <h3 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
              <Globe className="h-4 w-4 text-blue-400" />
              Protocol, WHOIS &amp; Time-Zone Forensics
            </h3>

            <div className="grid grid-cols-3 gap-2">
              <AuthBadge name="SPF" status={headers.spf} />
              <AuthBadge name="DKIM" status={headers.dkim} />
              <AuthBadge name="DMARC" status={headers.dmarc} />
            </div>

            {/* Compact Auth Metadata Strip */}
            {(() => {
              const ad = headers.auth_details;
              if (!ad) {
                return (
                  <div className="mt-2.5 flex items-center justify-between rounded-lg border border-slate-800/80 bg-slate-900/40 px-2.5 py-1.5 text-[10px] text-slate-400">
                    <span>Auth Metadata</span>
                    <span className="rounded border border-slate-700 bg-slate-800/70 px-1.5 py-0.5 font-mono text-slate-300">
                      Re-scan for auth metadata
                    </span>
                  </div>
                );
              }
              const dkimText =
                ad.dkim_domain || ad.dkim_selector
                  ? `d=${ad.dkim_domain || "—"} / s=${ad.dkim_selector || "—"}`
                  : "Not in header";
              return (
                <div className="mt-2.5 space-y-2">
                  <div className="space-y-1.5 rounded-lg border border-slate-800/80 bg-slate-900/40 px-2.5 py-2 text-[10px]">
                    <div className="flex items-baseline justify-between gap-3">
                      <span className="shrink-0 whitespace-nowrap text-slate-400">
                        Auth Server :
                      </span>
                      <span className="break-all text-right font-mono text-slate-200">
                        {ad.authserv_id || "Not in header"}
                      </span>
                    </div>
                    <div className="flex items-baseline justify-between gap-3">
                      <span className="shrink-0 whitespace-nowrap text-slate-400">
                        SPF Source :
                      </span>
                      <span className="break-all text-right font-mono text-slate-200">
                        {ad.spf_source || "Not in header"}
                      </span>
                    </div>
                    <div className="flex items-baseline justify-between gap-3">
                      <span className="shrink-0 whitespace-nowrap text-slate-400">
                        DKIM d= / s= :
                      </span>
                      <span className="break-all text-right font-mono text-slate-200">
                        {dkimText}
                      </span>
                    </div>
                    <div className="flex items-baseline justify-between gap-3">
                      <span className="shrink-0 whitespace-nowrap text-slate-400">
                        DMARC p= :
                      </span>
                      <span className="break-all text-right font-mono text-slate-200">
                        {ad.dmarc_policy || "Not in header"}
                      </span>
                    </div>
                  </div>

                  {ad.duplicate_auth_headers && ad.warning && (
                    <div className="flex items-start gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-[10px] leading-relaxed text-amber-200">
                      <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0 text-amber-400" />
                      <span>{ad.warning}</span>
                    </div>
                  )}
                </div>
              );
            })()}

            {/* Header & Routing Trust Sub-Box */}
            {(() => {
              const replyPresent = Boolean(meta.reply_to_email);
              const replyStatus = !replyPresent
                ? { text: "Not Present", cls: "border-slate-700/70 bg-slate-800/50 text-slate-400" }
                : headers.reply_to_mismatch
                ? { text: "Mismatch", cls: "border-red-500/40 bg-red-500/15 text-red-300" }
                : { text: "Match", cls: "border-emerald-500/35 bg-emerald-500/15 text-emerald-300" };

              const rpPresent = Boolean(meta.return_path);
              const rpStatus = !rpPresent
                ? { text: "Not Present", cls: "border-slate-700/70 bg-slate-800/50 text-slate-400" }
                : headers.return_path_mismatch
                ? { text: "Mismatch", cls: "border-red-500/40 bg-red-500/15 text-red-300" }
                : { text: "Match", cls: "border-emerald-500/35 bg-emerald-500/15 text-emerald-300" };

              const midPresent = Boolean(meta.message_id);
              const midStatus = !midPresent
                ? { text: "Not Present", cls: "border-slate-700/70 bg-slate-800/50 text-slate-400" }
                : headers.message_id_format_valid === false
                ? { text: "Invalid Format", cls: "border-red-500/40 bg-red-500/15 text-red-300" }
                : headers.message_id_mismatch
                ? { text: "Domain Mismatch", cls: "border-amber-500/40 bg-amber-500/15 text-amber-300" }
                : { text: "Valid & Match", cls: "border-emerald-500/35 bg-emerald-500/15 text-emerald-300" };

              const dispStatus = headers.display_name_spoofing
                ? { text: "Spoofing Clue", cls: "border-amber-500/40 bg-amber-500/15 text-amber-300" }
                : { text: "Consistent", cls: "border-slate-700/90 bg-slate-800/75 text-slate-200" };

              const hops = headers.received_hops || [];
              const recAudit = headers.received_audit;
              const hopBadge = headers.sparse_or_missing_hops
                ? { text: `${hops.length} hop(s) · Sparse (<2 hops)`, cls: "border-amber-500/40 bg-amber-500/15 text-amber-300" }
                : recAudit?.timestamp_order_issue
                ? { text: `${hops.length} hops · Order Anomaly`, cls: "border-amber-500/40 bg-amber-500/15 text-amber-300" }
                : recAudit?.time_order_note === "Chronological order OK"
                ? { text: `${hops.length} hops · Order OK`, cls: "border-emerald-500/35 bg-emerald-500/15 text-emerald-300" }
                : { text: `${hops.length} hop(s) · Parsed`, cls: "border-slate-700/90 bg-slate-800/75 text-slate-200" };

              const anomalies = headers.anomalies || [];

              const infoRows = [
                {
                  key: "reply_to",
                  label: "Reply-To :",
                  badge: replyStatus,
                  detail: replyPresent
                    ? `Reply-To (${meta.reply_to_email}) vs From (${meta.sender_email || "unknown"})`
                    : "No Reply-To header present in this email.",
                },
                {
                  key: "return_path",
                  label: "Return-Path :",
                  badge: rpStatus,
                  detail: rpPresent
                    ? `Return-Path (${meta.return_path}) vs From domain (${meta.sender_domain || "unknown"})`
                    : "No Return-Path header present in this email.",
                },
                {
                  key: "message_id",
                  label: "Message-ID :",
                  badge: midStatus,
                  detail: midPresent
                    ? `Message-ID: ${meta.message_id}`
                    : "No Message-ID header present in this email.",
                },
                {
                  key: "display_name",
                  label: "Display Name :",
                  badge: dispStatus,
                  detail: `From: ${meta.sender_display ? `${meta.sender_display} <${meta.sender_email}>` : meta.sender_email || "unknown"}`,
                },
              ];

              return (
                <div className="mt-3 rounded-lg border border-slate-800/80 bg-slate-900/50 p-2.5 text-[11px] space-y-2">
                  <div className="font-semibold text-slate-200">
                    Header &amp; Routing Trust
                  </div>

                  <div className="space-y-1.5 border-t border-slate-800/80 pt-2">
                    {infoRows.map((row) => {
                      const isOpen = openHeaderInfo === row.key;
                      return (
                        <div key={row.key} className="space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="shrink-0 text-slate-400">{row.label}</span>
                            <div className="flex items-center gap-1.5">
                              <span
                                className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium ${row.badge.cls}`}
                              >
                                {row.badge.text}
                              </span>
                              <button
                                type="button"
                                onClick={() =>
                                  setOpenHeaderInfo((prev) => (prev === row.key ? "" : row.key))
                                }
                                aria-label={`Inspect ${row.label.replace(" :", "")}`}
                                className={`cursor-pointer rounded p-0.5 transition ${
                                  isOpen
                                    ? "bg-blue-500/20 text-blue-300"
                                    : "text-slate-400 hover:bg-white/10 hover:text-slate-200"
                                }`}
                              >
                                <Info className="h-3 w-3" />
                              </button>
                            </div>
                          </div>
                          {isOpen && (
                            <p className="break-all [overflow-wrap:anywhere] rounded border border-slate-800 bg-[#07090e] px-2.5 py-1.5 font-mono text-[10px] text-slate-300">
                              {row.detail}
                            </p>
                          )}
                        </div>
                      );
                    })}

                    {/* Received Chain Expandable Row */}
                    <div className="space-y-1.5 pt-0.5">
                      <button
                        type="button"
                        onClick={() => setHopsExpanded((prev) => !prev)}
                        className="flex w-full cursor-pointer items-center justify-between gap-2 text-left"
                      >
                        <span className="shrink-0 text-slate-400">Received Chain :</span>
                        <span className="inline-flex items-center gap-1.5">
                          <span
                            className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium ${hopBadge.cls}`}
                          >
                            {hopBadge.text}
                          </span>
                          {hopsExpanded ? (
                            <ChevronUp className="h-3.5 w-3.5 text-slate-400" />
                          ) : (
                            <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
                          )}
                        </span>
                      </button>

                      {hopsExpanded && (
                        <div className="space-y-1.5 rounded border border-slate-800 bg-[#07090e] p-2 text-[10px]">
                          {recAudit?.time_order_note && (
                            <p
                              className={`font-medium ${
                                recAudit.timestamp_order_issue ? "text-amber-300" : "text-slate-300"
                              }`}
                            >
                              {recAudit.time_order_note}
                            </p>
                          )}
                          {hops.length === 0 ? (
                            <p className="text-slate-500">No Received headers found.</p>
                          ) : (
                            <div className="space-y-1.5">
                              {hops.map((h) => (
                                <div
                                  key={h.hop}
                                  className="rounded border border-slate-800/80 bg-slate-900/40 px-2 py-1.5 font-mono text-[10px]"
                                >
                                  <div className="flex flex-wrap items-center justify-between gap-1 text-slate-200">
                                    <span>
                                      Hop {h.hop}: {h.from_host} → {h.by_host}
                                    </span>
                                    {h.ip && <span className="text-blue-300">{h.ip}</span>}
                                  </div>
                                  {h.timestamp && (
                                    <p className="mt-0.5 text-[9px] text-slate-400">{h.timestamp}</p>
                                  )}
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      )}
                    </div>

                    {/* Header Anomalies Expandable Row */}
                    {anomalies.length > 0 && (
                      <div className="space-y-1.5 pt-0.5">
                        <button
                          type="button"
                          onClick={() => setAnomaliesExpanded((prev) => !prev)}
                          className="flex w-full cursor-pointer items-center justify-between gap-2 text-left"
                        >
                          <span className="shrink-0 text-slate-400">Header Anomalies :</span>
                          <span className="inline-flex items-center gap-1.5">
                            <span
                              className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium ${
                                anomalies.length >= 3
                                  ? "border-red-500/40 bg-red-500/15 text-red-300"
                                  : "border-amber-500/40 bg-amber-500/15 text-amber-300"
                              }`}
                            >
                              {anomalies.length} flagged
                            </span>
                            {anomaliesExpanded ? (
                              <ChevronUp className="h-3.5 w-3.5 text-slate-400" />
                            ) : (
                              <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
                            )}
                          </span>
                        </button>

                        {anomaliesExpanded && (
                          <ul className="space-y-1 rounded border border-slate-800 bg-[#07090e] p-2 text-[10px] text-slate-300">
                            {anomalies.map((item, idx) => (
                              <li key={idx} className="leading-relaxed">
                                • {item}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              );
            })()}

            {/* Time-Zone Lie Detector */}
            <div
              className={`mt-3 rounded-xl border p-2.5 text-xs ${
                tz.mismatch_flagged
                  ? "border-amber-500/40 bg-amber-500/10 text-amber-100"
                  : "border-white/10 bg-[#07090e] text-slate-300"
              }`}
            >
              <div className="flex items-center gap-1.5 font-semibold">
                <Clock className={`h-3.5 w-3.5 ${tz.mismatch_flagged ? "text-amber-400" : "text-slate-400"}`} />
                <span>Time-Zone Check ({tz.email_offset || "Unknown"})</span>
              </div>
              <p className="mt-1 text-[11px] leading-relaxed">{tz.note}</p>
            </div>

            <div className="mt-3 space-y-2 rounded-xl border border-white/[0.07] bg-[#07090e] p-3 text-[11px]">
              <div className="flex items-baseline justify-between gap-2">
                <span className="shrink-0 text-slate-400">Domain Age :</span>
                <span className="flex flex-wrap items-center justify-end gap-1.5 text-right">
                  <span
                    className={`font-mono font-semibold ${
                      domIntel.domain_age_days != null && domIntel.domain_age_days < 30
                        ? "text-red-400"
                        : domIntel.domain_age_days != null && domIntel.domain_age_days < 90
                        ? "text-amber-400"
                        : "text-slate-200"
                    }`}
                  >
                    {domIntel.domain_age_days != null
                      ? domIntel.domain_age_days >= 365
                        ? `${Math.floor(domIntel.domain_age_days / 365)} yrs${
                            domIntel.creation_date ? ` (${domIntel.creation_date})` : ""
                          }`
                        : `${domIntel.domain_age_days} days${
                            domIntel.creation_date ? ` (${domIntel.creation_date})` : ""
                          }`
                      : "Unavailable"}
                  </span>
                  {domIntel.lookup_source === "demo_simulated" && (
                    <span className="rounded border border-blue-500/30 bg-blue-500/10 px-1.5 py-0.5 font-mono text-[9px] text-blue-300">
                      Demo
                    </span>
                  )}
                </span>
              </div>

              <div className="flex items-baseline justify-between gap-3">
                <span className="shrink-0 text-slate-400">Registrar :</span>
                <span className="flex flex-wrap items-center justify-end gap-1.5 break-words text-right text-slate-200">
                  <span>{domIntel.whois_registrar || "Unknown"}</span>
                  {(domIntel.lookup_source === "rdap" || domIntel.lookup_source === "whois") && (
                    <span className="rounded border border-blue-500/30 bg-blue-500/10 px-1.5 py-0.5 font-mono text-[9px] uppercase text-blue-300">
                      {domIntel.lookup_source}
                    </span>
                  )}
                </span>
              </div>

              <div className="flex justify-between gap-2">
                <span className="text-slate-400">AbuseIPDB:</span>
                <span className="font-mono text-slate-200">
                  {abuse.status === "checked" || abuse.status === "demo_simulated"
                    ? `${abuse.abuse_confidence_score}% (${abuse.total_reports} reports)`
                    : abuse.status || "not_configured"}
                </span>
              </div>

              {/* Collapsible DNS & Hosting Records */}
              {(() => {
                const dnsRows = [];
                if (
                  domIntel.queried_domain &&
                  domIntel.domain &&
                  domIntel.queried_domain.toLowerCase() !== domIntel.domain.toLowerCase()
                ) {
                  dnsRows.push({ label: "Queried Domain :", value: domIntel.queried_domain, mono: true });
                }
                if (domIntel.mx_records?.length) {
                  dnsRows.push({ label: "MX Records :", value: domIntel.mx_records.join(", "), mono: true });
                }
                if (domIntel.a_records?.length) {
                  dnsRows.push({ label: "A Records :", value: domIntel.a_records.join(", "), mono: true });
                }
                if (domIntel.ns_records?.length) {
                  dnsRows.push({ label: "Nameservers (NS) :", value: domIntel.ns_records.join(", "), mono: true, wordWrap: true });
                }
                if (domIntel.spf_record) {
                  dnsRows.push({ label: "SPF (DNS) :", value: domIntel.spf_record, mono: true, wordWrap: true });
                }
                if (domIntel.dmarc_record) {
                  dnsRows.push({ label: "DMARC (DNS) :", value: domIntel.dmarc_record, mono: true, wordWrap: true });
                }
                if (domIntel.ptr_hostname) {
                  dnsRows.push({ label: "Reverse DNS (PTR) :", value: domIntel.ptr_hostname, mono: true });
                }
                if (domIntel.hosting_clue) {
                  dnsRows.push({ label: "Hosting / Provider :", value: domIntel.hosting_clue, mono: false });
                }
                if (domIntel.abuse_email) {
                  dnsRows.push({ label: "Abuse Email :", value: domIntel.abuse_email, mono: true });
                }
                if (domIntel.lookalike_match || domIntel.has_risky_tld) {
                  const parts = [];
                  if (domIntel.lookalike_match) parts.push(`Lookalike of ${domIntel.lookalike_match}`);
                  if (domIntel.has_risky_tld) parts.push("High-risk TLD");
                  dnsRows.push({
                    label: "Lookalike / TLD :",
                    value: parts.join(" · "),
                    mono: false,
                    warn: true,
                  });
                }

                return (
                  <div className="border-t border-white/[0.06] pt-2">
                    <button
                      type="button"
                      onClick={() => setDnsExpanded((prev) => !prev)}
                      className="flex w-full cursor-pointer items-center justify-between gap-2 text-left"
                    >
                      <span className="shrink-0 font-medium text-slate-300">
                        DNS &amp; Hosting Records
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span
                          className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium ${
                            dnsRows.length > 0
                              ? "border-slate-700/90 bg-slate-800/75 text-slate-200"
                              : "border-slate-700/70 bg-slate-800/50 text-slate-400"
                          }`}
                        >
                          {dnsRows.length > 0 ? `${dnsRows.length} found` : "Unavailable"}
                        </span>
                        {dnsExpanded ? (
                          <ChevronUp className="h-3.5 w-3.5 text-slate-400" />
                        ) : (
                          <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
                        )}
                      </span>
                    </button>

                    {dnsExpanded && (
                      <div className="mt-2 space-y-1.5 rounded-lg border border-slate-800 bg-slate-900/50 p-2.5 text-[10px]">
                        {dnsRows.length === 0 ? (
                          <p className="text-slate-400">No DNS or hosting records available.</p>
                        ) : (
                          dnsRows.map((row) => (
                            <div key={row.label} className="flex items-baseline justify-between gap-3">
                              <span className="shrink-0 whitespace-nowrap text-slate-400">
                                {row.label}
                              </span>
                              <span
                                className={`text-right ${
                                  row.mono ? "font-mono" : ""
                                } ${
                                  row.mono && !row.wordWrap ? "break-all" : "break-words"
                                } ${row.warn ? "text-amber-300" : "text-slate-200"}`}
                              >
                                {row.value}
                              </span>
                            </div>
                          ))
                        )}
                      </div>
                    )}
                  </div>
                );
              })()}
            </div>
          </SpotlightCard>

          <SpotlightCard tint="blue" className="p-4">
            <div className="mb-2.5 flex items-center justify-between">
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                  Campaign Relationship Graph
                </h3>
                <p className="text-[11px] text-blue-300">
                  {caseData.campaign?.campaign_name || "Standalone Case"}
                </p>
              </div>
              <button
                type="button"
                onClick={onOpenCampaigns}
                className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-white/10 bg-white/[0.05] px-2 py-1 text-[11px] text-slate-300 hover:bg-white/10 hover:text-white"
              >
                <Maximize2 className="h-3 w-3" />
                Expand
              </button>
            </div>
            <CampaignGraph
              graphData={graphData}
              activeCaseCode={caseData.case_code}
              onSelectCase={onSelectCase}
              height={210}
            />
          </SpotlightCard>

          {/* Chain-of-Custody & Legal Disclaimer */}
          <SpotlightCard tint="green" className="p-4">
            <div className="mb-2 flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-300">
                <ShieldCheck className="h-4 w-4" />
                Chain-of-Custody Seal
              </span>
              <span className="font-mono text-[10px] text-slate-400">
                Auto-delete in {daysUntil(custody.expires_at)}d
              </span>
            </div>

            <div className="flex items-center justify-between gap-2 rounded-lg border border-white/10 bg-[#07090e] px-2.5 py-2">
              <code className="truncate font-mono text-[10px] text-slate-300">
                SHA-256: {custody.sha256}
              </code>
              <button
                type="button"
                onClick={copySha}
                className="shrink-0 cursor-pointer rounded p-1 text-slate-400 hover:bg-white/10 hover:text-white"
                title="Copy SHA-256 seal"
              >
                {copiedSha ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              </button>
            </div>

            <div className="mt-2 space-y-0.5 font-mono text-[10px] text-slate-400">
              <p>UTC: {custody.ingested_utc}</p>
              <p>IST: {custody.ingested_ist}</p>
            </div>

            <p className="mt-2.5 flex items-center gap-1.5 border-t border-white/[0.07] pt-2 text-[11px] text-slate-400">
              <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-400" />
              No automatic police reporting — human decides.
            </p>
          </SpotlightCard>
        </div>
      </div>
    </div>
  );
}
