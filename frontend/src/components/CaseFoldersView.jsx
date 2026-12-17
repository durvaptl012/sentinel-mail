import React, { useMemo, useState } from "react";
import {
  FileDown,
  FolderOpen,
  History,
  Search,
  Trash2,
} from "lucide-react";
import SpotlightCard from "./SpotlightCard";

const CLASSIFICATIONS = [
  "all",
  "Fraud-related",
  "Phishing",
  "Impersonated",
  "Suspicious",
  "Legitimate",
];

function daysRemaining(expiresAt) {
  if (!expiresAt) return 30;
  return Math.max(0, Math.ceil((new Date(expiresAt).getTime() - Date.now()) / (1000 * 60 * 60 * 24)));
}

export default function CaseFoldersView({
  cases = [],
  campaigns = [],
  onOpenCase,
  onDownloadPdf,
  onDeleteCase,
  onOpenAuditLogs,
}) {
  const [search, setSearch] = useState("");
  const [clsFilter, setClsFilter] = useState("all");
  const [modeFilter, setModeFilter] = useState("all");
  const [campFilter, setCampFilter] = useState("all");

  const filtered = useMemo(() => {
    return cases.filter((c) => {
      if (clsFilter !== "all" && c.classification !== clsFilter) return false;
      if (modeFilter !== "all" && c.source_mode !== modeFilter) return false;
      if (campFilter !== "all" && String(c.campaign_id) !== campFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        const hay = `${c.case_code} ${c.subject} ${c.sender_email} ${c.reply_to_email} ${c.origin_ip}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [cases, search, clsFilter, modeFilter, campFilter]);

  return (
    <div className="space-y-4">
      <SpotlightCard tint="blue" className="p-5">
        <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div>
            <h2 className="text-lg font-bold text-white">Case Management Folders</h2>
            <p className="text-xs text-slate-400">
              Search, filter, inspect Chain-of-Custody hashes, and export police/IT-ready PDF evidence.
            </p>
          </div>
          <button
            type="button"
            onClick={onOpenAuditLogs}
            className="inline-flex cursor-pointer items-center gap-1.5 self-start rounded-xl border border-white/15 bg-white/[0.06] px-3.5 py-2 text-xs font-medium text-white hover:bg-white/[0.12]"
          >
            <History className="h-3.5 w-3.5 text-blue-300" />
            View Audit Trail
          </button>
        </div>

        {/* Filter Bar */}
        <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search case, sender, IP..."
              className="w-full rounded-xl border border-white/10 bg-[#07090e] py-2 pl-9 pr-3 text-xs text-white placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <select
            value={clsFilter}
            onChange={(e) => setClsFilter(e.target.value)}
            className="rounded-xl border border-white/10 bg-[#07090e] px-3 py-2 text-xs text-white"
          >
            {CLASSIFICATIONS.map((c) => (
              <option key={c} value={c}>
                {c === "all" ? "All Classifications" : c}
              </option>
            ))}
          </select>

          <select
            value={modeFilter}
            onChange={(e) => setModeFilter(e.target.value)}
            className="rounded-xl border border-white/10 bg-[#07090e] px-3 py-2 text-xs text-white"
          >
            <option value="all">All Input Sources</option>
            <option value="eml_upload">.eml Upload</option>
            <option value="raw_paste">Raw Paste</option>
            <option value="live_imap">Live IMAP</option>
            <option value="demo_seed">Demo Seed</option>
          </select>

          <select
            value={campFilter}
            onChange={(e) => setCampFilter(e.target.value)}
            className="rounded-xl border border-white/10 bg-[#07090e] px-3 py-2 text-xs text-white"
          >
            <option value="all">All Campaigns</option>
            {campaigns.map((camp) => (
              <option key={camp.id} value={String(camp.id)}>
                {camp.name}
              </option>
            ))}
          </select>
        </div>
      </SpotlightCard>

      <SpotlightCard tint="blue" className="overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/[0.08] bg-white/[0.02] text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3">Case ID</th>
                <th className="px-4 py-3">Subject &amp; Sender</th>
                <th className="px-4 py-3">Risk</th>
                <th className="px-4 py-3">Classification</th>
                <th className="px-4 py-3">Campaign</th>
                <th className="px-4 py-3">Retention</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-400">
                    No matching cases found.
                  </td>
                </tr>
              ) : (
                filtered.map((c) => {
                  const s = c.fraud_score ?? 0;
                  const badgeCls =
                    s >= 70
                      ? "border-red-500/35 bg-red-500/15 text-red-300"
                      : s >= 40
                      ? "border-amber-500/35 bg-amber-500/15 text-amber-300"
                      : "border-emerald-500/35 bg-emerald-500/15 text-emerald-300";

                  return (
                    <tr key={c.case_code} className="hover:bg-white/[0.02]">
                      <td className="px-4 py-3 font-mono font-semibold text-blue-300 whitespace-nowrap">
                        {c.case_code}
                        {c.is_demo ? (
                          <span className="ml-1.5 rounded bg-white/10 px-1 py-0.5 text-[9px] text-slate-300">
                            DEMO
                          </span>
                        ) : null}
                      </td>
                      <td className="px-4 py-3 max-w-xs">
                        <p className="truncate font-medium text-white">{c.subject}</p>
                        <p className="truncate font-mono text-[11px] text-slate-400">
                          {c.sender_email}
                        </p>
                      </td>
                      <td className="px-4 py-3">
                        <span className={`rounded-md border px-2 py-0.5 font-mono font-bold ${badgeCls}`}>
                          {s}/100
                        </span>
                      </td>
                      <td className="px-4 py-3 text-slate-200 whitespace-nowrap">
                        {c.classification}
                      </td>
                      <td className="px-4 py-3 text-slate-300">
                        {c.campaign_name ? (
                          <span className="rounded-md border border-blue-500/25 bg-blue-500/10 px-2 py-0.5 text-[11px] text-blue-300">
                            {c.campaign_name}
                          </span>
                        ) : (
                          <span className="text-slate-500">Standalone</span>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                        {daysRemaining(c.expires_at)}d left
                      </td>
                      <td className="px-4 py-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => onOpenCase(c.case_code)}
                            className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-blue-500/35 bg-blue-500/15 px-2.5 py-1 text-[11px] font-medium text-blue-300 hover:bg-blue-500/25"
                          >
                            <FolderOpen className="h-3 w-3" />
                            Inspect
                          </button>
                          <button
                            type="button"
                            onClick={() => onDownloadPdf(c.case_code)}
                            className="cursor-pointer rounded-lg border border-white/10 bg-white/[0.05] p-1.5 text-slate-300 hover:bg-white/10 hover:text-white"
                            title="Download Forensic PDF"
                          >
                            <FileDown className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() => onDeleteCase(c.case_code)}
                            className="cursor-pointer rounded-lg border border-red-500/25 bg-red-500/10 p-1.5 text-red-300 hover:bg-red-500/20"
                            title="Delete case"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </SpotlightCard>
    </div>
  );
}
