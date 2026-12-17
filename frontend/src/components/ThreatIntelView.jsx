import React, { useState } from "react";
import { Check, Copy, Globe, MailWarning, ShieldAlert } from "lucide-react";
import SpotlightCard from "./SpotlightCard";

export default function ThreatIntelView({ intel }) {
  const [copiedKey, setCopiedKey] = useState("");

  if (!intel) {
    return (
      <SpotlightCard className="p-8 text-center text-sm text-slate-400">
        Loading threat intelligence...
      </SpotlightCard>
    );
  }

  const summary = intel.summary || {};
  const breakdown = intel.classification_breakdown || {};
  const maxBreak = Math.max(1, ...Object.values(breakdown));

  const copyText = (val) => {
    navigator.clipboard.writeText(val);
    setCopiedKey(val);
    setTimeout(() => setCopiedKey(""), 1600);
  };

  return (
    <div className="space-y-4">
      {/* Top KPI Cards */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <SpotlightCard tint="blue" className="p-4">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">Total Scanned</p>
          <p className="mt-1 font-mono text-2xl font-bold text-white">{summary.total_scanned ?? 0}</p>
        </SpotlightCard>
        <SpotlightCard tint="red" className="p-4">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">Threats Caught</p>
          <p className="mt-1 font-mono text-2xl font-bold text-red-400">{summary.threats_blocked ?? 0}</p>
        </SpotlightCard>
        <SpotlightCard tint="amber" className="p-4">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">Active Campaigns</p>
          <p className="mt-1 font-mono text-2xl font-bold text-amber-400">{summary.active_campaigns ?? 0}</p>
        </SpotlightCard>
        <SpotlightCard tint="blue" className="p-4">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">Attacker IPs / Domains</p>
          <p className="mt-1 font-mono text-2xl font-bold text-blue-300">
            {(summary.unique_threat_ips ?? 0) + (summary.unique_threat_domains ?? 0)}
          </p>
        </SpotlightCard>
      </div>

      {/* Classification Breakdown + Top Tactics */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <SpotlightCard tint="blue" className="p-5">
          <h3 className="mb-4 text-sm font-semibold text-white">
            Classification Distribution
          </h3>
          <div className="space-y-3">
            {Object.entries(breakdown).map(([label, count]) => {
              const pct = Math.round((count / maxBreak) * 100);
              const color =
                label === "Legitimate"
                  ? "bg-emerald-500"
                  : label === "Suspicious"
                  ? "bg-amber-500"
                  : "bg-red-500";
              return (
                <div key={label} className="space-y-1">
                  <div className="flex justify-between text-xs">
                    <span className="text-slate-200">{label}</span>
                    <span className="font-mono text-slate-400">{count}</span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-white/[0.06]">
                    <div className={`h-full rounded-full ${color}`} style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </SpotlightCard>

        <SpotlightCard tint="red" className="p-5">
          <h3 className="mb-4 text-sm font-semibold text-white">
            Top Manipulation Tactics Observed
          </h3>
          {(intel.top_tactics || []).length === 0 ? (
            <p className="text-xs text-slate-400">No threat tactics recorded yet.</p>
          ) : (
            <div className="flex flex-wrap gap-2">
              {intel.top_tactics.map((item) => (
                <span
                  key={item.tactic}
                  className="inline-flex items-center gap-2 rounded-xl border border-red-500/30 bg-red-500/10 px-3 py-1.5 text-xs text-red-200"
                >
                  <span>{item.tactic}</span>
                  <span className="rounded bg-black/40 px-1.5 py-0.5 font-mono text-[10px] text-red-300">
                    {item.count}
                  </span>
                </span>
              ))}
            </div>
          )}
        </SpotlightCard>
      </div>

      {/* IOC Tables */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <SpotlightCard tint="red" className="p-4">
          <h3 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <Globe className="h-4 w-4 text-red-400" />
            Suspicious Origin IPs
          </h3>
          <div className="space-y-2">
            {(intel.suspicious_ips || []).length === 0 ? (
              <p className="text-xs text-slate-500">No threat IPs recorded.</p>
            ) : (
              intel.suspicious_ips.map((ip) => (
                <div key={ip.indicator} className="rounded-xl border border-white/10 bg-[#07090e] p-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-white">{ip.indicator}</span>
                    <button
                      type="button"
                      onClick={() => copyText(ip.indicator)}
                      className="cursor-pointer text-slate-400 hover:text-white"
                    >
                      {copiedKey === ip.indicator ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                    </button>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-400">
                    {ip.city}, {ip.country} · Seen {ip.count}x · Max {ip.max_score}%
                  </p>
                </div>
              ))
            )}
          </div>
        </SpotlightCard>

        <SpotlightCard tint="amber" className="p-4">
          <h3 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <ShieldAlert className="h-4 w-4 text-amber-400" />
            Lookalike &amp; Attacker Domains
          </h3>
          <div className="space-y-2">
            {(intel.suspicious_domains || []).length === 0 ? (
              <p className="text-xs text-slate-500">No suspicious domains recorded.</p>
            ) : (
              intel.suspicious_domains.map((dom) => (
                <div key={dom.indicator} className="rounded-xl border border-white/10 bg-[#07090e] p-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-white">{dom.indicator}</span>
                    <button
                      type="button"
                      onClick={() => copyText(dom.indicator)}
                      className="cursor-pointer text-slate-400 hover:text-white"
                    >
                      {copiedKey === dom.indicator ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                    </button>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-400">
                    Abuse: {dom.abuse_email} · Seen {dom.count}x
                  </p>
                </div>
              ))
            )}
          </div>
        </SpotlightCard>

        <SpotlightCard tint="blue" className="p-4">
          <h3 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <MailWarning className="h-4 w-4 text-blue-400" />
            Suspicious Reply-To Addresses
          </h3>
          <div className="space-y-2">
            {(intel.reply_to_addresses || []).length === 0 ? (
              <p className="text-xs text-slate-500">No Reply-To IOCs recorded.</p>
            ) : (
              intel.reply_to_addresses.map((rt) => (
                <div key={rt.indicator} className="rounded-xl border border-white/10 bg-[#07090e] p-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono font-semibold text-white">{rt.indicator}</span>
                    <button
                      type="button"
                      onClick={() => copyText(rt.indicator)}
                      className="cursor-pointer text-slate-400 hover:text-white"
                    >
                      {copiedKey === rt.indicator ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                    </button>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-400">
                    Seen {rt.count}x · Cases: {rt.cases.join(", ")}
                  </p>
                </div>
              ))
            )}
          </div>
        </SpotlightCard>
      </div>
    </div>
  );
}
