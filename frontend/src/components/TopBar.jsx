import React from "react";
import {
  FileUp,
  History,
  Lock,
  RefreshCw,
  Settings,
  Shield,
  Sparkles,
  Cpu,
  Home,
} from "lucide-react";

const NAV_TABS = [
  { id: "dashboard", label: "Dashboard" },
  { id: "cases", label: "Case Management" },
  { id: "intel", label: "Threat Intelligence" },
  { id: "campaigns", label: "Campaign Analytics" },
];

export default function TopBar({
  activeTab,
  onSelectTab,
  viewMode,
  onToggleViewMode,
  maskPii,
  onToggleMaskPii,
  inboxStatus,
  scanMode,
  analysisSource,
  aiConfigured = false,
  onOpenEmlUpload,
  onGoWelcome,
  onOpenSettings,
  onOpenAuditLogs,
  onPollNow,
  pollingNow,
}) {
  const isLive = scanMode === "live" && inboxStatus?.has_saved_inbox;

  return (
    <header className="sticky top-0 z-30 border-b border-white/[0.08] bg-[#07090e]/85 backdrop-blur-xl">
      <div className="mx-auto max-w-[1440px] px-4 sm:px-6">
        {/* Main Header Row */}
        <div className="flex flex-wrap items-center justify-between gap-3 py-3">
          {/* Brand */}
          <button
            type="button"
            onClick={onGoWelcome}
            className="flex items-center gap-3 text-left group cursor-pointer"
            title="Back to Welcome Doors"
          >
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-blue-500/30 bg-blue-500/15 text-blue-400 shadow-[0_0_20px_rgba(59,130,246,0.2)] transition group-hover:border-blue-400/60">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-bold tracking-wider text-white">
                  SENTINEL MAIL
                </span>
                <span className="hidden rounded border border-white/10 bg-white/5 px-1.5 py-0.5 font-mono text-[10px] text-slate-400 sm:inline">
                  v1.0
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                AI Email Threat &amp; Forensic Platform
              </p>
            </div>
          </button>

          {/* Navigation Tabs */}
          <nav className="flex flex-wrap items-center gap-1 rounded-xl border border-white/[0.07] bg-white/[0.02] p-1">
            {NAV_TABS.map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => onSelectTab(tab.id)}
                  className={`cursor-pointer rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    active
                      ? "bg-blue-500/20 text-blue-300 border border-blue-500/30 shadow-sm"
                      : "text-slate-400 hover:bg-white/[0.05] hover:text-slate-200 border border-transparent"
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </nav>

          {/* Right Tools */}
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onOpenEmlUpload}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-blue-500/35 bg-blue-500/15 px-3 py-1.5 text-xs font-medium text-blue-300 transition hover:bg-blue-500/25"
            >
              <FileUp className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Scan .eml File</span>
            </button>

            <button
              type="button"
              onClick={onToggleMaskPii}
              title="Toggle regex masking for phone numbers, Aadhaar, PAN, cards, OTPs, and personal emails"
              className={`inline-flex cursor-pointer items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                maskPii
                  ? "border-emerald-500/35 bg-emerald-500/15 text-emerald-300"
                  : "border-white/10 bg-white/[0.04] text-slate-400 hover:text-slate-200"
              }`}
            >
              <Lock className="h-3.5 w-3.5" />
              <span>Mask PII</span>
              <span
                className={`inline-block h-2 w-2 rounded-full ${
                  maskPii ? "bg-emerald-400" : "bg-slate-500"
                }`}
              />
            </button>

            <button
              type="button"
              onClick={onOpenAuditLogs}
              title="Activity & Chain-of-Custody Audit Log"
              className="cursor-pointer rounded-lg border border-white/10 bg-white/[0.04] p-2 text-slate-300 transition hover:bg-white/[0.08] hover:text-white"
            >
              <History className="h-4 w-4" />
            </button>

            <button
              type="button"
              onClick={onOpenSettings}
              title="Scanner, Retention & Inbox Settings"
              className="cursor-pointer rounded-lg border border-white/10 bg-white/[0.04] p-2 text-slate-300 transition hover:bg-white/[0.08] hover:text-white"
            >
              <Settings className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Sub-bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.06] py-2 text-xs">
          <div className="flex flex-wrap items-center gap-2.5">
            {isLive ? (
              <div className="inline-flex items-center gap-2 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-3 py-1 text-emerald-300">
                <span className="h-2 w-2 animate-pulse rounded-full bg-emerald-400" />
                <span className="font-mono text-[11px]">
                  LIVE AUTO-SCAN ACTIVE: {inboxStatus.email_address} (IMAP Connected)
                </span>
                <button
                  type="button"
                  onClick={onPollNow}
                  disabled={pollingNow}
                  className="ml-1 inline-flex cursor-pointer items-center gap-1 rounded bg-emerald-500/20 px-1.5 py-0.5 text-[10px] font-medium text-emerald-200 hover:bg-emerald-500/30 disabled:opacity-50"
                  title="Check inbox immediately"
                >
                  <RefreshCw className={`h-3 w-3 ${pollingNow ? "animate-spin" : ""}`} />
                  Sync
                </button>
              </div>
            ) : (
              <div className="inline-flex items-center gap-2 rounded-full border border-blue-500/25 bg-blue-500/10 px-3 py-1 text-blue-300">
                <span className="h-2 w-2 rounded-full bg-blue-400" />
                <span className="font-mono text-[11px]">
                  QUICK .EML SCAN MODE (No Login Required)
                </span>
              </div>
            )}

            <button
              type="button"
              onClick={onGoWelcome}
              className="inline-flex cursor-pointer items-center gap-1 rounded-full border border-white/10 bg-white/[0.03] px-2.5 py-1 text-[11px] text-slate-300 hover:bg-white/[0.08]"
            >
              <Home className="h-3 w-3" />
              Doors
            </button>

            {analysisSource && (
              <span
                className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-1 text-[11px] ${
                  analysisSource === "gemini_ai"
                    ? "border-blue-500/25 bg-blue-500/10 text-blue-300"
                    : "border-white/10 bg-white/[0.03] text-slate-400"
                }`}
              >
                {analysisSource === "gemini_ai" ? (
                  <>
                    <Sparkles className="h-3 w-3 text-blue-400" />
                    AI Powered
                  </>
                ) : (
                  <>
                    <Cpu className="h-3 w-3 text-slate-400" />
                    {aiConfigured
                      ? "Local Heuristic Fallback (Gemini Key Active)"
                      : "Local Heuristic Mode — Add Gemini Key for Deep AI"}
                  </>
                )}
              </span>
            )}
          </div>

          {/* Simple vs Pro View Pill Switch */}
          {activeTab === "dashboard" && (
            <div className="inline-flex items-center rounded-full border border-white/10 bg-[#0b0e15] p-0.5">
              <button
                type="button"
                onClick={() => onToggleViewMode("simple")}
                className={`cursor-pointer rounded-full px-3 py-1 text-[11px] font-medium transition ${
                  viewMode === "simple"
                    ? "bg-blue-500 text-white shadow-sm"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Simple View
              </button>
              <button
                type="button"
                onClick={() => onToggleViewMode("pro")}
                className={`cursor-pointer rounded-full px-3 py-1 text-[11px] font-medium transition ${
                  viewMode === "pro"
                    ? "bg-blue-500 text-white shadow-sm"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Pro View
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
