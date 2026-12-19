import React from "react";
import {
  ArrowRight,
  FileUp,
  Lock,
  MailCheck,
  PlusCircle,
  Shield,
  Sparkles,
} from "lucide-react";
import SpotlightCard from "./SpotlightCard";

export default function WelcomeDoors({
  inboxStatus,
  health,
  onSelectDoorA,
  onSelectDoorB,
  onSelectDoorC,
  onSeedDemo,
  demoLoading,
}) {
  const hasSavedInbox = Boolean(inboxStatus?.has_saved_inbox);

  return (
    <div className="mx-auto flex min-h-screen max-w-6xl flex-col justify-center px-4 py-10 sm:px-6">
      {/* Hero Header */}
      <div className="mx-auto max-w-3xl text-center">
        <div className="mb-4 inline-flex items-center gap-2 rounded-full border border-white/10 bg-white/[0.04] px-3.5 py-1.5 text-xs text-slate-300">
          <span
            className={`h-2 w-2 rounded-full ${
              health?.status === "ok" ? "bg-emerald-400" : "bg-amber-400 animate-pulse"
            }`}
          />
          <span>
            {health?.status === "ok"
              ? `Forensic Engine Ready · ${
                  health.ai_configured ? "Gemini AI Enabled" : "Local Heuristic Mode"
                }`
              : "Connecting to Sentinel Mail Backend..."}
          </span>
        </div>

        <div className="mb-4 flex items-center justify-center gap-3">
          <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-blue-500/35 bg-blue-500/15 text-blue-400 shadow-[0_0_32px_rgba(59,130,246,0.25)]">
            <Shield className="h-6 w-6" />
          </div>
          <h1 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">
            Sentinel Mail
          </h1>
        </div>

        <p className="text-sm text-slate-300 sm:text-base">
          AI-Powered Email Threat Detection &amp; Forensic Intelligence Platform.
          <span className="block mt-1 text-slate-400">
            Choose how you want to inspect suspicious emails — zero-login private checks or 24/7 live inbox protection.
          </span>
        </p>
      </div>

      {/* Door Cards */}
      <div
        className={`mt-10 grid gap-5 ${
          hasSavedInbox
            ? "grid-cols-1 md:grid-cols-3"
            : "mx-auto w-full max-w-4xl grid-cols-1 md:grid-cols-2"
        }`}
      >
        {/* Door A — Quick Scan */}
        <SpotlightCard
          tint="blue"
          className="flex flex-col justify-between p-6 transition hover:-translate-y-0.5"
        >
          <div>
            <div className="mb-4 flex items-center justify-between">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-blue-500/30 bg-blue-500/15 text-blue-400">
                <FileUp className="h-5 w-5" />
              </div>
              <span className="rounded-full border border-blue-500/25 bg-blue-500/10 px-2.5 py-0.5 font-mono text-[11px] text-blue-300">
                DOOR A · PRIVACY FIRST
              </span>
            </div>
            <h2 className="text-lg font-semibold text-white">
              Quick Scan (Email / .eml)
            </h2>
            <p className="mt-2 text-sm leading-relaxed text-slate-400">
              For occasional / private checks. Drag &amp; drop a single saved email (
              <code className="rounded bg-white/10 px-1 py-0.5 font-mono text-xs text-slate-200">
                .eml
              </code>
              ) file or paste raw headers. No inbox login needed.
            </p>
          </div>

          <button
            type="button"
            onClick={onSelectDoorA}
            className="mt-6 inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-[0_0_24px_rgba(37,99,235,0.35)] transition hover:bg-blue-500"
          >
            <FileUp className="h-4 w-4" />
            Upload Email (.eml)
          </button>
        </SpotlightCard>

        {/* Door B — Conditional Continue Live Inbox */}
        {hasSavedInbox && (
          <SpotlightCard
            tint="green"
            className="flex flex-col justify-between p-6 transition hover:-translate-y-0.5"
          >
            <div>
              <div className="mb-4 flex items-center justify-between">
                <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/15 text-emerald-400">
                  <MailCheck className="h-5 w-5" />
                </div>
                <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/15 px-2.5 py-0.5 font-mono text-[11px] text-emerald-300">
                  <span className="h-2 w-2 animate-pulse rounded-full bg-emerald-400" />
                  DOOR B · LIVE
                </span>
              </div>
              <h2 className="text-lg font-semibold text-white">
                Continue Live Inbox
              </h2>
              <div className="mt-2 rounded-lg border border-emerald-500/20 bg-emerald-500/[0.06] px-3 py-1.5 font-mono text-xs text-emerald-200 truncate">
                {inboxStatus.email_address}
              </div>
              <p className="mt-2.5 text-sm leading-relaxed text-slate-400">
                Jump straight into your 24/7 live IMAP scanner, threat alerts, and saved forensic case folders.
              </p>
            </div>

            <button
              type="button"
              onClick={onSelectDoorB}
              className="mt-6 inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/20 px-4 py-2.5 text-sm font-semibold text-emerald-200 transition hover:bg-emerald-500/30"
            >
              Open Live Dashboard
              <ArrowRight className="h-4 w-4" />
            </button>
          </SpotlightCard>
        )}

        {/* Door C — Connect New Inbox */}
        <SpotlightCard
          tint="amber"
          className="flex flex-col justify-between p-6 transition hover:-translate-y-0.5"
        >
          <div>
            <div className="mb-4 flex items-center justify-between">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-white/15 bg-white/[0.06] text-slate-200">
                <PlusCircle className="h-5 w-5" />
              </div>
              <span className="rounded-full border border-white/15 bg-white/[0.05] px-2.5 py-0.5 font-mono text-[11px] text-slate-300">
                DOOR C · 24/7 WATCH
              </span>
            </div>
            <h2 className="text-lg font-semibold text-white">
              Connect New Inbox
            </h2>
            <p className="mt-2 text-sm leading-relaxed text-slate-400">
              {hasSavedInbox
                ? "Add or replace your live email account using an encrypted 16-digit App Password over SSL (port 993)."
                : "Monitor Gmail, Yahoo, Zoho, or custom IMAP automatically using an encrypted 16-digit App Password."}
            </p>
          </div>

          <button
            type="button"
            onClick={onSelectDoorC}
            className="mt-6 inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-xl border border-white/15 bg-white/[0.08] px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-white/[0.14]"
          >
            <PlusCircle className="h-4 w-4" />
            + Connect New Account
          </button>
        </SpotlightCard>
      </div>

      {/* Footer Ethics & Demo Hint */}
      <div className="mt-8 flex flex-col items-center justify-between gap-3 rounded-2xl border border-white/[0.07] bg-white/[0.02] px-5 py-3.5 text-xs text-slate-400 sm:flex-row">
        <div className="flex items-center gap-2">
          <Lock className="h-4 w-4 text-emerald-400 shrink-0" />
          <span>
            Strict Ethics: Payloads never execute · PII masked by default · PDF reports are human-reviewed (no auto-reporting to police).
          </span>
        </div>
        <button
          type="button"
          onClick={onSeedDemo}
          disabled={demoLoading}
          className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border border-blue-500/30 bg-blue-500/10 px-3 py-1.5 text-xs font-medium text-blue-300 transition hover:bg-blue-500/20 disabled:opacity-50"
        >
          <Sparkles className="h-3.5 w-3.5" />
          {demoLoading ? "Loading Demo..." : "Load Demo Campaign"}
        </button>
      </div>
    </div>
  );
}
