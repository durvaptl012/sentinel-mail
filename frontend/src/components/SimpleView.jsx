import React from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  FileDown,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import SpotlightCard from "./SpotlightCard";

export default function SimpleView({
  caseData,
  onSwitchToPro,
  onDownloadPdf,
}) {
  if (!caseData) {
    return (
      <SpotlightCard className="p-8 text-center">
        <p className="text-sm text-slate-400">
          No email selected yet. Upload a <code className="text-slate-200">.eml</code> file or connect your live inbox to see results.
        </p>
      </SpotlightCard>
    );
  }

  const score = caseData.scores?.fraud_score ?? 0;
  const simple = caseData.simple_view || {};
  const isCritical = score >= 70;
  const isWarning = score >= 40 && score < 70;

  const tint = isCritical ? "red" : isWarning ? "amber" : "green";
  const barColor = isCritical
    ? "bg-red-500 shadow-[0_0_18px_rgba(239,68,68,0.5)]"
    : isWarning
    ? "bg-amber-500 shadow-[0_0_18px_rgba(245,158,11,0.45)]"
    : "bg-emerald-500 shadow-[0_0_18px_rgba(16,185,129,0.4)]";

  const textColor = isCritical
    ? "text-red-400"
    : isWarning
    ? "text-amber-400"
    : "text-emerald-400";

  const warningLine = isCritical
    ? "Do NOT pay, do NOT click links, and do NOT scan QR codes."
    : isWarning
    ? "Verify this sender independently before clicking links or replying."
    : "No dangerous scam patterns were detected in this message.";

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      {/* Verdict Hero Card */}
      <SpotlightCard tint={tint} className="p-6 sm:p-8">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-4">
            <div
              className={`flex h-14 w-14 shrink-0 items-center justify-center rounded-2xl border ${
                isCritical
                  ? "border-red-500/35 bg-red-500/15 text-red-400"
                  : isWarning
                  ? "border-amber-500/35 bg-amber-500/15 text-amber-400"
                  : "border-emerald-500/35 bg-emerald-500/15 text-emerald-400"
              }`}
            >
              {isCritical ? (
                <ShieldAlert className="h-7 w-7" />
              ) : isWarning ? (
                <AlertTriangle className="h-7 w-7" />
              ) : (
                <ShieldCheck className="h-7 w-7" />
              )}
            </div>
            <div>
              <p className="font-mono text-xs uppercase tracking-wider text-slate-400">
                {caseData.case_code} · Plain-English Verdict
              </p>
              <h2 className={`mt-1 text-xl font-bold sm:text-2xl ${textColor}`}>
                {simple.verdict_title || "EMAIL ASSESSMENT"} ({score}% Risk)
              </h2>
              <p className="mt-1.5 text-sm text-slate-200">{warningLine}</p>
            </div>
          </div>

          <div className="text-left sm:text-right">
            <span className="inline-block rounded-xl border border-white/10 bg-white/[0.04] px-3 py-1.5 text-xs font-medium text-slate-200">
              {caseData.scores?.classification}
            </span>
          </div>
        </div>

        {/* Horizontal Risk Bar */}
        <div className="mt-6">
          <div className="mb-1.5 flex justify-between text-xs text-slate-400">
            <span>Safety Meter</span>
            <span className={`font-mono font-semibold ${textColor}`}>{score} / 100</span>
          </div>
          <div className="h-3 w-full overflow-hidden rounded-full bg-white/[0.07]">
            <div
              className={`h-full rounded-full transition-all duration-700 ${barColor}`}
              style={{ width: `${Math.max(4, score)}%` }}
            />
          </div>
        </div>

        {simple.summary && (
          <p className="mt-4 rounded-xl border border-white/[0.07] bg-white/[0.03] px-4 py-2.5 text-xs leading-relaxed text-slate-300">
            {simple.summary}
          </p>
        )}
      </SpotlightCard>

      {/* Reasons & Next Steps */}
      <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
        <SpotlightCard tint={tint} className="p-6">
          <h3 className="text-base font-semibold text-white">
            {score >= 40 ? "Why is this suspicious? (In plain words)" : "Why does this look safe?"}
          </h3>
          <ul className="mt-4 space-y-3">
            {(simple.reasons || []).map((reason, idx) => (
              <li
                key={idx}
                className="flex items-start gap-3 rounded-xl border border-white/[0.06] bg-white/[0.02] p-3 text-sm text-slate-200"
              >
                {score >= 40 ? (
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                ) : (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                )}
                <span className="leading-relaxed">{reason}</span>
              </li>
            ))}
          </ul>
        </SpotlightCard>

        <SpotlightCard tint="blue" className="p-6">
          <h3 className="text-base font-semibold text-white">
            What should you do now?
          </h3>
          <ol className="mt-4 space-y-3">
            {(simple.next_steps || []).map((step, idx) => (
              <li
                key={idx}
                className="flex items-start gap-3 rounded-xl border border-white/[0.06] bg-white/[0.02] p-3 text-sm text-slate-200"
              >
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-blue-500/20 font-mono text-xs font-bold text-blue-300">
                  {idx + 1}
                </span>
                <span className="leading-relaxed">{step}</span>
              </li>
            ))}
          </ol>
        </SpotlightCard>
      </div>

      {/* Bottom CTAs */}
      <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
        <button
          type="button"
          onClick={onSwitchToPro}
          className="inline-flex cursor-pointer items-center gap-2 rounded-xl bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white shadow-[0_0_24px_rgba(37,99,235,0.35)] transition hover:bg-blue-500"
        >
          Switch to Pro View for Full Technical Proof
          <ArrowRight className="h-4 w-4" />
        </button>

        <button
          type="button"
          onClick={onDownloadPdf}
          className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-white/15 bg-white/[0.06] px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-white/[0.12]"
        >
          <FileDown className="h-4 w-4 text-blue-300" />
          Download Report PDF
        </button>
      </div>
    </div>
  );
}
