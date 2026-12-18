import React, { useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FileDown,
  Languages,
  Lock,
  Paperclip,
  QrCode,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import SpotlightCard from "./SpotlightCard";

const BODY_URL_REGEX = /((?:https?:\/\/|upi:\/\/)[^\s<>)"']+)/gi;

function defangUrl(rawUrl) {
  return rawUrl
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/^upi:\/\//i, "upi[disabled]://");
}

function renderSafeBodyNodes(text) {
  if (!text) return null;
  const parts = text.split(BODY_URL_REGEX);
  return parts.map((part, idx) => {
    if (!part) return null;
    if (/^(?:https?:\/\/|upi:\/\/)/i.test(part)) {
      return (
        <span
          key={idx}
          title="Link disabled for your safety"
          className="inline whitespace-normal break-all [overflow-wrap:anywhere] rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[12px] text-amber-200 select-all"
        >
          {defangUrl(part)}{" "}
          <span className="text-[10px] text-amber-300/75 whitespace-nowrap">(disabled)</span>
        </span>
      );
    }
    return <React.Fragment key={idx}>{part}</React.Fragment>;
  });
}

export default function SimpleView({
  caseData,
  onSwitchToPro,
  onDownloadPdf,
}) {
  const [expanded, setExpanded] = useState(false);
  const previewCardRef = useRef(null);

  const bodyText = caseData?.body_text || "";
  const isLongBody = useMemo(() => {
    return bodyText.length > 360 || bodyText.split("\n").length > 6;
  }, [bodyText]);

  const safeBodyNodes = useMemo(() => renderSafeBodyNodes(bodyText), [bodyText]);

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
  const meta = caseData.metadata || {};
  const headers = caseData.headers || {};
  const payloads = caseData.payloads || {};
  const ai = caseData.ai_analysis || {};
  const custody = caseData.chain_of_custody || {};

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

  const attachments = payloads.attachments || [];
  const qrCodes = payloads.qr_codes || [];
  const imageCount = attachments.filter((a) => a.is_image).length;
  const attachmentLabel =
    attachments.length === 0
      ? "No attachments"
      : imageCount === attachments.length
      ? `${imageCount} image attachment${imageCount > 1 ? "s" : ""}`
      : `${attachments.length} attachment${attachments.length > 1 ? "s" : ""}`;

  const detectedLangs = ai.detected_languages || [];
  const hasRegionalLanguage = detectedLangs.some((lang) =>
    ["hindi", "hinglish", "gujarati", "gujlish"].includes(String(lang).toLowerCase())
  );
  const plainEnglishMeaning = ai.translation_summary || simple.summary || "";

  const handleToggleExpand = () => {
    if (expanded) {
      setExpanded(false);
      requestAnimationFrame(() => {
        const rect = previewCardRef.current?.getBoundingClientRect();
        if (rect && rect.top < 80) {
          previewCardRef.current.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      });
    } else {
      setExpanded(true);
    }
  };

  return (
    <div className="mx-auto max-w-4xl min-w-0 space-y-5">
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

      {/* Safe Copy of This Email (Read-Only Snapshot) */}
      <div ref={previewCardRef} className="min-w-0 max-w-full scroll-mt-24">
        <SpotlightCard tint="blue" className="min-w-0 max-w-full overflow-hidden">
          {/* Top Locked Status Strip */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-500/20 bg-gradient-to-r from-amber-500/[0.10] via-blue-500/[0.08] to-transparent px-5 py-2.5">
            <div className="flex items-center gap-2 text-xs font-medium text-amber-100">
              <Lock className="h-3.5 w-3.5 shrink-0 text-amber-400" />
              <span>
                Safe Read-Only Preview — Links disabled, images &amp; scripts blocked
              </span>
            </div>

            <span className="text-[11px] font-medium text-slate-400">
              Safe Copy of This Email
            </span>
          </div>

          <div className="min-w-0 max-w-full p-5 sm:p-6 space-y-4">
          {/* Authentic Locked Email Header Rows */}
          <div className="space-y-2 rounded-xl border border-white/[0.08] bg-[#07090e]/90 p-4 text-xs">
            <div className="flex flex-wrap items-baseline gap-2">
              <span className="w-20 shrink-0 font-medium text-slate-400">From:</span>
              <span className="text-slate-100 break-all">
                {meta.sender_display ? (
                  <>
                    <strong className="font-semibold text-white">{meta.sender_display}</strong>{" "}
                    <span className="font-mono text-slate-300">&lt;{meta.sender_email || "unknown"}&gt;</span>
                  </>
                ) : (
                  <span className="font-mono text-slate-200">{meta.sender_email || "Unknown sender"}</span>
                )}
              </span>
            </div>

            {meta.reply_to_email && (
              <div className="flex flex-wrap items-center gap-2">
                <span className="w-20 shrink-0 font-medium text-slate-400">Reply-To:</span>
                <span className="font-mono text-slate-200 break-all">{meta.reply_to_email}</span>
                {headers.reply_to_mismatch && (
                  <span className="rounded-full border border-red-500/35 bg-red-500/15 px-2 py-0.5 text-[10px] font-semibold text-red-300">
                    Different Reply Address
                  </span>
                )}
              </div>
            )}

            <div className="flex flex-wrap items-baseline gap-2">
              <span className="w-20 shrink-0 font-medium text-slate-400">Subject:</span>
              <span className="font-semibold text-white">{meta.subject || "(No Subject)"}</span>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-white/[0.06]">
              <div className="flex flex-wrap items-baseline gap-2">
                <span className="w-20 shrink-0 font-medium text-slate-400">Date:</span>
                <span className="text-slate-300">
                  {meta.email_date || custody.ingested_ist || "Unknown date"}
                </span>
              </div>

              <div className="inline-flex items-center gap-1.5 rounded-full border border-white/10 bg-white/[0.04] px-2.5 py-1 text-[11px] text-slate-300">
                <Paperclip className="h-3 w-3 text-slate-400" />
                <span>{attachmentLabel}</span>
                {qrCodes.length > 0 && (
                  <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/35 bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-amber-300">
                    <QrCode className="h-3 w-3" />
                    QR detected
                  </span>
                )}
              </div>
            </div>
          </div>

          {/* 1-Line Plain English Meaning Note for Hindi / Hinglish / Gujarati */}
          {hasRegionalLanguage && plainEnglishMeaning && (
            <div className="flex items-start gap-2 rounded-xl border border-blue-500/25 bg-blue-500/[0.07] px-3.5 py-2 text-xs text-blue-100">
              <Languages className="mt-0.5 h-3.5 w-3.5 shrink-0 text-blue-400" />
              <p className="leading-snug">
                <strong className="text-blue-300">Plain English Meaning:</strong>{" "}
                {plainEnglishMeaning}
              </p>
            </div>
          )}

          {/* Safe Plain-Text Email Body with Defanged Non-Clickable URLs */}
          <div className="min-w-0 max-w-full overflow-hidden rounded-xl border border-white/[0.08] bg-[#06080d] p-4">
            <div className="relative min-w-0 max-w-full overflow-hidden">
              <div
                className={`min-w-0 max-w-full whitespace-pre-wrap break-words [overflow-wrap:anywhere] text-sm leading-relaxed text-slate-200 ${
                  !expanded && isLongBody ? "max-h-44 overflow-hidden" : ""
                }`}
              >
                {safeBodyNodes}
              </div>

              {!expanded && isLongBody && (
                <div className="pointer-events-none absolute inset-x-0 bottom-0 h-14 bg-gradient-to-t from-[#06080d] to-transparent" />
              )}
            </div>

            {isLongBody && (
              <div className="mt-3 flex justify-center pt-1">
                <button
                  type="button"
                  onClick={handleToggleExpand}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.06] px-3.5 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-white/[0.12] hover:text-white"
                >
                  {expanded ? (
                    <>
                      Show less <ChevronUp className="h-3.5 w-3.5" />
                    </>
                  ) : (
                    <>
                      Show more <ChevronDown className="h-3.5 w-3.5" />
                    </>
                  )}
                </button>
              </div>
            )}
          </div>
        </div>
        </SpotlightCard>
      </div>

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
