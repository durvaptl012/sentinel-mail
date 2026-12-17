import React from "react";
import {
  AlertTriangle,
  CheckCircle2,
  FileDown,
  FolderPlus,
  MailWarning,
  ShieldAlert,
} from "lucide-react";

export default function AlertBanner({
  caseData,
  onDownloadPdf,
  onOpenTakedown,
  onOpenAssignCampaign,
}) {
  if (!caseData) return null;

  const score = caseData.scores?.fraud_score ?? 0;
  const classification = caseData.scores?.classification || "Suspicious";
  const caseCode = caseData.case_code;
  const subject = caseData.metadata?.subject || "(No Subject)";

  const isCritical = score >= 70;
  const isWarning = score >= 40 && score < 70;

  const styles = isCritical
    ? {
        wrap: "border-red-500/35 bg-red-500/[0.08] text-red-100",
        badge: "bg-red-500/20 text-red-300 border-red-500/40",
        icon: <ShieldAlert className="h-5 w-5 text-red-400 shrink-0" />,
        headline: `CRITICAL THREAT DETECTED (${score}/100 · ${classification})`,
      }
    : isWarning
    ? {
        wrap: "border-amber-500/35 bg-amber-500/[0.08] text-amber-100",
        badge: "bg-amber-500/20 text-amber-300 border-amber-500/40",
        icon: <AlertTriangle className="h-5 w-5 text-amber-400 shrink-0" />,
        headline: `SUSPICIOUS EMAIL WARNING (${score}/100 · ${classification})`,
      }
    : {
        wrap: "border-emerald-500/30 bg-emerald-500/[0.07] text-emerald-100",
        badge: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40",
        icon: <CheckCircle2 className="h-5 w-5 text-emerald-400 shrink-0" />,
        headline: `LOW RISK / VERIFIED (${score}/100 · ${classification})`,
      };

  return (
    <div className={`rounded-2xl border px-4 py-3 backdrop-blur-md ${styles.wrap}`}>
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex items-start gap-3">
          <div className="mt-0.5">{styles.icon}</div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className={`rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${styles.badge}`}>
                {caseCode}
              </span>
              <span className="text-sm font-semibold tracking-tight">{styles.headline}</span>
            </div>
            <p className="mt-0.5 text-xs text-slate-300 line-clamp-1">
              Subject: <span className="text-white">{subject}</span>
              {caseData.campaign?.campaign_name && (
                <span className="ml-2 text-blue-300">
                  · Campaign: {caseData.campaign.campaign_name}
                </span>
              )}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onDownloadPdf}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.07] px-3 py-1.5 text-xs font-medium text-white transition hover:bg-white/[0.14]"
          >
            <FileDown className="h-3.5 w-3.5 text-blue-300" />
            Download Forensic PDF
          </button>

          <button
            type="button"
            onClick={onOpenTakedown}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.07] px-3 py-1.5 text-xs font-medium text-white transition hover:bg-white/[0.14]"
          >
            <MailWarning className="h-3.5 w-3.5 text-amber-300" />
            Generate Takedown Email
          </button>

          <button
            type="button"
            onClick={onOpenAssignCampaign}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.07] px-3 py-1.5 text-xs font-medium text-white transition hover:bg-white/[0.14]"
          >
            <FolderPlus className="h-3.5 w-3.5 text-blue-300" />
            Add to Campaign
          </button>
        </div>
      </div>
    </div>
  );
}
