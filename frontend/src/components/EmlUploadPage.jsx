import React, { useRef, useState } from "react";
import {
  CheckCircle2,
  ClipboardPaste,
  FileUp,
  Globe,
  HelpCircle,
  Lock,
  QrCode,
  ScanSearch,
  ShieldCheck,
  Sparkles,
  UploadCloud,
} from "lucide-react";
import SpotlightCard from "./SpotlightCard";

const THIRTEEN_PILLS = [
  { label: "AI & Hinglish/Gujlish", icon: Sparkles, color: "border-blue-500/30 bg-blue-500/10 text-blue-300" },
  { label: "Interactive X-Ray Highlights", icon: ScanSearch, color: "border-red-500/30 bg-red-500/10 text-red-300" },
  { label: "SPF/DKIM & Time-Zone Check", icon: ShieldCheck, color: "border-amber-500/30 bg-amber-500/10 text-amber-300" },
  { label: "World Map & VPN Trace", icon: Globe, color: "border-blue-500/30 bg-blue-500/10 text-blue-300" },
  { label: "QR Trap & Safe Link Preview", icon: QrCode, color: "border-amber-500/30 bg-amber-500/10 text-amber-300" },
  { label: "Campaign Graph & Forensic PDF", icon: CheckCircle2, color: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300" },
];

export default function EmlUploadPage({
  onUploadFile,
  onScanRaw,
  onScanSample,
  scanning,
  error,
}) {
  const [tab, setTab] = useState("file");
  const [dragOver, setDragOver] = useState(false);
  const [rawText, setRawText] = useState("");
  const fileInputRef = useRef(null);

  const handleFiles = (files) => {
    if (!files || !files.length) return;
    onUploadFile(files[0]);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setDragOver(false);
    handleFiles(e.dataTransfer.files);
  };

  const handleRawSubmit = (e) => {
    e.preventDefault();
    if (!rawText.trim()) return;
    onScanRaw(rawText);
  };

  return (
    <div className="mx-auto max-w-5xl px-4 py-8 sm:px-6">
      <SpotlightCard tint="blue" className="p-6 sm:p-8">
        {/* Mode Tabs */}
        <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-xl font-bold text-white sm:text-2xl">
              Quick Forensic Email Scan
            </h1>
            <p className="mt-1 text-xs text-slate-400">
              Analyze a single suspicious email instantly — runs through all 13 forensic checks without connecting an inbox.
            </p>
          </div>
          <div className="inline-flex rounded-xl border border-white/10 bg-[#090c12] p-1">
            <button
              type="button"
              onClick={() => setTab("file")}
              className={`inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-medium transition ${
                tab === "file"
                  ? "bg-blue-600 text-white"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <FileUp className="h-3.5 w-3.5" />
              Drag &amp; Drop File
            </button>
            <button
              type="button"
              onClick={() => setTab("raw")}
              className={`inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-medium transition ${
                tab === "raw"
                  ? "bg-blue-600 text-white"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <ClipboardPaste className="h-3.5 w-3.5" />
              Or Paste Raw Email Source
            </button>
          </div>
        </div>

        {tab === "file" ? (
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={handleDrop}
            className={`flex flex-col items-center justify-center rounded-2xl border-2 border-dashed px-6 py-12 text-center transition ${
              dragOver
                ? "border-blue-400 bg-blue-500/15 shadow-[0_0_32px_rgba(59,130,246,0.25)]"
                : "border-blue-500/35 bg-blue-500/[0.04] hover:border-blue-400/60"
            }`}
          >
            <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-blue-500/30 bg-blue-500/15 text-blue-400">
              <UploadCloud className="h-7 w-7" />
            </div>
            <p className="text-base font-semibold text-white">
              Drag &amp; Drop your <span className="font-mono text-blue-300">.eml</span> file here
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Supports standard <code className="text-slate-300">.eml</code> or raw email files up to 25 MB
            </p>

            <input
              ref={fileInputRef}
              type="file"
              accept=".eml,.txt,.msg,message/rfc822"
              className="hidden"
              onChange={(e) => handleFiles(e.target.files)}
            />

            <button
              type="button"
              disabled={scanning}
              onClick={() => fileInputRef.current?.click()}
              className="mt-5 inline-flex cursor-pointer items-center gap-2 rounded-xl bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white shadow-[0_0_24px_rgba(37,99,235,0.35)] transition hover:bg-blue-500 disabled:opacity-60"
            >
              <FileUp className="h-4 w-4" />
              {scanning ? "Running 13-Point Forensic Scan..." : "Browse .eml File"}
            </button>
          </div>
        ) : (
          <form onSubmit={handleRawSubmit} className="space-y-3">
            <textarea
              value={rawText}
              onChange={(e) => setRawText(e.target.value)}
              rows={9}
              placeholder="Paste raw RFC 5322 email source (including headers like From:, Reply-To:, Received:, Authentication-Results: and body)..."
              className="w-full rounded-xl border border-white/10 bg-[#07090e] p-4 font-mono text-xs text-slate-200 placeholder:text-slate-500 focus:border-blue-500/60 focus:outline-none"
            />
            <div className="flex justify-end">
              <button
                type="submit"
                disabled={scanning || !rawText.trim()}
                className="inline-flex cursor-pointer items-center gap-2 rounded-xl bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-blue-500 disabled:opacity-50"
              >
                <ScanSearch className="h-4 w-4" />
                {scanning ? "Scanning..." : "Run Forensic Scan"}
              </button>
            </div>
          </form>
        )}

        {/* Quick Sample Loader Buttons */}
        <div className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.07] pt-4">
          <span className="text-xs text-slate-400">
            Instant test samples (no file hunting needed):
          </span>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={scanning}
              onClick={() => onScanSample("safe")}
              className="cursor-pointer rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 transition hover:bg-emerald-500/20 disabled:opacity-50"
            >
              Try sample: Safe Notice
            </button>
            <button
              type="button"
              disabled={scanning}
              onClick={() => onScanSample("hinglish")}
              className="cursor-pointer rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-1.5 text-xs font-medium text-red-300 transition hover:bg-red-500/20 disabled:opacity-50"
            >
              Try sample: Hinglish BEC Scam
            </button>
            <button
              type="button"
              disabled={scanning}
              onClick={() => onScanSample("qr")}
              className="cursor-pointer rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-xs font-medium text-amber-300 transition hover:bg-amber-500/20 disabled:opacity-50"
            >
              Try sample: QR Trap
            </button>
          </div>
        </div>

        {error && (
          <div className="mt-4 rounded-xl border border-red-500/35 bg-red-500/10 px-4 py-2.5 text-xs text-red-200">
            {error}
          </div>
        )}

        {/* Green Privacy Shield */}
        <div className="mt-5 flex items-center gap-2.5 rounded-xl border border-emerald-500/25 bg-emerald-500/[0.08] px-4 py-2.5 text-xs text-emerald-200">
          <Lock className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>
            Privacy-First Mode: No inbox access needed · Tamper-proof SHA-256 Chain-of-Custody · Auto-deletes in 30 days
          </span>
        </div>
      </SpotlightCard>

      {/* Side-by-side Guide & 13-Point Features */}
      <div className="mt-5 grid grid-cols-1 gap-5 md:grid-cols-2">
        <SpotlightCard tint="blue" className="p-5">
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
            <HelpCircle className="h-4 w-4 text-blue-400" />
            How to get a .eml file (2 Seconds)
          </div>
          <ol className="space-y-2 text-xs text-slate-300">
            <li className="flex items-start gap-2.5">
              <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-blue-500/20 font-mono text-[11px] font-bold text-blue-300">
                1
              </span>
              <span>Open the suspicious email in Gmail, Outlook, or Yahoo.</span>
            </li>
            <li className="flex items-start gap-2.5">
              <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-blue-500/20 font-mono text-[11px] font-bold text-blue-300">
                2
              </span>
              <span>Click the three-dots (<code className="text-slate-200">⋮</code>) menu in the top-right corner of the message.</span>
            </li>
            <li className="flex items-start gap-2.5">
              <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-blue-500/20 font-mono text-[11px] font-bold text-blue-300">
                3
              </span>
              <span>Select <strong>&ldquo;Download message&rdquo;</strong> (Gmail) or <strong>&ldquo;Save as&rdquo;</strong> (Outlook) and drop it above.</span>
            </li>
          </ol>
        </SpotlightCard>

        <SpotlightCard tint="blue" className="p-5">
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
            13-Point Forensic Scan Includes
          </div>
          <div className="flex flex-wrap gap-2">
            {THIRTEEN_PILLS.map((pill) => {
              const Icon = pill.icon;
              return (
                <span
                  key={pill.label}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] font-medium ${pill.color}`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {pill.label}
                </span>
              );
            })}
          </div>
        </SpotlightCard>
      </div>
    </div>
  );
}
