import React, { useState } from "react";
import {
  AlertCircle,
  ExternalLink,
  Eye,
  Link2,
  Loader2,
  Paperclip,
  QrCode,
  ShieldAlert,
} from "lucide-react";
import { api } from "../api";
import SpotlightCard from "./SpotlightCard";

export default function PayloadPanel({ caseData }) {
  const payloads = caseData?.payloads || {};
  const urls = payloads.urls || [];
  const qrCodes = payloads.qr_codes || [];
  const attachments = payloads.attachments || [];

  const [scanState, setScanState] = useState({});

  const handleCapturePreview = async (url) => {
    setScanState((prev) => ({ ...prev, [url]: { loading: true } }));
    try {
      const res = await api.runUrlscan(url, caseData?.case_code);
      setScanState((prev) => ({ ...prev, [url]: { loading: false, data: res } }));
    } catch (err) {
      setScanState((prev) => ({
        ...prev,
        [url]: { loading: false, data: { status: "unavailable", reason: err.message } },
      }));
    }
  };

  return (
    <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
      {/* Left Card: QR Code Extractor */}
      <SpotlightCard tint={qrCodes.length > 0 ? "amber" : "blue"} className="min-w-0 overflow-hidden p-4">
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center gap-2 text-xs font-semibold text-white">
            <QrCode className="h-4 w-4 text-amber-400" />
            QR Code Trap Scanner
          </div>
          <span className="font-mono text-[10px] text-slate-400">
            OpenCV Passive Decode
          </span>
        </div>

        {qrCodes.length === 0 ? (
          <div className="rounded-xl border border-white/[0.07] bg-[#07090e] px-3 py-6 text-center text-xs text-slate-400">
            No QR code attached or embedded in this email.
          </div>
        ) : (
          <div className="space-y-3">
            {qrCodes.map((qr, idx) => (
              <div
                key={idx}
                className="rounded-xl border border-amber-500/30 bg-amber-500/[0.06] p-3 text-xs"
              >
                <div className="flex items-start gap-3">
                  {qr.thumbnail_data_uri && (
                    <img
                      src={qr.thumbnail_data_uri}
                      alt={qr.filename}
                      className="h-16 w-16 shrink-0 rounded-lg border border-white/15 bg-white p-1 object-contain"
                    />
                  )}
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5 font-mono text-[10px] text-amber-300">
                      <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
                      <span>{qr.kind === "upi_payment" ? "UPI PAYMENT TRAP" : "QR PAYLOAD DECODED"}</span>
                    </div>
                    <p className="mt-1 break-all font-mono text-[11px] text-white">
                      {qr.payload}
                    </p>
                    {qr.upi_details?.payee_vpa && (
                      <p className="mt-1 text-[11px] text-slate-300">
                        Payee: <span className="font-mono text-amber-200">{qr.upi_details.payee_vpa}</span>
                        {qr.upi_details.amount ? ` · ₹${qr.upi_details.amount}` : ""}
                      </p>
                    )}
                  </div>
                </div>
                {qr.flags?.length > 0 && (
                  <ul className="mt-2 space-y-1 border-t border-white/10 pt-2 text-[11px] text-amber-200">
                    {qr.flags.map((fl, fIdx) => (
                      <li key={fIdx}>• {fl}</li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>
        )}

        {/* Attachments summary */}
        {attachments.length > 0 && (
          <div className="mt-3 border-t border-white/[0.07] pt-3">
            <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-medium text-slate-300">
              <Paperclip className="h-3.5 w-3.5 text-slate-400" />
              Attachments ({attachments.length})
            </div>
            <div className="space-y-1.5">
              {attachments.map((att, idx) => (
                <div
                  key={idx}
                  className={`rounded-lg border px-2.5 py-1.5 text-[11px] ${
                    att.is_risky_extension
                      ? "border-red-500/35 bg-red-500/10 text-red-200"
                      : "border-white/10 bg-[#07090e] text-slate-300"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono">{att.filename}</span>
                    <span className="shrink-0 text-[10px] text-slate-400">
                      {Math.max(1, Math.round(att.size_bytes / 1024))} KB
                    </span>
                  </div>
                  <p className="mt-0.5 truncate font-mono text-[9px] text-slate-500">
                    SHA-256: {att.sha256}
                  </p>
                </div>
              ))}
            </div>
          </div>
        )}
      </SpotlightCard>

      {/* Right Card: Link Unwrapper & Safe Webpage Preview */}
      <SpotlightCard tint={urls.some((u) => u.is_suspicious) ? "red" : "blue"} className="min-w-0 overflow-hidden p-4">
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center gap-2 text-xs font-semibold text-white">
            <Link2 className="h-4 w-4 text-blue-400" />
            Link Unwrapper &amp; Safe Preview
          </div>
          <span className="font-mono text-[10px] text-slate-400">
            SSRF-Guarded
          </span>
        </div>

        {urls.length === 0 ? (
          <div className="rounded-xl border border-white/[0.07] bg-[#07090e] px-3 py-6 text-center text-xs text-slate-400">
            No external URLs detected in this email.
          </div>
        ) : (
          <div className="space-y-3">
            {urls.map((u, idx) => {
              const st = scanState[u.final_url];
              const hopCount = Math.max(0, (u.redirect_chain?.length || 1) - 1);
              return (
                <div
                  key={idx}
                  className={`min-w-0 overflow-hidden rounded-xl border p-3 text-xs ${
                    u.is_suspicious
                      ? "border-red-500/30 bg-red-500/[0.06]"
                      : "border-white/10 bg-[#07090e]"
                  }`}
                >
                  <p className="break-all [overflow-wrap:anywhere] font-mono text-[11px] text-white">
                    {u.final_url}
                  </p>
                  {hopCount > 0 && (
                    <p className="mt-1 break-all [overflow-wrap:anywhere] text-[10px] text-amber-300">
                      Unwrapped {hopCount} redirect hop(s) from {u.original_url}
                    </p>
                  )}

                  {u.flags?.length > 0 && (
                    <div className="mt-1.5 flex flex-wrap gap-1">
                      {u.flags.map((f, fIdx) => (
                        <span
                          key={fIdx}
                          className="max-w-full break-words rounded border border-red-500/30 bg-red-500/15 px-1.5 py-0.5 text-[10px] text-red-200"
                        >
                          {f}
                        </span>
                      ))}
                    </div>
                  )}

                  <div className="mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-white/10 pt-2">
                    <span className="font-mono text-[10px] text-slate-400">
                      VT:{" "}
                      {u.virustotal?.status === "checked"
                        ? `${u.virustotal.positives}/${u.virustotal.total} flagged`
                        : u.virustotal?.status || "skipped"}
                    </span>

                    {!u.final_url.startsWith("upi://") && (
                      <button
                        type="button"
                        disabled={st?.loading}
                        onClick={() => handleCapturePreview(u.final_url)}
                        className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-blue-500/35 bg-blue-500/15 px-2.5 py-1 text-[11px] font-medium text-blue-300 transition hover:bg-blue-500/25 disabled:opacity-50"
                      >
                        {st?.loading ? (
                          <>
                            <Loader2 className="h-3 w-3 animate-spin" />
                            Capturing (~10–30s)...
                          </>
                        ) : (
                          <>
                            <Eye className="h-3 w-3" />
                            Safe Webpage Preview
                          </>
                        )}
                      </button>
                    )}
                  </div>

                  {st?.data && (
                    <div className="mt-2.5 rounded-lg border border-white/10 bg-black/40 p-2.5">
                      {st.data.screenshot_url ? (
                        <div className="space-y-2">
                          <img
                            src={st.data.screenshot_url}
                            alt="Safe urlscan.io remote preview"
                            className="max-h-40 w-full rounded border border-white/10 object-cover"
                          />
                          {st.data.report_url && (
                            <a
                              href={st.data.report_url}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 text-[11px] text-blue-300 hover:underline"
                            >
                              View full urlscan.io sandbox report
                              <ExternalLink className="h-3 w-3" />
                            </a>
                          )}
                        </div>
                      ) : (
                        <div className="flex items-start gap-2 text-[11px] text-slate-300">
                          <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                          <span>{st.data.reason}</span>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </SpotlightCard>
    </div>
  );
}
