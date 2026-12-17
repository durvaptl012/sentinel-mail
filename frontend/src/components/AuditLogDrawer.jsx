import React from "react";
import { History, X } from "lucide-react";

export default function AuditLogDrawer({ open, onClose, logs = [] }) {
  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm">
      <div className="flex h-full w-full max-w-lg flex-col border-l border-white/10 bg-[#0b0e16] p-6 shadow-2xl">
        <div className="flex items-center justify-between border-b border-white/10 pb-4">
          <div className="flex items-center gap-2.5">
            <History className="h-5 w-5 text-blue-400" />
            <div>
              <h2 className="text-base font-bold text-white">
                Activity &amp; Chain-of-Custody Log
              </h2>
              <p className="text-xs text-slate-400">
                Tamper-evident audit history of scans, exports, and privacy settings
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="cursor-pointer rounded-lg p-1.5 text-slate-400 hover:bg-white/10 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-4 flex-1 space-y-2.5 overflow-y-auto pr-1">
          {logs.length === 0 ? (
            <p className="py-10 text-center text-xs text-slate-500">
              No audit events logged yet.
            </p>
          ) : (
            logs.map((entry) => (
              <div
                key={entry.id}
                className="rounded-xl border border-white/[0.08] bg-[#07090e] p-3 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="rounded border border-blue-500/30 bg-blue-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-blue-300">
                    {entry.event_type}
                  </span>
                  <span className="font-mono text-[10px] text-slate-500">
                    {entry.created_at}
                  </span>
                </div>
                <p className="mt-1.5 text-slate-200">{entry.summary}</p>
                {entry.case_code && (
                  <p className="mt-1 font-mono text-[10px] text-slate-400">
                    Case: {entry.case_code}
                  </p>
                )}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
