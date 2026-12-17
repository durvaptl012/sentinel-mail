import React, { useEffect, useState } from "react";
import {
  Database,
  RefreshCw,
  Save,
  Trash2,
  Unplug,
  X,
} from "lucide-react";

export default function SettingsDrawer({
  open,
  onClose,
  settings,
  inboxStatus,
  onSaveSettings,
  onSeedDemo,
  onClearDemo,
  onPollNow,
  onDisconnectInbox,
  onOpenConnectModal,
}) {
  const [scanInterval, setScanInterval] = useState(10);
  const [retentionDays, setRetentionDays] = useState(30);
  const [maskPiiDefault, setMaskPiiDefault] = useState(true);
  const [confirmDisconnect, setConfirmDisconnect] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (settings) {
      setScanInterval(settings.scan_interval_seconds ?? 10);
      setRetentionDays(settings.retention_days ?? 30);
      setMaskPiiDefault(settings.mask_pii_default ?? true);
    }
  }, [settings, open]);

  if (!open) return null;

  const handleSave = async (e) => {
    e.preventDefault();
    setSaving(true);
    try {
      await onSaveSettings({
        scan_interval_seconds: Number(scanInterval),
        retention_days: Number(retentionDays),
        mask_pii_default: maskPiiDefault,
      });
      onClose();
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm">
      <div className="flex h-full w-full max-w-md flex-col border-l border-white/10 bg-[#0b0e16] p-6 shadow-2xl overflow-y-auto">
        <div className="flex items-center justify-between border-b border-white/10 pb-4">
          <div>
            <h2 className="text-lg font-bold text-white">Sentinel Mail Settings</h2>
            <p className="text-xs text-slate-400">
              Scanner speed, privacy retention &amp; live inbox controls
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="cursor-pointer rounded-lg p-1.5 text-slate-400 hover:bg-white/10 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSave} className="mt-5 space-y-5">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">
              Live Inbox Scan Speed
            </label>
            <select
              value={scanInterval}
              onChange={(e) => setScanInterval(Number(e.target.value))}
              className="w-full rounded-xl border border-white/10 bg-[#07090e] px-3 py-2.5 text-sm text-white"
            >
              <option value={5}>Every 5 seconds</option>
              <option value={10}>Every 10 seconds (Default)</option>
              <option value={30}>Every 30 seconds</option>
              <option value={60}>Every 1 minute</option>
            </select>
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">
              Auto-Delete Retention Window
            </label>
            <select
              value={retentionDays}
              onChange={(e) => setRetentionDays(Number(e.target.value))}
              className="w-full rounded-xl border border-white/10 bg-[#07090e] px-3 py-2.5 text-sm text-white"
            >
              <option value={7}>7 Days</option>
              <option value={30}>30 Days (Default)</option>
              <option value={90}>90 Days</option>
            </select>
            <p className="mt-1 text-[11px] text-slate-500">
              Cases older than this window are automatically purged on startup &amp; hourly checks.
            </p>
          </div>

          <label className="flex cursor-pointer items-center justify-between rounded-xl border border-white/10 bg-[#07090e] px-3.5 py-3">
            <div>
              <span className="block text-xs font-medium text-white">
                Hide Private Details by Default (Mask PII)
              </span>
              <span className="text-[11px] text-slate-400">
                Masks phone numbers, Aadhaar, PAN, cards, OTPs &amp; victim emails
              </span>
            </div>
            <input
              type="checkbox"
              checked={maskPiiDefault}
              onChange={(e) => setMaskPiiDefault(e.target.checked)}
              className="h-4 w-4 accent-blue-500"
            />
          </label>

          <button
            type="submit"
            disabled={saving}
            className="inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-500 disabled:opacity-60"
          >
            <Save className="h-4 w-4" />
            {saving ? "Saving..." : "Save Preferences"}
          </button>
        </form>

        {/* Live Inbox Section */}
        <div className="mt-7 border-t border-white/10 pt-5 space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Live Auto-Scan Inbox
          </h3>
          {inboxStatus?.has_saved_inbox ? (
            <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/[0.06] p-3.5 text-xs space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="font-mono font-semibold text-emerald-200 truncate">
                  {inboxStatus.email_address}
                </span>
                <span className="rounded bg-emerald-500/20 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300 uppercase">
                  {inboxStatus.status}
                </span>
              </div>
              {inboxStatus.last_error && (
                <p className="rounded bg-red-500/15 p-2 text-[11px] text-red-200">
                  {inboxStatus.last_error}
                </p>
              )}
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={onPollNow}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.07] px-3 py-1.5 text-xs text-white hover:bg-white/15"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  Sync Inbox Now
                </button>
                {!confirmDisconnect ? (
                  <button
                    type="button"
                    onClick={() => setConfirmDisconnect(true)}
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-red-500/35 bg-red-500/10 px-3 py-1.5 text-xs text-red-300 hover:bg-red-500/20"
                  >
                    <Unplug className="h-3.5 w-3.5" />
                    Disconnect Inbox
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => {
                      setConfirmDisconnect(false);
                      onDisconnectInbox();
                    }}
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-red-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-500"
                  >
                    Confirm Delete Credentials
                  </button>
                )}
              </div>
            </div>
          ) : (
            <div className="rounded-xl border border-white/10 bg-[#07090e] p-3.5 text-xs text-slate-400">
              <p>No live inbox connected. You are in privacy-first .eml mode.</p>
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onOpenConnectModal();
                }}
                className="mt-2.5 inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-blue-500/35 bg-blue-500/15 px-3 py-1.5 text-xs font-medium text-blue-300 hover:bg-blue-500/25"
              >
                + Connect Live Inbox
              </button>
            </div>
          )}
        </div>

        {/* Demo Campaign Data */}
        <div className="mt-7 border-t border-white/10 pt-5 space-y-2.5">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Demo Campaign Data
          </h3>
          <p className="text-[11px] text-slate-400">
            Load or clear the 2 historical demo cases (CASE-2026-098, CASE-2026-101) used to demonstrate Campaign Graph linking.
          </p>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={onSeedDemo}
              className="inline-flex flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-xl border border-blue-500/35 bg-blue-500/15 px-3 py-2 text-xs font-medium text-blue-300 hover:bg-blue-500/25"
            >
              <Database className="h-3.5 w-3.5" />
              Load Demo Campaign
            </button>
            <button
              type="button"
              onClick={onClearDemo}
              className="inline-flex flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-xl border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs font-medium text-red-300 hover:bg-red-500/20"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear Demo Cases
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
