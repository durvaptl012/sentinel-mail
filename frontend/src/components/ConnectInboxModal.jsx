import React, { useState } from "react";
import {
  ChevronDown,
  ChevronUp,
  Eye,
  EyeOff,
  HelpCircle,
  KeyRound,
  Mail,
  X,
} from "lucide-react";
import SpotlightCard from "./SpotlightCard";

const PROVIDERS = [
  { id: "gmail", label: "Gmail (imap.gmail.com)" },
  { id: "yahoo", label: "Yahoo Mail (imap.mail.yahoo.com)" },
  { id: "zoho_global", label: "Zoho Mail Global (imap.zoho.com)" },
  { id: "zoho_in", label: "Zoho Mail India (imap.zoho.in)" },
  { id: "custom", label: "Other / Custom IMAP Server" },
];

export default function ConnectInboxModal({
  open,
  onClose,
  onConnect,
  loading,
  error,
}) {
  const [provider, setProvider] = useState("gmail");
  const [imapHost, setImapHost] = useState("");
  const [imapPort, setImapPort] = useState("993");
  const [emailAddress, setEmailAddress] = useState("");
  const [appPassword, setAppPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [showHelp, setShowHelp] = useState(false);
  const [showOptional, setShowOptional] = useState(false);

  const [scanInterval, setScanInterval] = useState(10);
  const [retentionDays, setRetentionDays] = useState(30);
  const [maskPii, setMaskPii] = useState(true);

  if (!open) return null;

  const handleSubmit = (e) => {
    e.preventDefault();
    onConnect({
      provider,
      imap_host: provider === "custom" ? imapHost : undefined,
      imap_port: provider === "custom" ? Number(imapPort || 993) : 993,
      email_address: emailAddress.trim(),
      app_password: appPassword,
      scan_interval_seconds: Number(scanInterval),
      retention_days: Number(retentionDays),
      mask_pii_default: maskPii,
    });
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
      <SpotlightCard tint="blue" className="w-full max-w-lg p-6">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-blue-500/30 bg-blue-500/15 text-blue-400">
              <Mail className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-white">
                Connect Live Inbox (IMAP SSL)
              </h2>
              <p className="text-xs text-slate-400">
                Uses read-only BODY.PEEK[] — never marks unread emails as read.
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

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          {/* Provider */}
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">
              Email Provider
            </label>
            <select
              value={provider}
              onChange={(e) => setProvider(e.target.value)}
              className="w-full rounded-xl border border-white/10 bg-[#090c12] px-3 py-2.5 text-sm text-white focus:border-blue-500 focus:outline-none"
            >
              {PROVIDERS.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
          </div>

          {provider === "custom" && (
            <div className="grid grid-cols-3 gap-3">
              <div className="col-span-2">
                <label className="mb-1.5 block text-xs font-medium text-slate-300">
                  IMAP Host
                </label>
                <input
                  type="text"
                  required
                  value={imapHost}
                  onChange={(e) => setImapHost(e.target.value)}
                  placeholder="imap.yourdomain.com"
                  className="w-full rounded-xl border border-white/10 bg-[#090c12] px-3 py-2 text-sm text-white focus:border-blue-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-300">
                  SSL Port
                </label>
                <input
                  type="number"
                  required
                  value={imapPort}
                  onChange={(e) => setImapPort(e.target.value)}
                  className="w-full rounded-xl border border-white/10 bg-[#090c12] px-3 py-2 text-sm text-white focus:border-blue-500 focus:outline-none"
                />
              </div>
            </div>
          )}

          {/* Email */}
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">
              Email Address
            </label>
            <input
              type="email"
              required
              value={emailAddress}
              onChange={(e) => setEmailAddress(e.target.value)}
              placeholder="security.team@gmail.com"
              className="w-full rounded-xl border border-white/10 bg-[#090c12] px-3 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>

          {/* 16-Digit App Password */}
          <div>
            <div className="mb-1.5 flex items-center justify-between">
              <label className="text-xs font-medium text-slate-300">
                16-Digit App Password
              </label>
              <button
                type="button"
                onClick={() => setShowHelp((v) => !v)}
                className="inline-flex cursor-pointer items-center gap-1 text-[11px] font-medium text-blue-400 hover:text-blue-300"
              >
                <HelpCircle className="h-3.5 w-3.5" />
                How to get this
              </button>
            </div>

            <div className="relative">
              <input
                type={showPassword ? "text" : "password"}
                required
                value={appPassword}
                onChange={(e) => setAppPassword(e.target.value)}
                placeholder="abcd efgh ijkl mnop"
                className="w-full rounded-xl border border-white/10 bg-[#090c12] py-2.5 pl-3 pr-10 font-mono text-sm text-white placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowPassword((v) => !v)}
                className="absolute right-3 top-1/2 -translate-y-1/2 cursor-pointer text-slate-400 hover:text-white"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>

            {showHelp && (
              <div className="mt-2 rounded-xl border border-blue-500/30 bg-blue-500/10 p-3 text-xs leading-relaxed text-blue-100">
                <strong>Important:</strong> Do NOT enter your regular Gmail password.
                <ol className="mt-1 list-decimal space-y-0.5 pl-4 text-blue-200">
                  <li>Open Google Account Security and turn ON <strong>2-Step Verification</strong>.</li>
                  <li>Search <strong>&ldquo;App Passwords&rdquo;</strong> in your account settings.</li>
                  <li>Create a password named &ldquo;Sentinel Mail&rdquo; and paste the 16-digit code above.</li>
                </ol>
              </div>
            )}
          </div>

          {/* Collapsible Optional Settings */}
          <div className="rounded-xl border border-white/10 bg-white/[0.02]">
            <button
              type="button"
              onClick={() => setShowOptional((v) => !v)}
              className="flex w-full cursor-pointer items-center justify-between px-3.5 py-2.5 text-xs font-medium text-slate-300 hover:text-white"
            >
              <span>Optional Settings (Defaults ready)</span>
              {showOptional ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
            </button>

            {showOptional && (
              <div className="space-y-3 border-t border-white/10 px-3.5 py-3 text-xs">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="mb-1 block text-slate-400">Scan Speed</label>
                    <select
                      value={scanInterval}
                      onChange={(e) => setScanInterval(Number(e.target.value))}
                      className="w-full rounded-lg border border-white/10 bg-[#090c12] px-2.5 py-2 text-white"
                    >
                      <option value={5}>Every 5 seconds</option>
                      <option value={10}>Every 10 seconds (Default)</option>
                      <option value={30}>Every 30 seconds</option>
                      <option value={60}>Every 1 minute</option>
                    </select>
                  </div>
                  <div>
                    <label className="mb-1 block text-slate-400">Auto-Delete Retention</label>
                    <select
                      value={retentionDays}
                      onChange={(e) => setRetentionDays(Number(e.target.value))}
                      className="w-full rounded-lg border border-white/10 bg-[#090c12] px-2.5 py-2 text-white"
                    >
                      <option value={7}>7 Days</option>
                      <option value={30}>30 Days (Default)</option>
                      <option value={90}>90 Days</option>
                    </select>
                  </div>
                </div>

                <label className="flex cursor-pointer items-center justify-between rounded-lg border border-white/10 bg-[#090c12] px-3 py-2">
                  <span className="text-slate-300">Hide Private Details (PII Masking)</span>
                  <input
                    type="checkbox"
                    checked={maskPii}
                    onChange={(e) => setMaskPii(e.target.checked)}
                    className="h-4 w-4 accent-blue-500"
                  />
                </label>
              </div>
            )}
          </div>

          {error && (
            <div className="rounded-xl border border-red-500/35 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-200">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-[0_0_24px_rgba(37,99,235,0.35)] transition hover:bg-blue-500 disabled:opacity-60"
          >
            <KeyRound className="h-4 w-4" />
            {loading ? "Testing Encrypted IMAP Connection..." : "Connect & Start Scanning"}
          </button>
        </form>
      </SpotlightCard>
    </div>
  );
}
