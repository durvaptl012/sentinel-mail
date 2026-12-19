import React, { useCallback, useEffect, useState } from "react";
import { FolderPlus, Info, X } from "lucide-react";
import { api } from "./api";
import AlertBanner from "./components/AlertBanner";
import AuditLogDrawer from "./components/AuditLogDrawer";
import CampaignView from "./components/CampaignView";
import CaseFoldersView from "./components/CaseFoldersView";
import ConnectInboxModal from "./components/ConnectInboxModal";
import EmlUploadPage from "./components/EmlUploadPage";
import ProView from "./components/ProView";
import SettingsDrawer from "./components/SettingsDrawer";
import SimpleView from "./components/SimpleView";
import SpotlightCard from "./components/SpotlightCard";
import TakedownModal from "./components/TakedownModal";
import ThreatIntelView from "./components/ThreatIntelView";
import TopBar from "./components/TopBar";
import WelcomeDoors from "./components/WelcomeDoors";

export default function App() {
  const [screen, setScreen] = useState("welcome"); // "welcome" | "upload" | "workspace"
  const [activeTab, setActiveTab] = useState("dashboard"); // "dashboard" | "cases" | "intel" | "campaigns"
  const [scanMode, setScanMode] = useState("eml"); // "eml" | "live"
  const [viewMode, setViewMode] = useState("simple"); // "simple" | "pro"
  const [maskPii, setMaskPii] = useState(true);

  const [health, setHealth] = useState(null);
  const [wakingUp, setWakingUp] = useState(false);
  const [inboxStatus, setInboxStatus] = useState(null);
  const [settings, setSettings] = useState(null);

  const [cases, setCases] = useState([]);
  const [activeCase, setActiveCase] = useState(null);
  const [campaigns, setCampaigns] = useState([]);
  const [selectedCampaignId, setSelectedCampaignId] = useState(null);
  const [graphData, setGraphData] = useState({ nodes: [], edges: [] });
  const [threatIntel, setThreatIntel] = useState(null);
  const [auditLogs, setAuditLogs] = useState([]);

  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState("");
  const [pollingNow, setPollingNow] = useState(false);
  const [demoLoading, setDemoLoading] = useState(false);
  const [toast, setToast] = useState("");

  // Modals & Drawers
  const [connectOpen, setConnectOpen] = useState(false);
  const [connectLoading, setConnectLoading] = useState(false);
  const [connectError, setConnectError] = useState("");
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [auditOpen, setAuditOpen] = useState(false);
  const [takedownOpen, setTakedownOpen] = useState(false);
  const [takedownDraft, setTakedownDraft] = useState(null);
  const [assignModalOpen, setAssignModalOpen] = useState(false);
  const [assignCampName, setAssignCampName] = useState("");
  const [assignCampId, setAssignCampId] = useState("");

  const notify = useCallback((msg) => {
    setToast(msg);
    setTimeout(() => setToast(""), 3500);
  }, []);

  const refreshWorkspaceData = useCallback(
    async (preferredCaseCode = null, currentMask = maskPii, targetTab = activeTab) => {
      try {
        const [casesRes, campsRes, intelRes, logsRes] = await Promise.all([
          api.getCases({ limit: 100 }),
          api.getCampaigns(),
          api.getThreatIntel(),
          api.getAuditLogs(80),
        ]);
        const list = casesRes.cases || [];
        setCases(list);
        setCampaigns(campsRes.campaigns || []);
        setThreatIntel(intelRes);
        setAuditLogs(logsRes.logs || []);

        const targetCode = preferredCaseCode || activeCase?.case_code || list[0]?.case_code;
        if (targetCode) {
          try {
            const detail = await api.getCaseDetail(targetCode, currentMask);
            setActiveCase(detail);
            const g = await api.getGraph(
              targetTab === "campaigns"
                ? { campaignId: selectedCampaignId }
                : { caseCode: targetCode }
            );
            setGraphData(g);
          } catch {
            setActiveCase(null);
          }
        } else {
          setActiveCase(null);
          setGraphData({ nodes: [], edges: [] });
        }
      } catch (err) {
        console.error("Refresh workspace failed:", err);
      }
    },
    [activeCase?.case_code, activeTab, maskPii, selectedCampaignId]
  );

  // Initial Boot + Cold-Start Wake-Up Banner (> 3 seconds)
  useEffect(() => {
    let mounted = true;
    const wakeTimer = setTimeout(() => {
      if (mounted) setWakingUp(true);
    }, 3000);

    async function boot() {
      try {
        const [h, inbox, cfg] = await Promise.all([
          api.health(),
          api.getInboxStatus(),
          api.getSettings(),
        ]);
        if (!mounted) return;
        clearTimeout(wakeTimer);
        setWakingUp(false);
        setHealth(h);
        setInboxStatus(inbox);
        setSettings(cfg);
        setMaskPii(cfg.mask_pii_default ?? true);
        if (inbox?.has_saved_inbox) {
          setScanMode("live");
        }
      } catch (err) {
        if (!mounted) return;
        clearTimeout(wakeTimer);
        setWakingUp(false);
        console.error("Backend boot error:", err);
      }
    }
    boot();
    return () => {
      mounted = false;
      clearTimeout(wakeTimer);
    };
  }, []);

  // Poll case updates automatically when in Live mode
  useEffect(() => {
    if (screen !== "workspace" || scanMode !== "live" || !inboxStatus?.has_saved_inbox) {
      return;
    }
    const intervalMs = Math.max(5000, (inboxStatus.scan_interval_seconds || 10) * 1000);
    const id = setInterval(() => {
      refreshWorkspaceData(null, maskPii);
      api.getInboxStatus().then(setInboxStatus).catch(() => {});
    }, intervalMs);
    return () => clearInterval(id);
  }, [screen, scanMode, inboxStatus, maskPii, refreshWorkspaceData]);

  // Refresh full graph when switching to Campaign Analytics tab
  useEffect(() => {
    if (screen === "workspace" && activeTab === "campaigns") {
      api
        .getGraph({ campaignId: selectedCampaignId })
        .then(setGraphData)
        .catch(() => {});
    } else if (screen === "workspace" && activeCase?.case_code) {
      api
        .getGraph({ caseCode: activeCase.case_code })
        .then(setGraphData)
        .catch(() => {});
    }
  }, [screen, activeTab, selectedCampaignId, activeCase?.case_code]);

  const handleSelectCase = async (caseCode) => {
    try {
      const detail = await api.getCaseDetail(caseCode, maskPii);
      setActiveCase(detail);
      setActiveTab("dashboard");
      setScreen("workspace");
      const g = await api.getGraph({ caseCode });
      setGraphData(g);
    } catch (err) {
      notify(err.message);
    }
  };

  const handleToggleMaskPii = async () => {
    const next = !maskPii;
    setMaskPii(next);
    api.logUiAudit("PII_TOGGLE_CHANGED", `Switched UI PII masking to ${next ? "ON" : "OFF"}.`, activeCase?.case_code);
    if (activeCase?.case_code) {
      try {
        const detail = await api.getCaseDetail(activeCase.case_code, next);
        setActiveCase(detail);
      } catch {
        // ignore
      }
    }
  };

  const handleToggleViewMode = (mode) => {
    setViewMode(mode);
    api.logUiAudit("VIEW_TOGGLED", `Switched dashboard view to ${mode.toUpperCase()}.`, activeCase?.case_code);
  };

  const handleScanSuccess = async (result) => {
    setActiveCase(result);
    setScreen("workspace");
    setActiveTab("dashboard");
    await refreshWorkspaceData(result.case_code, maskPii);
  };

  const handleUploadFile = async (file) => {
    setScanning(true);
    setScanError("");
    try {
      const res = await api.scanEmlFile(file, maskPii);
      await handleScanSuccess(res);
    } catch (err) {
      setScanError(err.message);
    } finally {
      setScanning(false);
    }
  };

  const handleScanRaw = async (rawEmail) => {
    setScanning(true);
    setScanError("");
    try {
      const res = await api.scanRawEmail(rawEmail, maskPii);
      await handleScanSuccess(res);
    } catch (err) {
      setScanError(err.message);
    } finally {
      setScanning(false);
    }
  };

  const handleScanSample = async (sampleKey) => {
    setScanning(true);
    setScanError("");
    try {
      const res = await api.scanSample(sampleKey, maskPii);
      await handleScanSuccess(res);
    } catch (err) {
      setScanError(err.message);
    } finally {
      setScanning(false);
    }
  };

  const handleConnectInbox = async (payload) => {
    setConnectLoading(true);
    setConnectError("");
    try {
      const status = await api.connectInbox(payload);
      setInboxStatus(status);
      setMaskPii(status.mask_pii_default ?? true);
      setScanMode("live");
      setConnectOpen(false);
      setScreen("workspace");
      setActiveTab("dashboard");
      setViewMode("pro");
      await refreshWorkspaceData(null, status.mask_pii_default ?? true);
      notify(`Live IMAP connected for ${status.email_address}`);
    } catch (err) {
      setConnectError(err.message);
    } finally {
      setConnectLoading(false);
    }
  };

  const handlePollNow = async () => {
    setPollingNow(true);
    try {
      const res = await api.pollInboxNow();
      setInboxStatus(res.inbox);
      await refreshWorkspaceData(null, maskPii);
      const count = res.poll_result?.processed || 0;
      notify(count > 0 ? `Scanned ${count} new email(s) from inbox.` : "Inbox checked — no new emails.");
    } catch (err) {
      notify(err.message);
    } finally {
      setPollingNow(false);
    }
  };

  const handleDisconnectInbox = async () => {
    try {
      const res = await api.disconnectInbox();
      setInboxStatus(res.inbox);
      setScanMode("eml");
      notify("Live inbox disconnected and credentials deleted.");
    } catch (err) {
      notify(err.message);
    }
  };

  const handleSaveSettings = async (payload) => {
    const updated = await api.updateSettings(payload);
    setSettings(updated);
    setMaskPii(updated.mask_pii_default);
    const inbox = await api.getInboxStatus();
    setInboxStatus(inbox);
    await refreshWorkspaceData(null, updated.mask_pii_default);
    notify("Preferences saved.");
  };

  const handleSeedDemo = async () => {
    setDemoLoading(true);
    try {
      await api.seedDemo();
      await refreshWorkspaceData(null, maskPii);
      notify("Loaded historical demo campaign (CASE-2026-098, CASE-2026-101).");
    } catch (err) {
      notify(err.message);
    } finally {
      setDemoLoading(false);
    }
  };

  const handleClearDemo = async () => {
    try {
      const res = await api.clearDemo();
      await refreshWorkspaceData(null, maskPii);
      notify(`Cleared ${res.removed || 0} demo case(s).`);
    } catch (err) {
      notify(err.message);
    }
  };

  const handleDownloadPdf = (caseCode = activeCase?.case_code) => {
    if (!caseCode) return;
    window.open(api.getCasePdfUrl(caseCode, maskPii), "_blank", "noopener,noreferrer");
    setTimeout(() => {
      api.getAuditLogs(80).then((r) => setAuditLogs(r.logs || [])).catch(() => {});
    }, 600);
  };

  const handleOpenTakedown = async () => {
    if (!activeCase?.case_code) return;
    try {
      const draft = await api.generateTakedown(activeCase.case_code);
      setTakedownDraft(draft);
      setTakedownOpen(true);
    } catch (err) {
      notify(err.message);
    }
  };

  const handleDeleteCase = async (caseCode) => {
    try {
      await api.deleteCase(caseCode);
      const nextPref = activeCase?.case_code === caseCode ? null : activeCase?.case_code;
      await refreshWorkspaceData(nextPref, maskPii);
      notify(`Deleted ${caseCode}.`);
    } catch (err) {
      notify(err.message);
    }
  };

  const handleAssignCampaignSubmit = async (e) => {
    e.preventDefault();
    if (!activeCase?.case_code) return;
    try {
      const payload = assignCampName.trim()
        ? { new_campaign_name: assignCampName.trim() }
        : { campaign_id: Number(assignCampId) };
      await api.assignCampaign(activeCase.case_code, payload);
      setAssignModalOpen(false);
      setAssignCampName("");
      setAssignCampId("");
      await refreshWorkspaceData(activeCase.case_code, maskPii);
      notify("Case assigned to campaign.");
    } catch (err) {
      notify(err.message);
    }
  };

  const handleCreateCampaignForCase = async (caseCode, name) => {
    try {
      await api.assignCampaign(caseCode, { new_campaign_name: name });
      await refreshWorkspaceData(caseCode, maskPii);
      notify(`Assigned ${caseCode} to '${name}'.`);
    } catch (err) {
      notify(err.message);
    }
  };

  return (
    <div className="min-h-screen text-slate-100">
      {/* Backend Cold-Start Wake-Up Banner */}
      {wakingUp && (
        <div className="border-b border-blue-500/30 bg-blue-500/15 px-4 py-2 text-center text-xs text-blue-200 backdrop-blur-md">
          <span className="inline-flex items-center gap-2">
            <Info className="h-3.5 w-3.5 text-blue-400" />
            Waking up cloud analysis server (free tier may take ~30–60s on first load)...
          </span>
        </div>
      )}

      {/* Toast Notification */}
      {toast && (
        <div className="fixed bottom-5 right-5 z-50 rounded-xl border border-blue-500/35 bg-[#0e131f]/95 px-4 py-2.5 text-xs font-medium text-blue-100 shadow-2xl backdrop-blur-md">
          {toast}
        </div>
      )}

      {screen === "welcome" ? (
        <WelcomeDoors
          inboxStatus={inboxStatus}
          health={health}
          onSelectDoorA={() => {
            setScanMode("eml");
            setScreen("upload");
          }}
          onSelectDoorB={() => {
            setScanMode("live");
            setScreen("workspace");
            setActiveTab("dashboard");
            setViewMode("pro");
            refreshWorkspaceData(null, maskPii);
          }}
          onSelectDoorC={() => {
            setConnectError("");
            setConnectOpen(true);
          }}
          onSeedDemo={handleSeedDemo}
          demoLoading={demoLoading}
        />
      ) : (
        <>
          <TopBar
            activeTab={activeTab}
            onSelectTab={(tab) => {
              setActiveTab(tab);
              setScreen("workspace");
              refreshWorkspaceData(activeCase?.case_code, maskPii, tab);
            }}
            viewMode={viewMode}
            onToggleViewMode={handleToggleViewMode}
            maskPii={maskPii}
            onToggleMaskPii={handleToggleMaskPii}
            inboxStatus={inboxStatus}
            scanMode={scanMode}
            analysisSource={activeCase?.analysis_source}
            aiConfigured={Boolean(health?.ai_configured)}
            onOpenEmlUpload={() => {
              setScanMode("eml");
              setScreen("upload");
            }}
            onGoWelcome={() => setScreen("welcome")}
            onOpenSettings={() => setSettingsOpen(true)}
            onOpenAuditLogs={() => {
              api.getAuditLogs(100).then((r) => setAuditLogs(r.logs || [])).catch(() => {});
              setAuditOpen(true);
            }}
            onPollNow={handlePollNow}
            pollingNow={pollingNow}
          />

          {screen === "upload" ? (
            <EmlUploadPage
              onUploadFile={handleUploadFile}
              onScanRaw={handleScanRaw}
              onScanSample={handleScanSample}
              scanning={scanning}
              error={scanError}
            />
          ) : (
            <main className="mx-auto max-w-[1440px] space-y-4 px-4 py-5 sm:px-6">
              {activeTab === "dashboard" && (
                <>
                  <AlertBanner
                    caseData={activeCase}
                    onDownloadPdf={() => handleDownloadPdf(activeCase?.case_code)}
                    onOpenTakedown={handleOpenTakedown}
                    onOpenAssignCampaign={() => {
                      setAssignCampId(campaigns[0]?.id ? String(campaigns[0].id) : "");
                      setAssignModalOpen(true);
                    }}
                  />

                  {viewMode === "simple" ? (
                    <SimpleView
                      caseData={activeCase}
                      onSwitchToPro={() => handleToggleViewMode("pro")}
                      onDownloadPdf={() => handleDownloadPdf(activeCase?.case_code)}
                    />
                  ) : (
                    <ProView
                      caseData={activeCase}
                      cases={cases}
                      graphData={graphData}
                      onSelectCase={handleSelectCase}
                      onOpenEmlUpload={() => {
                        setScanMode("eml");
                        setScreen("upload");
                      }}
                      onOpenCampaigns={() => setActiveTab("campaigns")}
                    />
                  )}
                </>
              )}

              {activeTab === "cases" && (
                <CaseFoldersView
                  cases={cases}
                  campaigns={campaigns}
                  onOpenCase={handleSelectCase}
                  onDownloadPdf={handleDownloadPdf}
                  onDeleteCase={handleDeleteCase}
                  onOpenAuditLogs={() => setAuditOpen(true)}
                />
              )}

              {activeTab === "intel" && <ThreatIntelView intel={threatIntel} />}

              {activeTab === "campaigns" && (
                <CampaignView
                  campaigns={campaigns}
                  graphData={graphData}
                  activeCaseCode={activeCase?.case_code}
                  selectedCampaignId={selectedCampaignId}
                  onSelectCampaignFilter={setSelectedCampaignId}
                  onSelectCase={handleSelectCase}
                  onCreateCampaignForCase={handleCreateCampaignForCase}
                />
              )}
            </main>
          )}
        </>
      )}

      {/* Modals & Drawers */}
      <ConnectInboxModal
        open={connectOpen}
        onClose={() => setConnectOpen(false)}
        onConnect={handleConnectInbox}
        loading={connectLoading}
        error={connectError}
      />

      <SettingsDrawer
        open={settingsOpen}
        onClose={() => setSettingsOpen(false)}
        settings={settings}
        inboxStatus={inboxStatus}
        onSaveSettings={handleSaveSettings}
        onSeedDemo={handleSeedDemo}
        onClearDemo={handleClearDemo}
        onPollNow={handlePollNow}
        onDisconnectInbox={handleDisconnectInbox}
        onOpenConnectModal={() => setConnectOpen(true)}
      />

      <TakedownModal
        open={takedownOpen}
        onClose={() => setTakedownOpen(false)}
        draft={takedownDraft}
      />

      <AuditLogDrawer
        open={auditOpen}
        onClose={() => setAuditOpen(false)}
        logs={auditLogs}
      />

      {/* Assign Campaign Modal */}
      {assignModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <SpotlightCard tint="blue" className="w-full max-w-md p-6">
            <div className="flex items-center justify-between">
              <h2 className="flex items-center gap-2 text-base font-bold text-white">
                <FolderPlus className="h-4 w-4 text-blue-400" />
                Assign {activeCase?.case_code} to Campaign
              </h2>
              <button
                type="button"
                onClick={() => setAssignModalOpen(false)}
                className="cursor-pointer rounded p-1 text-slate-400 hover:bg-white/10 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleAssignCampaignSubmit} className="mt-4 space-y-4 text-xs">
              {campaigns.length > 0 && (
                <div>
                  <label className="mb-1 block text-slate-400">
                    Choose Existing Campaign
                  </label>
                  <select
                    value={assignCampId}
                    onChange={(e) => setAssignCampId(e.target.value)}
                    disabled={Boolean(assignCampName.trim())}
                    className="w-full rounded-xl border border-white/10 bg-[#07090e] px-3 py-2 text-white disabled:opacity-50"
                  >
                    <option value="">-- Select Campaign --</option>
                    {campaigns.map((c) => (
                      <option key={c.id} value={String(c.id)}>
                        {c.name} ({c.case_count} cases)
                      </option>
                    ))}
                  </select>
                </div>
              )}

              <div>
                <label className="mb-1 block text-slate-400">
                  Or Create New Campaign Name
                </label>
                <input
                  type="text"
                  value={assignCampName}
                  onChange={(e) => setAssignCampName(e.target.value)}
                  placeholder="e.g., Vendor Invoice Phishing Wave"
                  className="w-full rounded-xl border border-white/10 bg-[#07090e] px-3 py-2 text-white focus:border-blue-500 focus:outline-none"
                />
              </div>

              <button
                type="submit"
                disabled={!assignCampName.trim() && !assignCampId}
                className="w-full cursor-pointer rounded-xl bg-blue-600 py-2.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
              >
                Save Campaign Assignment
              </button>
            </form>
          </SpotlightCard>
        </div>
      )}
    </div>
  );
}
