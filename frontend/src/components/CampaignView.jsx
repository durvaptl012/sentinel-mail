import React, { useState } from "react";
import { FolderPlus, Network } from "lucide-react";
import CampaignGraph from "./CampaignGraph";
import SpotlightCard from "./SpotlightCard";

export default function CampaignView({
  campaigns = [],
  graphData = { nodes: [], edges: [] },
  activeCaseCode = "",
  onSelectCampaignFilter,
  selectedCampaignId,
  onSelectCase,
  onCreateCampaignForCase,
}) {
  const [newCampName, setNewCampName] = useState("");

  const handleCreate = (e) => {
    e.preventDefault();
    if (!newCampName.trim() || !activeCaseCode) return;
    onCreateCampaignForCase(activeCaseCode, newCampName.trim());
    setNewCampName("");
  };

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
      {/* Left: Campaign List */}
      <SpotlightCard tint="blue" className="lg:col-span-4 p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-white">
            <Network className="h-4 w-4 text-blue-400" />
            Threat Campaigns ({campaigns.length})
          </h2>
          {selectedCampaignId && (
            <button
              type="button"
              onClick={() => onSelectCampaignFilter(null)}
              className="cursor-pointer text-xs text-blue-400 hover:underline"
            >
              Show All
            </button>
          )}
        </div>

        <div className="space-y-2 max-h-[380px] overflow-y-auto pr-1">
          {campaigns.length === 0 ? (
            <p className="text-xs text-slate-400">
              No campaigns grouped yet. Linked threat cases cluster automatically.
            </p>
          ) : (
            campaigns.map((camp) => {
              const active = selectedCampaignId === camp.id;
              return (
                <button
                  key={camp.id}
                  type="button"
                  onClick={() => onSelectCampaignFilter(active ? null : camp.id)}
                  className={`w-full cursor-pointer rounded-xl border p-3 text-left transition ${
                    active
                      ? "border-blue-500/50 bg-blue-500/15"
                      : "border-white/10 bg-[#07090e] hover:border-white/25"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-white">{camp.name}</span>
                    <span className="rounded bg-red-500/15 px-1.5 py-0.5 font-mono text-[10px] text-red-300">
                      {camp.case_count} cases
                    </span>
                  </div>
                  {camp.primary_indicator && (
                    <p className="mt-1 font-mono text-[11px] text-blue-300">
                      IOC: {camp.primary_indicator}
                    </p>
                  )}
                  <p className="mt-1 text-[11px] text-slate-400">
                    Max Risk: {camp.max_risk_score}/100
                  </p>
                </button>
              );
            })
          )}
        </div>

        {activeCaseCode && (
          <form onSubmit={handleCreate} className="border-t border-white/[0.08] pt-3 space-y-2">
            <label className="block text-[11px] text-slate-400">
              Group active case (<span className="font-mono text-white">{activeCaseCode}</span>) into new campaign:
            </label>
            <div className="flex gap-2">
              <input
                type="text"
                value={newCampName}
                onChange={(e) => setNewCampName(e.target.value)}
                placeholder="e.g., Q4 HR Payroll Spoof"
                className="flex-1 rounded-lg border border-white/10 bg-[#07090e] px-2.5 py-1.5 text-xs text-white focus:border-blue-500 focus:outline-none"
              />
              <button
                type="submit"
                className="inline-flex cursor-pointer items-center gap-1 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500"
              >
                <FolderPlus className="h-3.5 w-3.5" />
                Create
              </button>
            </div>
          </form>
        )}
      </SpotlightCard>

      {/* Right: Full Interactive Relationship Graph */}
      <SpotlightCard tint="blue" className="lg:col-span-8 p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-bold text-white">
              Campaign Relationship Graph Explorer
            </h2>
            <p className="text-xs text-slate-400">
              Drag to pan, zoom in/out, hover edges to inspect shared IOCs, or click any node to open that case.
            </p>
          </div>
          <span className="font-mono text-xs text-slate-400">
            {graphData.nodes?.length || 0} nodes · {graphData.edges?.length || 0} edges
          </span>
        </div>

        <CampaignGraph
          graphData={graphData}
          activeCaseCode={activeCaseCode}
          onSelectCase={onSelectCase}
          height={460}
        />
      </SpotlightCard>
    </div>
  );
}
