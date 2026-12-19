import React, { useEffect, useMemo, useState } from "react";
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
  const [graphSelectedCaseCode, setGraphSelectedCaseCode] = useState(null);
  const allNodes = graphData?.nodes || [];
  const allEdges = graphData?.edges || [];

  const hasThreats = useMemo(() => {
    const connected = new Set();
    allEdges.forEach((e) => {
      connected.add(e.source);
      connected.add(e.target);
    });
    return allNodes.some((n) => (n.fraud_score ?? 0) >= 45 || connected.has(n.id));
  }, [allNodes, allEdges]);

  const [filterMode, setFilterMode] = useState("threats");

  useEffect(() => {
    setFilterMode(hasThreats ? "threats" : "all");
  }, [hasThreats]);

  const filteredGraph = useMemo(() => {
    if (filterMode === "all") {
      return { nodes: allNodes, edges: allEdges };
    }
    const connected = new Set();
    allEdges.forEach((e) => {
      connected.add(e.source);
      connected.add(e.target);
    });
    const nodes = allNodes.filter((n) => (n.fraud_score ?? 0) >= 45 || connected.has(n.id));
    const allowedIds = new Set(nodes.map((n) => n.id));
    const edges = allEdges.filter(
      (e) => allowedIds.has(e.source) && allowedIds.has(e.target)
    );
    return { nodes, edges };
  }, [filterMode, allNodes, allEdges]);

  const totalSharedClues = useMemo(
    () =>
      filteredGraph.edges.reduce(
        (sum, e) => sum + (e.link_count || e.reasons?.length || 1),
        0
      ),
    [filteredGraph.edges]
  );

  const visibleSelectedCaseCode = useMemo(() => {
    if (!graphSelectedCaseCode) return null;
    return filteredGraph.nodes.some((n) => n.case_code === graphSelectedCaseCode)
      ? graphSelectedCaseCode
      : null;
  }, [graphSelectedCaseCode, filteredGraph.nodes]);

  const targetCaseCode = visibleSelectedCaseCode || activeCaseCode || "";

  const handleCreate = (e) => {
    e.preventDefault();
    if (!newCampName.trim() || !targetCaseCode) return;
    onCreateCampaignForCase(targetCaseCode, newCampName.trim());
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

        <form onSubmit={handleCreate} className="border-t border-white/[0.08] pt-3 space-y-2">
          <label className="block text-[11px] text-slate-400">
            Group active case (
            <span className="font-mono text-white">
              {targetCaseCode || "None selected"}
            </span>
            ) into new campaign:
          </label>
          <div className="flex gap-2">
            <input
              type="text"
              value={newCampName}
              onChange={(e) => setNewCampName(e.target.value)}
              disabled={!targetCaseCode}
              placeholder="e.g., Q4 HR Payroll Spoof"
              className="flex-1 rounded-lg border border-white/10 bg-[#07090e] px-2.5 py-1.5 text-xs text-white focus:border-blue-500 focus:outline-none disabled:opacity-50"
            />
            <button
              type="submit"
              disabled={!targetCaseCode || !newCampName.trim()}
              className="inline-flex cursor-pointer items-center gap-1 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <FolderPlus className="h-3.5 w-3.5" />
              Create
            </button>
          </div>
        </form>
      </SpotlightCard>

      {/* Right: Full Interactive Relationship Graph */}
      <SpotlightCard tint="blue" className="lg:col-span-8 p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-white">
              Campaign Relationship Graph Explorer
            </h2>
            <p className="text-xs text-slate-400">
              Click a node to highlight connections, hover an edge for shared IOCs, or double-click / click Open Case.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="inline-flex rounded-lg border border-white/10 bg-[#07090e] p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setFilterMode("threats")}
                className={`cursor-pointer rounded-md px-2.5 py-1 font-medium transition ${
                  filterMode === "threats"
                    ? "bg-blue-600 text-white"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Threats Only
              </button>
              <button
                type="button"
                onClick={() => setFilterMode("all")}
                className={`cursor-pointer rounded-md px-2.5 py-1 font-medium transition ${
                  filterMode === "all"
                    ? "bg-blue-600 text-white"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                All Cases
              </button>
            </div>

            <span className="font-mono text-xs text-slate-400">
              {filteredGraph.nodes.length} nodes · {filteredGraph.edges.length} connections ({totalSharedClues} shared clues)
            </span>
          </div>
        </div>

        <CampaignGraph
          graphData={filteredGraph}
          activeCaseCode={activeCaseCode}
          onSelectCase={onSelectCase}
          onNodeSelect={setGraphSelectedCaseCode}
          height={460}
        />
      </SpotlightCard>
    </div>
  );
}
