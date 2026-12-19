import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ExternalLink, RotateCcw, ZoomIn, ZoomOut } from "lucide-react";

const LINK_LABELS = {
  shared_ip: "Shared IP",
  shared_reply_to: "Shared Reply-To",
  shared_domain: "Shared Domain",
  shared_url_domain: "Shared URL Domain",
  shared_alias: "Shared Display Alias",
};

function formatLinkLabel(type) {
  return LINK_LABELS[type] || type.replace(/^shared_/, "").replace(/_/g, " ");
}

/**
 * Pure interactive SVG Campaign Relationship Graph (pan, zoom, click-to-highlight, hover edge clues).
 */
export default function CampaignGraph({
  graphData = { nodes: [], edges: [] },
  activeCaseCode = "",
  onSelectCase,
  onNodeSelect,
  height = 240,
}) {
  const nodes = graphData?.nodes || [];
  const edges = graphData?.edges || [];

  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const [dragOrigin, setDragOrigin] = useState({ x: 0, y: 0 });
  const [hoveredEdge, setHoveredEdge] = useState(null);
  const [pointerPos, setPointerPos] = useState({ x: 0, y: 0 });
  const [tooltipCoords, setTooltipCoords] = useState({ left: 10, top: 10 });
  const [selectedNodeId, setSelectedNodeId] = useState(null);
  const containerRef = useRef(null);
  const tooltipRef = useRef(null);

  useEffect(() => {
    setHoveredEdge(null);
  }, [nodes, edges]);

  const nodeCodeById = useMemo(() => {
    const map = new Map();
    nodes.forEach((n) => map.set(n.id, n.case_code));
    return map;
  }, [nodes]);

  useLayoutEffect(() => {
    if (!hoveredEdge || !containerRef.current) return;
    const contW = containerRef.current.clientWidth || 320;
    const contH = containerRef.current.clientHeight || 220;
    const tipW = tooltipRef.current?.offsetWidth || 240;
    const tipH = tooltipRef.current?.offsetHeight || 110;
    const pad = 10;

    let left = pointerPos.x + 14;
    let top = pointerPos.y + 14;

    if (top + tipH > contH - pad) {
      top = pointerPos.y - tipH - 12;
    }
    if (left + tipW > contW - pad) {
      left = pointerPos.x - tipW - 12;
    }

    left = Math.max(pad, Math.min(contW - tipW - pad, left));
    top = Math.max(pad, Math.min(contH - tipH - pad, top));
    setTooltipCoords({ left, top });
  }, [hoveredEdge, pointerPos]);

  const layout = useMemo(() => {
    const w = 640;
    const h = 340;
    const positions = new Map();
    const labelAboveIds = new Set();

    const connectedIdSet = new Set();
    edges.forEach((e) => {
      connectedIdSet.add(e.source);
      connectedIdSet.add(e.target);
    });

    const connectedNodes = nodes.filter((n) => connectedIdSet.has(n.id));
    const standaloneNodes = nodes.filter((n) => !connectedIdSet.has(n.id));

    const hasBoth = connectedNodes.length > 0 && standaloneNodes.length > 0;
    const clusterCx = hasBoth ? 225 : w / 2;
    const clusterCy = h / 2;

    if (connectedNodes.length === 1) {
      positions.set(connectedNodes[0].id, { x: clusterCx, y: clusterCy });
    } else if (connectedNodes.length > 1) {
      const rx = hasBoth
        ? Math.min(135, 65 + connectedNodes.length * 18)
        : Math.min(220, 95 + connectedNodes.length * 22);
      const ry = Math.min(102, 56 + connectedNodes.length * 12);

      connectedNodes.forEach((n, idx) => {
        const angle = (2 * Math.PI * idx) / connectedNodes.length - Math.PI / 2;
        const x = clusterCx + rx * Math.cos(angle);
        const y = clusterCy + ry * Math.sin(angle);
        positions.set(n.id, { x, y });
        if (y < clusterCy - 12) {
          labelAboveIds.add(n.id);
        }
      });
    }

    if (standaloneNodes.length > 0) {
      if (hasBoth) {
        const colX = 505;
        const topPad = 62;
        const bottomPad = 278;
        const step =
          standaloneNodes.length > 1
            ? (bottomPad - topPad) / (standaloneNodes.length - 1)
            : 0;
        standaloneNodes.forEach((n, idx) => {
          const y = standaloneNodes.length === 1 ? clusterCy : topPad + idx * step;
          positions.set(n.id, { x: colX, y });
        });
      } else {
        const count = standaloneNodes.length;
        const stepX = Math.min(140, 440 / Math.max(1, count));
        const startX = w / 2 - ((count - 1) * stepX) / 2;
        standaloneNodes.forEach((n, idx) => {
          positions.set(n.id, { x: startX + idx * stepX, y: clusterCy });
        });
      }
    }

    return { w, h, positions, labelAboveIds };
  }, [nodes, edges]);

  const neighborIds = useMemo(() => {
    if (selectedNodeId === null) return null;
    const set = new Set([selectedNodeId]);
    edges.forEach((e) => {
      if (e.source === selectedNodeId) set.add(e.target);
      if (e.target === selectedNodeId) set.add(e.source);
    });
    return set;
  }, [selectedNodeId, edges]);

  const selectedNode = useMemo(
    () => nodes.find((n) => n.id === selectedNodeId) || null,
    [nodes, selectedNodeId]
  );

  useEffect(() => {
    if (selectedNodeId !== null && !selectedNode) {
      setSelectedNodeId(null);
    }
  }, [selectedNodeId, selectedNode]);

  useEffect(() => {
    if (onNodeSelect) {
      onNodeSelect(selectedNode?.case_code || null);
    }
  }, [selectedNode?.case_code, onNodeSelect]);

  const updatePointerFromEvent = (e) => {
    if (!containerRef.current) return;
    const rect = containerRef.current.getBoundingClientRect();
    setPointerPos({
      x: e.clientX - rect.left,
      y: e.clientY - rect.top,
    });
  };

  const handleMouseDown = (e) => {
    setHoveredEdge(null);
    setDragging(true);
    setDragOrigin({ x: e.clientX - pan.x, y: e.clientY - pan.y });
  };

  const handleMouseMove = (e) => {
    if (hoveredEdge && !dragging) {
      updatePointerFromEvent(e);
    }
    if (!dragging) return;
    setPan({ x: e.clientX - dragOrigin.x, y: e.clientY - dragOrigin.y });
  };

  const handleMouseUp = () => setDragging(false);

  const handleCanvasMouseLeave = () => {
    setDragging(false);
    setHoveredEdge(null);
  };

  if (nodes.length === 0) {
    return (
      <div
        style={{ height }}
        className="flex items-center justify-center rounded-xl border border-white/10 bg-[#07090e] px-4 text-center text-xs text-slate-400"
      >
        No correlated cases in graph yet. Upload or scan related emails to link campaigns.
      </div>
    );
  }

  return (
    <div className="space-y-2.5">
      <div
        ref={containerRef}
        style={{ height }}
        onMouseDown={handleMouseDown}
        onMouseMove={handleMouseMove}
        onMouseUp={handleMouseUp}
        onMouseLeave={handleCanvasMouseLeave}
        onClick={() => setSelectedNodeId(null)}
        className={`relative overflow-hidden rounded-xl border border-slate-800/80 bg-[#07090e] select-none ${
          dragging ? "cursor-grabbing" : "cursor-grab"
        }`}
      >
        {/* Zoom Controls */}
        <div className="absolute right-2.5 top-2.5 z-10 flex items-center gap-1 rounded-lg border border-white/10 bg-black/60 p-1 backdrop-blur-md">
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              setHoveredEdge(null);
              setZoom((z) => Math.min(2, Number((z + 0.2).toFixed(2))));
            }}
            className="cursor-pointer rounded p-1 text-slate-300 hover:bg-white/10 hover:text-white"
            title="Zoom in"
          >
            <ZoomIn className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              setHoveredEdge(null);
              setZoom((z) => Math.max(0.6, Number((z - 0.2).toFixed(2))));
            }}
            className="cursor-pointer rounded p-1 text-slate-300 hover:bg-white/10 hover:text-white"
            title="Zoom out"
          >
            <ZoomOut className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              setHoveredEdge(null);
              setZoom(1);
              setPan({ x: 0, y: 0 });
              setSelectedNodeId(null);
            }}
            className="cursor-pointer rounded p-1 text-slate-300 hover:bg-white/10 hover:text-white"
            title="Reset view & selection"
          >
            <RotateCcw className="h-3.5 w-3.5" />
          </button>
        </div>

        {/* Floating Cursor-Tracked Shared IOCs Tooltip */}
        {hoveredEdge && (
          <div
            ref={tooltipRef}
            style={{ left: tooltipCoords.left, top: tooltipCoords.top }}
            className="pointer-events-none absolute z-20 w-max max-w-[260px] rounded-xl border border-blue-500/40 bg-[#0d1526]/95 p-2.5 text-[11px] text-slate-100 shadow-2xl backdrop-blur-md"
          >
            <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5 pb-1.5 border-b border-white/10">
              <span className="font-semibold text-blue-300">
                Shared IOCs ({hoveredEdge.link_count || hoveredEdge.reasons?.length || 1})
              </span>
              <span className="font-mono text-[10px] text-slate-400">
                {nodeCodeById.get(hoveredEdge.source) || hoveredEdge.source} ↔{" "}
                {nodeCodeById.get(hoveredEdge.target) || hoveredEdge.target}
              </span>
            </div>
            <div className="mt-1.5 space-y-1">
              {(
                hoveredEdge.reasons || [
                  { link_type: hoveredEdge.link_type, shared_value: hoveredEdge.shared_value },
                ]
              ).map((r, idx) => (
                <div
                  key={idx}
                  className="break-words font-mono text-[10px] leading-snug text-slate-200"
                >
                  <span className="text-blue-300">{formatLinkLabel(r.link_type)}:</span>{" "}
                  <span>{r.shared_value}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        <svg viewBox={`0 0 ${layout.w} ${layout.h}`} className="h-full w-full">
          <defs>
            <pattern id="smGrid" width="24" height="24" patternUnits="userSpaceOnUse">
              <path
                d="M 24 0 L 0 0 0 24"
                fill="none"
                stroke="rgba(255,255,255,0.035)"
                strokeWidth="1"
              />
            </pattern>
          </defs>
          <rect width={layout.w} height={layout.h} fill="url(#smGrid)" />

          <g
            transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}
            style={{ transformOrigin: "center" }}
          >
            {/* Clean Merged Edges (no floating text labels by default) */}
            {edges.map((edge) => {
              const p1 = layout.positions.get(edge.source);
              const p2 = layout.positions.get(edge.target);
              if (!p1 || !p2) return null;

              const count = edge.link_count || edge.reasons?.length || 1;
              const isHighlighted =
                neighborIds === null ||
                (edge.source === selectedNodeId || edge.target === selectedNodeId);
              const isHovered = hoveredEdge?.id === edge.id;

              const strokeWidth = Math.min(4.2, 1.5 + (count - 1) * 0.6);
              const baseOpacity = Math.min(0.92, 0.45 + (count - 1) * 0.12);

              return (
                <g
                  key={edge.id}
                  onMouseEnter={(e) => {
                    updatePointerFromEvent(e);
                    setHoveredEdge(edge);
                  }}
                  onMouseMove={updatePointerFromEvent}
                  onMouseLeave={() => setHoveredEdge(null)}
                  className="cursor-pointer"
                >
                  {/* Invisible wider hit target for effortless edge hover */}
                  <line
                    x1={p1.x}
                    y1={p1.y}
                    x2={p2.x}
                    y2={p2.y}
                    stroke="transparent"
                    strokeWidth="15"
                    pointerEvents="stroke"
                  />
                  {isHovered && (
                    <line
                      x1={p1.x}
                      y1={p1.y}
                      x2={p2.x}
                      y2={p2.y}
                      stroke="#60A5FA"
                      strokeWidth={strokeWidth + 4}
                      strokeOpacity={isHighlighted ? 0.25 : 0.08}
                      pointerEvents="none"
                    />
                  )}
                  <line
                    x1={p1.x}
                    y1={p1.y}
                    x2={p2.x}
                    y2={p2.y}
                    stroke={isHovered ? "#93C5FD" : "#3B82F6"}
                    strokeWidth={isHovered ? strokeWidth + 1 : strokeWidth}
                    strokeOpacity={isHighlighted ? (isHovered ? 0.98 : baseOpacity) : 0.14}
                    strokeDasharray={count > 1 ? undefined : "5 4"}
                    pointerEvents="none"
                  />
                </g>
              );
            })}

            {/* Nodes */}
            {nodes.map((node) => {
              const pos = layout.positions.get(node.id);
              if (!pos) return null;
              const isActiveCase = node.case_code === activeCaseCode;
              const isSelected = node.id === selectedNodeId;
              const isDimmed = neighborIds !== null && !neighborIds.has(node.id);

              const score = node.fraud_score ?? 0;
              const fill =
                score >= 70 ? "#EF4444" : score >= 40 ? "#F59E0B" : "#10B981";

              return (
                <g
                  key={node.id}
                  opacity={isDimmed ? 0.22 : 1}
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelectedNodeId((prev) => (prev === node.id ? null : node.id));
                  }}
                  onDoubleClick={(e) => {
                    e.stopPropagation();
                    if (onSelectCase) onSelectCase(node.case_code);
                  }}
                  className="cursor-pointer transition-opacity duration-150"
                >
                  {(isActiveCase || isSelected) && (
                    <circle
                      cx={pos.x}
                      cy={pos.y}
                      r="25"
                      fill="none"
                      stroke={isSelected ? "#60A5FA" : "#3B82F6"}
                      strokeWidth="2"
                      strokeOpacity="0.9"
                    />
                  )}
                  <circle
                    cx={pos.x}
                    cy={pos.y}
                    r="18"
                    fill="#0f1522"
                    stroke={fill}
                    strokeWidth="2.5"
                  />
                  <text
                    x={pos.x}
                    y={pos.y + 3}
                    textAnchor="middle"
                    fill="#f8fafc"
                    fontSize="8.5"
                    fontWeight="700"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {score}%
                  </text>
                  <text
                    x={pos.x}
                    y={layout.labelAboveIds.has(node.id) ? pos.y - 26 : pos.y + 32}
                    textAnchor="middle"
                    fill={isSelected || isActiveCase ? "#93c5fd" : "#cbd5e1"}
                    fontSize="8.5"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {node.case_code}
                  </text>
                </g>
              );
            })}
          </g>
        </svg>
      </div>

      {/* Selected Node Quick Detail Strip with Open Case Button */}
      {selectedNode && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-2 text-xs">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono font-semibold text-blue-300">
                {selectedNode.case_code}
              </span>
              <span className="rounded border border-white/10 bg-white/[0.04] px-1.5 py-0.5 font-mono text-[10px] text-slate-200">
                {selectedNode.fraud_score}% · {selectedNode.classification}
              </span>
            </div>
            <p className="mt-0.5 truncate text-[11px] text-slate-300">
              {selectedNode.subject || "(No Subject)"}
            </p>
          </div>
          {onSelectCase && (
            <button
              type="button"
              onClick={() => onSelectCase(selectedNode.case_code)}
              className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-[11px] font-semibold text-white transition hover:bg-blue-500"
            >
              <span>Open Case</span>
              <ExternalLink className="h-3 w-3" />
            </button>
          )}
        </div>
      )}
    </div>
  );
}
