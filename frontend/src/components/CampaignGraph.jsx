import React, { useMemo, useState } from "react";
import { ZoomIn, ZoomOut, RotateCcw } from "lucide-react";

/**
 * Pure interactive SVG Campaign Relationship Graph (pan, zoom, click nodes).
 * Zero third-party React graph library peer dependency conflicts.
 */
export default function CampaignGraph({
  graphData = { nodes: [], edges: [] },
  activeCaseCode = "",
  onSelectCase,
  height = 240,
}) {
  const nodes = graphData?.nodes || [];
  const edges = graphData?.edges || [];

  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const [dragOrigin, setDragOrigin] = useState({ x: 0, y: 0 });
  const [hoveredEdge, setHoveredEdge] = useState(null);

  const layout = useMemo(() => {
    const w = 520;
    const h = 280;
    const cx = w / 2;
    const cy = h / 2;
    const count = nodes.length;
    const positions = new Map();

    if (count === 1) {
      positions.set(nodes[0].id, { x: cx, y: cy });
    } else if (count > 1) {
      const rx = Math.min(180, 75 + count * 18);
      const ry = Math.min(100, 50 + count * 10);
      nodes.forEach((n, idx) => {
        const angle = (2 * Math.PI * idx) / count - Math.PI / 2;
        positions.set(n.id, {
          x: cx + rx * Math.cos(angle),
          y: cy + ry * Math.sin(angle),
        });
      });
    }
    return { w, h, positions };
  }, [nodes]);

  const handleMouseDown = (e) => {
    setDragging(true);
    setDragOrigin({ x: e.clientX - pan.x, y: e.clientY - pan.y });
  };

  const handleMouseMove = (e) => {
    if (!dragging) return;
    setPan({ x: e.clientX - dragOrigin.x, y: e.clientY - dragOrigin.y });
  };

  const handleMouseUp = () => setDragging(false);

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
    <div className="space-y-2">
      <div
        style={{ height }}
        onMouseDown={handleMouseDown}
        onMouseMove={handleMouseMove}
        onMouseUp={handleMouseUp}
        onMouseLeave={handleMouseUp}
        className={`relative overflow-hidden rounded-xl border border-white/10 bg-[#07090e] select-none ${
          dragging ? "cursor-grabbing" : "cursor-grab"
        }`}
      >
        {/* Zoom Controls */}
        <div className="absolute right-2.5 top-2.5 z-10 flex items-center gap-1 rounded-lg border border-white/10 bg-black/60 p-1 backdrop-blur-md">
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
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
              setZoom(1);
              setPan({ x: 0, y: 0 });
            }}
            className="cursor-pointer rounded p-1 text-slate-300 hover:bg-white/10 hover:text-white"
            title="Reset view"
          >
            <RotateCcw className="h-3.5 w-3.5" />
          </button>
        </div>

        <svg viewBox={`0 0 ${layout.w} ${layout.h}`} className="h-full w-full">
          <defs>
            <pattern id="smGrid" width="24" height="24" patternUnits="userSpaceOnUse">
              <path d="M 24 0 L 0 0 0 24" fill="none" stroke="rgba(255,255,255,0.035)" strokeWidth="1" />
            </pattern>
          </defs>
          <rect width={layout.w} height={layout.h} fill="url(#smGrid)" />

          <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`} style={{ transformOrigin: "center" }}>
            {/* Edges */}
            {edges.map((edge) => {
              const p1 = layout.positions.get(edge.source);
              const p2 = layout.positions.get(edge.target);
              if (!p1 || !p2) return null;
              const mx = (p1.x + p2.x) / 2;
              const my = (p1.y + p2.y) / 2;
              return (
                <g
                  key={edge.id}
                  onMouseEnter={() => setHoveredEdge(edge)}
                  onMouseLeave={() => setHoveredEdge(null)}
                >
                  <line
                    x1={p1.x}
                    y1={p1.y}
                    x2={p2.x}
                    y2={p2.y}
                    stroke="rgba(59, 130, 246, 0.5)"
                    strokeWidth="1.8"
                    strokeDasharray="4 3"
                  />
                  <rect
                    x={mx - 36}
                    y={my - 8}
                    width="72"
                    height="16"
                    rx="4"
                    fill="#0d1320"
                    stroke="rgba(59,130,246,0.35)"
                  />
                  <text
                    x={mx}
                    y={my + 3}
                    textAnchor="middle"
                    fill="#93c5fd"
                    fontSize="7.5"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {edge.link_type.replace("shared_", "")}
                  </text>
                </g>
              );
            })}

            {/* Nodes */}
            {nodes.map((node) => {
              const pos = layout.positions.get(node.id);
              if (!pos) return null;
              const isActive = node.case_code === activeCaseCode;
              const score = node.fraud_score ?? 0;
              const fill =
                score >= 70 ? "#EF4444" : score >= 40 ? "#F59E0B" : "#10B981";

              return (
                <g
                  key={node.id}
                  onClick={(e) => {
                    e.stopPropagation();
                    if (onSelectCase) onSelectCase(node.case_code);
                  }}
                  className="cursor-pointer"
                >
                  {isActive && (
                    <circle
                      cx={pos.x}
                      cy={pos.y}
                      r="25"
                      fill="none"
                      stroke="#3B82F6"
                      strokeWidth="2"
                      strokeOpacity="0.85"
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
                    y={pos.y + 30}
                    textAnchor="middle"
                    fill={isActive ? "#93c5fd" : "#cbd5e1"}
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

      {hoveredEdge && (
        <div className="rounded-lg border border-blue-500/30 bg-blue-500/10 px-2.5 py-1.5 font-mono text-[11px] text-blue-200">
          Shared {hoveredEdge.link_type.replace("shared_", "")}: {hoveredEdge.shared_value}
        </div>
      )}
    </div>
  );
}
