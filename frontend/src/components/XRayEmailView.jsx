import React, { useMemo, useState } from "react";
import { Info } from "lucide-react";

/**
 * Safe React-node text highlighter (NEVER uses dangerouslySetInnerHTML).
 * Splits plain text into regular text segments and interactive tactic chips.
 */
export default function XRayEmailView({ bodyText = "", highlights = [] }) {
  const [selectedIdx, setSelectedIdx] = useState(null);

  const segments = useMemo(() => {
    if (!bodyText) return [{ type: "text", text: "" }];
    if (!highlights || highlights.length === 0) return [{ type: "text", text: bodyText }];

    const lowerBody = bodyText.toLowerCase();
    const spans = [];

    highlights.forEach((hl) => {
      const phrase = (hl?.phrase || "").trim();
      if (!phrase) return;
      let start = bodyText.indexOf(phrase);
      if (start === -1) {
        start = lowerBody.indexOf(phrase.toLowerCase());
      }
      if (start !== -1) {
        spans.push({
          start,
          end: start + phrase.length,
          highlight: hl,
        });
      }
    });

    spans.sort((a, b) => a.start - b.start || b.end - a.end);

    // Filter overlapping spans cleanly
    const cleanSpans = [];
    let cursor = 0;
    for (const sp of spans) {
      if (sp.start >= cursor) {
        cleanSpans.push(sp);
        cursor = sp.end;
      }
    }

    if (cleanSpans.length === 0) {
      return [{ type: "text", text: bodyText }];
    }

    const out = [];
    let pos = 0;
    cleanSpans.forEach((sp, idx) => {
      if (sp.start > pos) {
        out.push({ type: "text", text: bodyText.slice(pos, sp.start) });
      }
      out.push({
        type: "highlight",
        id: idx,
        text: bodyText.slice(sp.start, sp.end),
        highlight: sp.highlight,
      });
      pos = sp.end;
    });
    if (pos < bodyText.length) {
      out.push({ type: "text", text: bodyText.slice(pos) });
    }
    return out;
  }, [bodyText, highlights]);

  const activeHighlight =
    selectedIdx !== null
      ? segments.find((s) => s.type === "highlight" && s.id === selectedIdx)?.highlight
      : null;

  return (
    <div className="space-y-2.5">
      <div className="rounded-xl border border-white/[0.08] bg-[#07090e]/90 p-4 text-[13px] leading-relaxed text-slate-200 whitespace-pre-wrap break-words">
        {segments.map((seg, i) => {
          if (seg.type === "text") {
            return <React.Fragment key={i}>{seg.text}</React.Fragment>;
          }
          const isHigh = seg.highlight?.severity === "high";
          return (
            <span
              key={i}
              role="button"
              tabIndex={0}
              onClick={() => setSelectedIdx(selectedIdx === seg.id ? null : seg.id)}
              onMouseEnter={() => setSelectedIdx(seg.id)}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  setSelectedIdx(selectedIdx === seg.id ? null : seg.id);
                }
              }}
              title={`${seg.highlight.tactic}: ${seg.highlight.explanation}`}
              className={`group relative mx-0.5 inline-flex cursor-pointer items-center rounded-md border px-1.5 py-0.5 font-medium transition ${
                isHigh
                  ? "border-red-500/50 bg-red-500/20 text-red-200 shadow-[0_0_12px_rgba(239,68,68,0.28)] hover:bg-red-500/30"
                  : "border-amber-500/45 bg-amber-500/20 text-amber-200 shadow-[0_0_12px_rgba(245,158,11,0.22)] hover:bg-amber-500/30"
              }`}
            >
              {seg.text}
              <span className="ml-1 rounded bg-black/40 px-1 py-0.2 font-mono text-[9px] uppercase tracking-wide opacity-80">
                {seg.highlight.tactic.split(" ")[0]}
              </span>
            </span>
          );
        })}
      </div>

      {/* Active Tactic Tooltip Callout */}
      {activeHighlight ? (
        <div
          className={`flex items-start gap-2.5 rounded-xl border px-3 py-2 text-xs ${
            activeHighlight.severity === "high"
              ? "border-red-500/35 bg-red-500/10 text-red-100"
              : "border-amber-500/35 bg-amber-500/10 text-amber-100"
          }`}
        >
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <div>
            <span className="font-semibold">{activeHighlight.tactic}:</span>{" "}
            <span className="text-slate-200">{activeHighlight.explanation}</span>
          </div>
        </div>
      ) : (
        highlights.length > 0 && (
          <p className="text-[11px] text-slate-400">
            Hover or click any glowing phrase above to inspect the psychological manipulation tactic.
          </p>
        )
      )}
    </div>
  );
}
