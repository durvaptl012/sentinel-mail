import React, { useRef } from "react";

const TINT_MAP = {
  blue: "rgba(59, 130, 246, 0.13)",
  red: "rgba(239, 68, 68, 0.14)",
  amber: "rgba(245, 158, 11, 0.14)",
  green: "rgba(16, 185, 129, 0.13)",
};

const BORDER_TINT_MAP = {
  blue: "hover:border-blue-500/35",
  red: "hover:border-red-500/35",
  amber: "hover:border-amber-500/35",
  green: "hover:border-emerald-500/35",
};

export default function SpotlightCard({
  children,
  className = "",
  tint = "blue",
  onClick,
  ...rest
}) {
  const cardRef = useRef(null);

  const handleMouseMove = (e) => {
    const el = cardRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    el.style.setProperty("--mx", `${e.clientX - rect.left}px`);
    el.style.setProperty("--my", `${e.clientY - rect.top}px`);
  };

  return (
    <div
      ref={cardRef}
      onMouseMove={handleMouseMove}
      onClick={onClick}
      style={{ "--spotlight-color": TINT_MAP[tint] || TINT_MAP.blue }}
      className={`spotlight-card ${BORDER_TINT_MAP[tint] || BORDER_TINT_MAP.blue} ${className}`}
      {...rest}
    >
      {children}
    </div>
  );
}
