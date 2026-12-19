import React, { useEffect, useMemo, useRef, useState } from "react";
import L from "leaflet";
import { Check, ChevronDown, ChevronUp, Copy, Info, ShieldCheck } from "lucide-react";

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatMarkerTooltip(pt) {
  const roleLabel =
    pt.role === "origin"
      ? "Origin"
      : pt.role === "relay"
      ? "Relay Hop"
      : "Destination";

  const rawLabel = String(pt.label || "");
  const parenMatch = rawLabel.match(/\(([^)]+)\)/);
  const place = parenMatch ? parenMatch[1] : rawLabel;
  const header = place ? `${roleLabel} • ${place}` : roleLabel;

  return `<div style="font-size:11px;line-height:1.35;"><strong>${escapeHtml(header)}</strong>${
    pt.ip
      ? `<div style="font-family:var(--font-mono,monospace);font-size:10px;color:#93c5fd;">${escapeHtml(pt.ip)}</div>`
      : ""
  }</div>`;
}

function formatPointLocation(pt, origin) {
  const raw = String(pt.label || "").trim();
  const parenMatch = raw.match(/\(([^)]+)\)/);
  let labelPlace = parenMatch
    ? parenMatch[1]
    : raw.replace(/^(?:Origin Server|Relay Hop \d+|Recipient Inbox)\s*/i, "").trim();

  if (pt.ip && labelPlace.includes(pt.ip)) {
    labelPlace = labelPlace.replace(pt.ip, "").replace(/^[\s,·-]+|[\s,·-]+$/g, "").trim();
  }

  if (pt.role === "origin" && origin) {
    const parts = [origin.city, origin.region, origin.country]
      .map((v) => String(v || "").trim())
      .filter((v) => v && v.toLowerCase() !== "unknown");
    const deduped = [];
    for (const part of parts) {
      if (!deduped.some((existing) => existing.toLowerCase() === part.toLowerCase())) {
        deduped.push(part);
      }
    }
    const combined = deduped.join(", ");
    if (combined && combined.length >= labelPlace.length) {
      return combined;
    }
  }

  if (
    pt.role === "recipient" &&
    typeof pt.lat === "number" &&
    Number.isFinite(pt.lat) &&
    typeof pt.lon === "number" &&
    Number.isFinite(pt.lon) &&
    Math.abs(pt.lat - 19.076) <= 0.01 &&
    Math.abs(pt.lon - 72.8777) <= 0.01 &&
    labelPlace.trim().toLowerCase() === "india"
  ) {
    return "Mumbai, India";
  }

  return labelPlace || "Unknown";
}

export default function OriginMap({ origin }) {
  const mapContainerRef = useRef(null);
  const mapInstanceRef = useRef(null);
  const markersRef = useRef([]);
  const [copiedIpKey, setCopiedIpKey] = useState("");
  const [auditExpanded, setAuditExpanded] = useState(true);
  const [openAuditInfo, setOpenAuditInfo] = useState("");

  const routePoints = origin?.route_points || [];
  const hasCoords =
    routePoints.length > 0 &&
    routePoints.some((p) => p.lat != null && p.lon != null);

  const orderedRoutePoints = useMemo(() => {
    const origins = routePoints.filter((p) => p.role === "origin");
    const relays = routePoints.filter((p) => p.role === "relay");
    const recipients = routePoints.filter((p) => p.role !== "origin" && p.role !== "relay");
    return [...origins, ...relays, ...recipients];
  }, [JSON.stringify(routePoints)]);

  const relayCount = useMemo(
    () => orderedRoutePoints.filter((p) => p.role === "relay").length,
    [orderedRoutePoints]
  );
  const hasRelays = relayCount > 0;

  const handleCopyIp = (e, key, ip) => {
    e.stopPropagation();
    if (!ip) return;
    navigator.clipboard.writeText(ip);
    setCopiedIpKey(key);
    setTimeout(() => setCopiedIpKey(""), 1600);
  };

  const handleFocusMarker = (pt) => {
    const map = mapInstanceRef.current;
    if (!map || pt.lat == null || pt.lon == null) return;
    const match = markersRef.current.find(
      (entry) =>
        entry.lat === pt.lat &&
        entry.lon === pt.lon &&
        entry.role === pt.role &&
        entry.ip === (pt.ip || "")
    );
    map.panTo([pt.lat, pt.lon], { animate: true });
    if (match?.marker) {
      match.marker.openPopup();
    }
  };

  useEffect(() => {
    if (!mapContainerRef.current || !hasCoords) return;

    if (mapInstanceRef.current) {
      mapInstanceRef.current.remove();
      mapInstanceRef.current = null;
    }

    const validPts = routePoints.filter((p) => p.lat != null && p.lon != null);
    const map = L.map(mapContainerRef.current, {
      zoomControl: true,
      attributionControl: true,
      scrollWheelZoom: false,
    });
    mapInstanceRef.current = map;

    if (map.attributionControl) {
      map.attributionControl.setPrefix(false);
    }

    L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
      maxZoom: 18,
      attribution:
        '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noreferrer">OpenStreetMap</a>',
    }).addTo(map);

    const latLngs = validPts.map((p) => [p.lat, p.lon]);
    markersRef.current = [];

    validPts.forEach((pt) => {
      const color =
        pt.role === "origin"
          ? "#EF4444"
          : pt.role === "relay"
          ? "#F59E0B"
          : "#3B82F6";

      const tooltipHtml = formatMarkerTooltip(pt);

      const marker = L.circleMarker([pt.lat, pt.lon], {
        radius: pt.role === "origin" ? 8 : 6,
        color,
        weight: 2,
        fillColor: color,
        fillOpacity: 0.65,
      })
        .bindTooltip(tooltipHtml, {
          direction: "top",
          offset: [0, -6],
          opacity: 0.96,
          className: "sentinel-map-tooltip",
        })
        .bindPopup(
          `<div style="font-size:12px;"><strong>${escapeHtml(pt.label)}</strong>${
            pt.ip
              ? `<br/><span style="font-family:monospace;color:#93c5fd;">${escapeHtml(pt.ip)}</span>`
              : ""
          }</div>`
        )
        .addTo(map);

      markersRef.current.push({
        marker,
        lat: pt.lat,
        lon: pt.lon,
        role: pt.role,
        ip: pt.ip || "",
      });
    });

    if (latLngs.length >= 2) {
      L.polyline(latLngs, {
        color: "#EF4444",
        weight: 2.5,
        opacity: 0.88,
        dashArray: "6 6",
      }).addTo(map);
      map.fitBounds(L.latLngBounds(latLngs), { padding: [34, 34], maxZoom: 6 });
    } else if (latLngs.length === 1) {
      map.setView(latLngs[0], 5);
    }

    return () => {
      if (mapInstanceRef.current) {
        mapInstanceRef.current.remove();
        mapInstanceRef.current = null;
      }
    };
  }, [hasCoords, JSON.stringify(routePoints)]);

  return (
    <div className="space-y-2">
      <style>{`
        .sentinel-origin-map .leaflet-tile-pane {
          filter: invert(100%) hue-rotate(180deg) brightness(82%) contrast(92%) saturate(65%);
        }
        .sentinel-origin-map .leaflet-control-zoom {
          border: 1px solid rgba(255, 255, 255, 0.12) !important;
          border-radius: 10px !important;
          overflow: hidden;
          box-shadow: 0 6px 18px rgba(0, 0, 0, 0.55) !important;
          backdrop-filter: blur(10px);
        }
        .sentinel-origin-map .leaflet-control-zoom a {
          background: rgba(14, 17, 24, 0.84) !important;
          color: #e2e8f0 !important;
          border-bottom: 1px solid rgba(255, 255, 255, 0.1) !important;
          width: 26px !important;
          height: 26px !important;
          line-height: 26px !important;
          font-size: 14px !important;
        }
        .sentinel-origin-map .leaflet-control-zoom a:last-child {
          border-bottom: none !important;
        }
        .sentinel-origin-map .leaflet-control-zoom a:hover {
          background: rgba(30, 41, 59, 0.95) !important;
          color: #ffffff !important;
        }
        .sentinel-origin-map .leaflet-control-attribution {
          background: rgba(7, 9, 14, 0.72) !important;
          color: #94a3b8 !important;
          font-size: 9px !important;
          padding: 2px 6px !important;
          border-top-left-radius: 6px;
          backdrop-filter: blur(6px);
        }
        .sentinel-origin-map .leaflet-control-attribution a {
          color: #93c5fd !important;
        }
        .sentinel-origin-map .sentinel-map-tooltip {
          background: rgba(11, 14, 22, 0.92) !important;
          color: #f1f5f9 !important;
          border: 1px solid rgba(255, 255, 255, 0.14) !important;
          border-radius: 8px !important;
          padding: 5px 8px !important;
          box-shadow: 0 8px 20px rgba(0, 0, 0, 0.6) !important;
          backdrop-filter: blur(10px);
        }
        .sentinel-origin-map .sentinel-map-tooltip::before {
          border-top-color: rgba(11, 14, 22, 0.92) !important;
        }
      `}</style>

      <div className="flex items-center justify-between text-xs">
        <span className="font-semibold text-white">Origin &amp; Relay Route Map</span>
        {origin?.demo_simulated && (
          <span className="rounded border border-blue-500/30 bg-blue-500/10 px-2 py-0.5 font-mono text-[10px] text-blue-300">
            Demo Coordinates (RFC 5737)
          </span>
        )}
      </div>

      {hasCoords ? (
        <div
          ref={mapContainerRef}
          className="sentinel-origin-map h-52 w-full overflow-hidden rounded-xl border border-white/10"
        />
      ) : (
        <div className="flex h-44 items-center justify-center rounded-xl border border-white/10 bg-[#07090e] px-4 text-center text-xs text-slate-400">
          No public originating IP found in Received headers to map.
        </div>
      )}

      {orderedRoutePoints.length > 0 && (
        <div className="space-y-2.5 pt-1">
          {/* 1. Compact Color Legend Strip */}
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-300">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-full bg-[#EF4444]" />
              <span>Origin</span>
            </span>
            {hasRelays && (
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-[#F59E0B]" />
                <span>Middle Relay</span>
              </span>
            )}
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-full bg-[#3B82F6]" />
              <span>Recipient Endpoint</span>
            </span>
          </div>

          {/* 2. Colored-Dot Route Details */}
          <div className="space-y-2">
            {(() => {
              let relayIdx = 0;
              return orderedRoutePoints.map((pt, idx) => {
                const isOrigin = pt.role === "origin";
                const isRelay = pt.role === "relay";
                if (isRelay) relayIdx += 1;

                const dotColor = isOrigin
                  ? "bg-[#EF4444]"
                  : isRelay
                  ? "bg-[#F59E0B]"
                  : "bg-[#3B82F6]";
                const hoverBorder = isOrigin
                  ? "hover:border-red-500/45"
                  : isRelay
                  ? "hover:border-amber-500/45"
                  : "hover:border-blue-500/45";
                const roleTitle = isOrigin
                  ? "Origin Mail Server"
                  : isRelay
                  ? relayCount > 1
                    ? `Middle Relay ${relayIdx}`
                    : "Middle Relay"
                  : "Recipient Endpoint";

                const locationText = formatPointLocation(pt, origin);
                const hasValidCoords =
                  typeof pt.lat === "number" &&
                  Number.isFinite(pt.lat) &&
                  typeof pt.lon === "number" &&
                  Number.isFinite(pt.lon);
                const copyKey = `${idx}-${pt.ip || "none"}`;

                return (
                  <div
                    key={copyKey}
                    role="button"
                    tabIndex={0}
                    onClick={() => handleFocusMarker(pt)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        handleFocusMarker(pt);
                      }
                    }}
                    className={`cursor-pointer rounded-lg border border-slate-800/80 bg-slate-900/50 p-2.5 text-[11px] transition ${hoverBorder}`}
                  >
                    <div className="mb-1.5 flex items-center gap-2 font-semibold text-white">
                      <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${dotColor}`} />
                      <span>{roleTitle}</span>
                    </div>

                    <div className="space-y-1">
                      <div className="flex items-baseline justify-between gap-3">
                        <span className="shrink-0 text-slate-400">Location :</span>
                        <span className="text-right text-slate-200">{locationText}</span>
                      </div>

                      <div className="flex items-center justify-between gap-3">
                        <span className="shrink-0 text-slate-400">IP :</span>
                        {pt.ip ? (
                          <span className="inline-flex items-center gap-1.5 font-mono text-white">
                            <span>{pt.ip}</span>
                            <button
                              type="button"
                              onClick={(e) => handleCopyIp(e, copyKey, pt.ip)}
                              title="Copy IP address"
                              className="inline-flex cursor-pointer items-center gap-1 rounded border border-white/10 bg-white/[0.04] px-1.5 py-0.5 text-[10px] text-slate-300 transition hover:bg-white/10 hover:text-white"
                            >
                              {copiedIpKey === copyKey ? (
                                <>
                                  <Check className="h-2.5 w-2.5 text-emerald-400" />
                                  <span className="font-sans text-emerald-300">Copied</span>
                                </>
                              ) : (
                                <Copy className="h-2.5 w-2.5" />
                              )}
                            </button>
                          </span>
                        ) : (
                          <span className="text-right text-slate-400">
                            Endpoint (no public IP)
                          </span>
                        )}
                      </div>

                      {hasValidCoords && (
                        <div className="flex items-baseline justify-between gap-3">
                          <span className="shrink-0 text-slate-400">Coordinates :</span>
                          <span className="font-mono text-slate-300">
                            {pt.lat.toFixed(4)}, {pt.lon.toFixed(4)}
                          </span>
                        </div>
                      )}
                    </div>
                  </div>
                );
              });
            })()}
          </div>

          {/* 3. Anonymization & Relay Audit Box */}
          {(() => {
            const anon = origin?.anonymization;
            const isLegacy = !anon;
            const mode = anon?.mode;

            const modeBadge =
              mode === "live"
                ? {
                    text: "Live Checks",
                    cls: "border-blue-500/35 bg-blue-500/15 text-blue-300",
                  }
                : mode === "demo_simulated"
                ? {
                    text: "Demo IP (RFC 5737)",
                    cls: "border-blue-500/35 bg-blue-500/10 text-blue-300",
                  }
                : isLegacy
                ? {
                    text: "Legacy Scan",
                    cls: "border-slate-700 bg-slate-800/80 text-slate-300",
                  }
                : {
                    text: "Unavailable",
                    cls: "border-slate-700 bg-slate-800/80 text-slate-400",
                  };

            const legacyNeedRescan = {
              status: "unavailable",
              label: "Re-scan Needed",
              detail:
                "This saved case predates separate anonymization checks. Re-scan the email to run live VPN, Tor, and XBL checks.",
            };

            const vpnItem = anon?.vpn_or_proxy || legacyNeedRescan;
            const hostingItem = anon?.hosting_vps || {
              status: origin?.is_vpn_or_hosting ? "detected" : "unavailable",
              label: origin?.is_vpn_or_hosting ? "Combined Flag (Legacy)" : "Re-scan Needed",
              detail: origin?.is_vpn_or_hosting
                ? "Legacy combined hosting/VPN flag was set. Re-scan this email to separate VPN/proxy vs cloud hosting signals."
                : "Re-scan this email to run separate cloud/VPS hosting checks.",
            };
            const torItem = anon?.tor_exit || legacyNeedRescan;
            const xblItem = anon?.botnet_xbl || legacyNeedRescan;
            const relayItem = anon?.open_relay || {
              status: "not_checked",
              label: "Not Checked (Passive)",
              detail:
                "Active SMTP port-25 relay probing is skipped in passive mode for safety and network limits.",
            };

            const vpnDetected = vpnItem.status === "detected";

            const getPillCls = (key, item) => {
              const st = item?.status;
              if (key === "tor_exit" && st === "detected") {
                return "border-red-500/40 bg-red-500/15 text-red-300";
              }
              if (key === "botnet_xbl" && st === "listed") {
                return "border-red-500/40 bg-red-500/15 text-red-300";
              }
              if (key === "vpn_or_proxy" && st === "detected") {
                return "border-amber-500/40 bg-amber-500/15 text-amber-300";
              }
              if (key === "hosting_vps") {
                if (st === "detected" && vpnDetected) {
                  return "border-amber-500/40 bg-amber-500/15 text-amber-300";
                }
                if (st === "demo_simulated" && item.label === "Demo VPS Flag") {
                  return "border-amber-500/40 bg-amber-500/15 text-amber-300";
                }
                if (st === "detected") {
                  return "border-blue-500/35 bg-blue-500/15 text-blue-200";
                }
              }
              if (st === "not_detected" || st === "not_listed") {
                return "border-slate-700/90 bg-slate-800/75 text-slate-200";
              }
              return "border-slate-700/70 bg-slate-800/50 text-slate-400";
            };

            const auditRows = [
              { key: "vpn_or_proxy", label: "VPN / Proxy :", item: vpnItem },
              { key: "hosting_vps", label: "VPS / Cloud Hosting :", item: hostingItem },
              { key: "tor_exit", label: "Tor Exit Node :", item: torItem },
              { key: "botnet_xbl", label: "Botnet / Abuse Feed :", item: xblItem },
              { key: "open_relay", label: "Open Relay :", item: relayItem },
            ];

            const ispDisplay = [
              origin?.isp || "Unknown",
              origin?.org &&
              origin.org.trim().toLowerCase() !== (origin?.isp || "").trim().toLowerCase()
                ? origin.org
                : "",
            ]
              .filter(Boolean)
              .join(" · ");

            return (
              <div className="rounded-lg border border-slate-800/80 bg-slate-900/50 text-[11px]">
                {/* Header Row */}
                <button
                  type="button"
                  onClick={() => setAuditExpanded((prev) => !prev)}
                  className="flex w-full cursor-pointer items-center justify-between gap-2 px-3 py-2.5 text-left transition hover:bg-white/[0.03]"
                >
                  <span className="inline-flex items-center gap-1.5 font-semibold text-white">
                    <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-blue-400" />
                    <span>Anonymization &amp; Relay Audit</span>
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span
                      className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-medium ${modeBadge.cls}`}
                    >
                      {modeBadge.text}
                    </span>
                    {auditExpanded ? (
                      <ChevronUp className="h-3.5 w-3.5 text-slate-400" />
                    ) : (
                      <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
                    )}
                  </span>
                </button>

                {auditExpanded && (
                  <div className="space-y-2.5 border-t border-slate-800/80 px-3 py-2.5">
                    {/* Full-width ISP / Org row with clean wrapping */}
                    <div className="flex items-start justify-between gap-3">
                      <span className="shrink-0 text-slate-400">ISP / Org :</span>
                      <span className="break-words text-right text-slate-200">{ispDisplay}</span>
                    </div>

                    <div className="border-t border-slate-800/80 pt-2 space-y-2">
                      {auditRows.map(({ key, label, item }) => {
                        const infoOpen = openAuditInfo === key;
                        return (
                          <div key={key} className="space-y-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="shrink-0 text-slate-400">{label}</span>
                              <div className="flex items-center gap-1.5">
                                <span
                                  className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium ${getPillCls(
                                    key,
                                    item
                                  )}`}
                                >
                                  {item.label}
                                </span>
                                <button
                                  type="button"
                                  onClick={() =>
                                    setOpenAuditInfo((prev) => (prev === key ? "" : key))
                                  }
                                  title={item.detail}
                                  aria-label={`Details for ${label.replace(" :", "")}`}
                                  className={`cursor-pointer rounded p-0.5 transition ${
                                    infoOpen
                                      ? "bg-blue-500/20 text-blue-300"
                                      : "text-slate-400 hover:bg-white/10 hover:text-slate-200"
                                  }`}
                                >
                                  <Info className="h-3 w-3" />
                                </button>
                              </div>
                            </div>

                            {infoOpen && item.detail && (
                              <p className="rounded border border-slate-800 bg-[#07090e] px-2.5 py-1.5 text-[10px] leading-relaxed text-slate-300">
                                {item.detail}
                              </p>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            );
          })()}
        </div>
      )}
    </div>
  );
}
