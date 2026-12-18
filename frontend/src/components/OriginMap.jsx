import React, { useEffect, useRef } from "react";
import L from "leaflet";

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

export default function OriginMap({ origin }) {
  const mapContainerRef = useRef(null);
  const mapInstanceRef = useRef(null);

  const routePoints = origin?.route_points || [];
  const hasCoords =
    routePoints.length > 0 &&
    routePoints.some((p) => p.lat != null && p.lon != null);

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

    validPts.forEach((pt) => {
      const color =
        pt.role === "origin"
          ? "#EF4444"
          : pt.role === "relay"
          ? "#F59E0B"
          : "#3B82F6";

      const tooltipHtml = formatMarkerTooltip(pt);

      L.circleMarker([pt.lat, pt.lon], {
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

      {origin?.origin_ip && (
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-300">
          <span>
            Origin:{" "}
            <strong className="font-mono text-white">{origin.origin_ip}</strong> ({origin.city},{" "}
            {origin.country})
          </span>
          {origin.is_vpn_or_hosting && (
            <span className="rounded border border-amber-500/35 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
              VPN / VPS HOSTING
            </span>
          )}
        </div>
      )}
    </div>
  );
}
