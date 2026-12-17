import React, { useEffect, useRef } from "react";
import L from "leaflet";

export default function OriginMap({ origin }) {
  const mapContainerRef = useRef(null);
  const mapInstanceRef = useRef(null);

  const routePoints = origin?.route_points || [];
  const hasCoords = routePoints.length > 0 && routePoints.some((p) => p.lat != null && p.lon != null);

  useEffect(() => {
    if (!mapContainerRef.current || !hasCoords) return;

    if (mapInstanceRef.current) {
      mapInstanceRef.current.remove();
      mapInstanceRef.current = null;
    }

    const validPts = routePoints.filter((p) => p.lat != null && p.lon != null);
    const map = L.map(mapContainerRef.current, {
      zoomControl: true,
      attributionControl: false,
      scrollWheelZoom: false,
    });
    mapInstanceRef.current = map;

    L.tileLayer("https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png", {
      subdomains: "abcd",
      maxZoom: 18,
    }).addTo(map);

    const latLngs = validPts.map((p) => [p.lat, p.lon]);

    validPts.forEach((pt) => {
      const color =
        pt.role === "origin"
          ? "#EF4444"
          : pt.role === "relay"
          ? "#F59E0B"
          : "#3B82F6";

      L.circleMarker([pt.lat, pt.lon], {
        radius: pt.role === "origin" ? 8 : 6,
        color,
        weight: 2,
        fillColor: color,
        fillOpacity: 0.55,
      })
        .bindPopup(
          `<div style="font-size:12px;"><strong>${pt.label}</strong>${
            pt.ip ? `<br/><span style="font-family:monospace;color:#93c5fd;">${pt.ip}</span>` : ""
          }</div>`
        )
        .addTo(map);
    });

    if (latLngs.length >= 2) {
      L.polyline(latLngs, {
        color: "#EF4444",
        weight: 2.5,
        opacity: 0.85,
        dashArray: "6 6",
      }).addTo(map);
      map.fitBounds(L.latLngBounds(latLngs), { padding: [26, 26], maxZoom: 6 });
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
          className="h-48 w-full overflow-hidden rounded-xl border border-white/10"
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
