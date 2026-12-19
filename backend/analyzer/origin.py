"""Layer 3 Engine B (Part 2): Origin IP traceability, ip-api.com geo, RFC 5737 demo geo, DNS/MX, WHOIS, lookalike detector."""

from __future__ import annotations

import ipaddress
import logging
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

import dns.resolver
import httpx
import whois

logger = logging.getLogger("sentinel_mail.origin")

# In-memory TTL cache for ip-api.com, WHOIS/DNS, and Tor bulk exit list lookups
_IP_GEO_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_DOMAIN_INTEL_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_TOR_EXIT_CACHE: dict[str, Any] = {"ts": 0.0, "ips": None}
_CACHE_TTL_SECONDS = 3600

# RFC 5737 synthetic documentation IP mapping so sample emails work cleanly without touching real IPs
_RFC5737_DEMO_GEO: dict[str, dict[str, Any]] = {
    "198.51.100.23": {
        "country": "Germany",
        "region": "Hesse",
        "city": "Frankfurt",
        "lat": 50.1109,
        "lon": 8.6821,
        "timezone": "Europe/Berlin",
        "isp": "Demo Cloud VPS Hosting GmbH",
        "org": "AS64512 Demo VPS Network",
        "is_vpn_or_hosting": True,
    },
    "203.0.113.45": {
        "country": "Netherlands",
        "region": "North Holland",
        "city": "Amsterdam",
        "lat": 52.3676,
        "lon": 4.9041,
        "timezone": "Europe/Amsterdam",
        "isp": "Demo Transit Relay BV",
        "org": "AS64513 Demo Transit",
        "is_vpn_or_hosting": True,
    },
    "192.0.2.15": {
        "country": "India",
        "region": "Maharashtra",
        "city": "Mumbai",
        "lat": 19.0760,
        "lon": 72.8777,
        "timezone": "Asia/Kolkata",
        "isp": "National Academic Education Network (Demo)",
        "org": "AS64514 College Mail Relay",
        "is_vpn_or_hosting": False,
    },
    "198.51.100.77": {
        "country": "Singapore",
        "region": "Central Singapore",
        "city": "Singapore",
        "lat": 1.3521,
        "lon": 103.8198,
        "timezone": "Asia/Singapore",
        "isp": "Demo Offshore VPS Hosting Pte",
        "org": "AS64515 Offshore Cloud",
        "is_vpn_or_hosting": True,
    },
}

_RFC5737_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]

_VPS_KEYWORDS = (
    "amazon", "aws", "digitalocean", "hetzner", "linode", "akamai", "vultr",
    "ovh", "contabo", "google cloud", "microsoft azure", "cloudflare", "vps",
    "hosting", "datacenter", "server", "vpn", "proxy", "tor ", "m247", "choopa",
)

_RISKY_TLDS = {".xyz", ".top", ".ru", ".click", ".zip", ".tk", ".buzz", ".gq", ".cf", ".ml", ".icu"}

_PROTECTED_BRAND_DOMAINS = [
    "acme-corp.com",
    "microsoft.com",
    "google.com",
    "paypal.com",
    "amazon.com",
    "hdfcbank.com",
    "icicibank.com",
    "sbi.co.in",
    "axisbank.com",
    "kotak.com",
    "college.edu",
    "infosys.com",
    "tcs.com",
]


def _is_rfc5737(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return any(ip_obj in net for net in _RFC5737_NETS)
    except ValueError:
        return False


def _is_public_or_demo_ip(ip_str: str) -> bool:
    if not ip_str:
        return False
    if _is_rfc5737(ip_str):
        return True
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


def _geolocate_ip(ip_str: str) -> dict[str, Any]:
    if not ip_str:
        return {
            "origin_ip": "",
            "country": "Unknown",
            "region": "",
            "city": "Unknown",
            "lat": None,
            "lon": None,
            "timezone": "",
            "isp": "Unknown",
            "org": "",
            "is_vpn_or_hosting": False,
            "proxy_flag": None,
            "hosting_flag": None,
            "geo_lookup_ok": False,
            "demo_simulated": False,
        }

    # Check RFC 5737 demo map first
    if _is_rfc5737(ip_str):
        demo = _RFC5737_DEMO_GEO.get(
            ip_str,
            {
                "country": "Germany",
                "region": "Hesse",
                "city": "Frankfurt",
                "lat": 50.1109,
                "lon": 8.6821,
                "timezone": "Europe/Berlin",
                "isp": "Demo RFC 5737 Cloud Relay",
                "org": "AS64512 Demo Network",
                "is_vpn_or_hosting": True,
            },
        )
        return {
            "origin_ip": ip_str,
            **demo,
            "proxy_flag": None,
            "hosting_flag": None,
            "geo_lookup_ok": False,
            "demo_simulated": True,
        }

    now = time.time()
    cached = _IP_GEO_CACHE.get(ip_str)
    if cached and now - cached[0] < _CACHE_TTL_SECONDS:
        return dict(cached[1])

    url = (
        f"http://ip-api.com/json/{ip_str}"
        "?fields=status,message,country,regionName,city,lat,lon,timezone,isp,org,as,hosting,proxy,query"
    )
    result = {
        "origin_ip": ip_str,
        "country": "Unknown",
        "region": "",
        "city": "Unknown",
        "lat": None,
        "lon": None,
        "timezone": "",
        "isp": "Lookup unavailable",
        "org": "",
        "is_vpn_or_hosting": False,
        "proxy_flag": None,
        "hosting_flag": None,
        "geo_lookup_ok": False,
        "demo_simulated": False,
    }
    try:
        with httpx.Client(timeout=5.0) as client:
            resp = client.get(url)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "success":
                    isp = data.get("isp") or ""
                    org = data.get("org") or ""
                    asn = data.get("as") or ""
                    combined = f"{isp} {org} {asn}".lower()
                    proxy_raw = data.get("proxy")
                    hosting_raw = data.get("hosting")
                    proxy_flag = bool(proxy_raw) if isinstance(proxy_raw, bool) else None
                    hosting_flag = bool(hosting_raw) if isinstance(hosting_raw, bool) else None
                    vps_hit = bool(proxy_raw) or bool(hosting_raw) or any(
                        kw in combined for kw in _VPS_KEYWORDS
                    )
                    result = {
                        "origin_ip": ip_str,
                        "country": data.get("country") or "Unknown",
                        "region": data.get("regionName") or "",
                        "city": data.get("city") or "Unknown",
                        "lat": data.get("lat"),
                        "lon": data.get("lon"),
                        "timezone": data.get("timezone") or "",
                        "isp": isp or "Unknown",
                        "org": org or asn,
                        "is_vpn_or_hosting": vps_hit,
                        "proxy_flag": proxy_flag,
                        "hosting_flag": hosting_flag,
                        "geo_lookup_ok": True,
                        "demo_simulated": False,
                    }
    except Exception as exc:
        logger.debug("ip-api lookup failed for %s: %s", ip_str, exc)

    _IP_GEO_CACHE[ip_str] = (now, result)
    return dict(result)


# --- Lookalike / Homoglyph Detector ---

def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_homoglyphs(label: str) -> str:
    return (
        label.lower()
        .replace("rn", "m")
        .replace("vv", "w")
        .replace("0", "o")
        .replace("1", "l")
        .replace("5", "s")
        .replace("@", "a")
        .replace("-", "")
    )


def detect_lookalike_domain(domain: str) -> tuple[str | None, str | None, bool]:
    """Return (matched_brand_domain, reason, has_risky_tld)."""
    if not domain:
        return None, None, False
    dom_lower = domain.lower().strip()
    has_risky_tld = any(dom_lower.endswith(tld) for tld in _RISKY_TLDS)

    if dom_lower in _PROTECTED_BRAND_DOMAINS:
        return None, None, has_risky_tld

    base_label = dom_lower.split(".", 1)[0]
    norm_label = _normalize_homoglyphs(base_label)

    for brand in _PROTECTED_BRAND_DOMAINS:
        brand_label = brand.split(".", 1)[0]
        norm_brand = _normalize_homoglyphs(brand_label)
        if norm_label == norm_brand and dom_lower != brand:
            return brand, f"Homoglyph / character-swap spoofing of '{brand}' (e.g. 'rn'->'m', '0'->'o').", has_risky_tld
        dist = _levenshtein(base_label, brand_label)
        if 0 < dist <= 2 and len(brand_label) >= 4:
            return brand, f"Typosquatted domain (edit distance {dist}) resembling '{brand}'.", has_risky_tld

    if has_risky_tld:
        return None, f"Sender uses high-risk / frequently abused TLD ({dom_lower.rsplit('.', 1)[-1]}).", True

    return None, None, False


def _lookup_domain_intel(domain: str, is_demo_email: bool) -> dict[str, Any]:
    if not domain:
        return {
            "domain": "",
            "mx_records": [],
            "whois_registrar": "Unknown",
            "creation_date": None,
            "domain_age_days": None,
            "abuse_email": "",
            "lookalike_match": None,
            "lookalike_reason": None,
            "has_risky_tld": False,
        }

    lookalike_match, lookalike_reason, has_risky_tld = detect_lookalike_domain(domain)

    # Synthetic/demo domains return deterministic clean intel without slow failing network lookups
    if is_demo_email and domain in {"acrne-corp.xyz", "college.edu", "pay-now-99.example", "verify-upi-now.example"}:
        if domain == "college.edu":
            return {
                "domain": domain,
                "mx_records": ["10 mx1.college.edu", "20 mx2.college.edu"],
                "whois_registrar": "EDUCAUSE Academic Registry",
                "creation_date": "1998-04-12",
                "domain_age_days": 10476,
                "abuse_email": "abuse@college.edu",
                "lookalike_match": None,
                "lookalike_reason": None,
                "has_risky_tld": False,
            }
        return {
            "domain": domain,
            "mx_records": [f"10 mail.{domain}"],
            "whois_registrar": "CheapName Offshore Registrar (Demo)",
            "creation_date": "2026-12-08",
            "domain_age_days": 9,
            "abuse_email": f"abuse@{domain}",
            "lookalike_match": lookalike_match,
            "lookalike_reason": lookalike_reason,
            "has_risky_tld": has_risky_tld,
        }

    now = time.time()
    cached = _DOMAIN_INTEL_CACHE.get(domain)
    if cached and now - cached[0] < _CACHE_TTL_SECONDS:
        return dict(cached[1])

    mx_records: list[str] = []
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 4.0
        answers = resolver.resolve(domain, "MX")
        mx_records = [f"{r.preference} {str(r.exchange).rstrip('.')}" for r in answers][:5]
    except Exception:
        mx_records = []

    registrar = "Unavailable / Privacy Protected"
    creation_date_str: str | None = None
    domain_age_days: int | None = None
    abuse_email = ""

    def _run_whois() -> Any:
        return whois.whois(domain)

    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(_run_whois)
            w = fut.result(timeout=5.0)
        if w:
            if getattr(w, "registrar", None):
                registrar = str(w.registrar)[:120]
            cdate = getattr(w, "creation_date", None)
            if isinstance(cdate, list) and cdate:
                cdate = cdate[0]
            if isinstance(cdate, datetime):
                if cdate.tzinfo is None:
                    cdate = cdate.replace(tzinfo=timezone.utc)
                creation_date_str = cdate.strftime("%Y-%m-%d")
                domain_age_days = max(0, (datetime.now(timezone.utc) - cdate).days)
            emails = getattr(w, "emails", None)
            if isinstance(emails, str):
                emails = [emails]
            if isinstance(emails, list):
                abuse_candidates = [e for e in emails if isinstance(e, str) and "abuse" in e.lower()]
                if abuse_candidates:
                    abuse_email = abuse_candidates[0].strip()
                elif emails:
                    abuse_email = str(emails[0]).strip()
    except Exception as exc:
        logger.debug("WHOIS lookup fallback for %s: %s", domain, exc)

    if not abuse_email:
        abuse_email = f"abuse@{domain}"

    intel = {
        "domain": domain,
        "mx_records": mx_records,
        "whois_registrar": registrar,
        "creation_date": creation_date_str,
        "domain_age_days": domain_age_days,
        "abuse_email": abuse_email,
        "lookalike_match": lookalike_match,
        "lookalike_reason": lookalike_reason,
        "has_risky_tld": has_risky_tld,
    }
    _DOMAIN_INTEL_CACHE[domain] = (now, intel)
    return dict(intel)


def _check_tor_exit_node(ip_str: str) -> dict[str, str]:
    now = time.time()
    cached_ips: set[str] | None = _TOR_EXIT_CACHE.get("ips")
    if cached_ips is None or (now - float(_TOR_EXIT_CACHE.get("ts") or 0.0)) >= _CACHE_TTL_SECONDS:
        try:
            with httpx.Client(timeout=3.0) as client:
                resp = client.get("https://check.torproject.org/torbulkexitlist")
                if resp.status_code == 200 and resp.text:
                    parsed_ips: set[str] = set()
                    for line in resp.text.splitlines():
                        token = line.strip()
                        if not token or token.startswith("#"):
                            continue
                        try:
                            ipaddress.ip_address(token)
                            parsed_ips.add(token)
                        except ValueError:
                            continue
                    if parsed_ips:
                        _TOR_EXIT_CACHE["ts"] = now
                        _TOR_EXIT_CACHE["ips"] = parsed_ips
                        cached_ips = parsed_ips
        except Exception as exc:
            logger.debug("Tor bulk exit list lookup failed: %s", exc)
            cached_ips = _TOR_EXIT_CACHE.get("ips") if (now - float(_TOR_EXIT_CACHE.get("ts") or 0.0)) < _CACHE_TTL_SECONDS else None

    if not cached_ips:
        return {
            "status": "unavailable",
            "label": "Lookup Unavailable",
            "detail": "Could not fetch the Tor Project bulk exit list within the 3s timeout.",
        }

    if ip_str in cached_ips:
        return {
            "status": "detected",
            "label": "Exit Node Listed",
            "detail": f"{ip_str} appears on the live Tor Project bulk exit node list.",
        }
    return {
        "status": "not_listed",
        "label": "Not Listed",
        "detail": f"{ip_str} was not found in the live Tor Project bulk exit node list.",
    }


def _check_spamhaus_xbl(ip_str: str) -> dict[str, str]:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return {
            "status": "unavailable",
            "label": "Lookup Unavailable",
            "detail": "Originating IP is not a valid IPv4 address for Spamhaus XBL lookup.",
        }

    if not isinstance(ip_obj, ipaddress.IPv4Address):
        return {
            "status": "unavailable",
            "label": "IPv6 / Not Applicable",
            "detail": "Spamhaus XBL reversed-octet lookup only applies to IPv4 addresses.",
        }

    reversed_octets = ".".join(reversed(ip_str.split(".")))
    query_name = f"{reversed_octets}.xbl.spamhaus.org"

    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 2.5
        answers = resolver.resolve(query_name, "A")
        codes = [str(r.address) for r in answers]

        if any(c.startswith("127.255.255.") for c in codes):
            return {
                "status": "unavailable",
                "label": "Resolver Blocked / N/A",
                "detail": "Public DNS resolver blocked by Spamhaus policy (127.255.255.x); cannot verify XBL status.",
            }
        if any(c in {"127.0.0.4", "127.0.0.5", "127.0.0.6", "127.0.0.7"} for c in codes):
            return {
                "status": "listed",
                "label": "Botnet / XBL Listed",
                "detail": f"Spamhaus XBL returned {', '.join(codes)} indicating compromised/botnet host activity.",
            }
        return {
            "status": "unavailable",
            "label": "Lookup Unavailable",
            "detail": f"Unexpected DNSBL response code ({', '.join(codes)}) from xbl.spamhaus.org.",
        }
    except dns.resolver.NXDOMAIN:
        return {
            "status": "not_listed",
            "label": "Not Listed",
            "detail": f"{ip_str} returned NXDOMAIN on xbl.spamhaus.org (not listed on XBL).",
        }
    except Exception as exc:
        logger.debug("Spamhaus XBL lookup unavailable for %s: %s", ip_str, exc)
        return {
            "status": "unavailable",
            "label": "Lookup Unavailable",
            "detail": "Spamhaus XBL DNS query timed out or failed.",
        }


def _build_anonymization_audit(origin_ip: str, origin_geo: dict[str, Any], is_demo_email: bool) -> dict[str, Any]:
    open_relay_entry = {
        "status": "not_checked",
        "label": "Not Checked (Passive)",
        "detail": "Active SMTP port-25 relay probing is skipped in passive mode for safety and network limits.",
    }

    if is_demo_email or _is_rfc5737(origin_ip):
        demo_vps = bool(origin_geo.get("is_vpn_or_hosting"))
        return {
            "mode": "demo_simulated",
            "vpn_or_proxy": {
                "status": "demo_simulated",
                "label": "Not Simulated (Demo IP)",
                "detail": "Live VPN/proxy feeds are not queried on RFC 5737 sample addresses.",
            },
            "hosting_vps": {
                "status": "demo_simulated",
                "label": "Demo VPS Flag" if demo_vps else "Not Simulated (Demo IP)",
                "detail": (
                    "Derived from RFC 5737 sample email metadata indicating demo VPS hosting."
                    if demo_vps
                    else "RFC 5737 sample email metadata does not flag VPS hosting."
                ),
            },
            "tor_exit": {
                "status": "demo_simulated",
                "label": "Skipped (Demo IP)",
                "detail": "Live Tor exit node list is not queried on RFC 5737 documentation/sample addresses.",
            },
            "botnet_xbl": {
                "status": "demo_simulated",
                "label": "Skipped (Demo IP)",
                "detail": "Live Spamhaus XBL DNSBL is not queried on RFC 5737 documentation/sample addresses.",
            },
            "open_relay": open_relay_entry,
        }

    if not origin_ip or not _is_public_or_demo_ip(origin_ip):
        unavail = {
            "status": "unavailable",
            "label": "No Public IP",
            "detail": "No public originating IP was found in Received headers.",
        }
        return {
            "mode": "unavailable",
            "vpn_or_proxy": dict(unavail),
            "hosting_vps": dict(unavail),
            "tor_exit": dict(unavail),
            "botnet_xbl": dict(unavail),
            "open_relay": open_relay_entry,
        }

    proxy_flag = origin_geo.get("proxy_flag")
    hosting_flag = origin_geo.get("hosting_flag")

    if proxy_flag is True:
        vpn_or_proxy = {
            "status": "detected",
            "label": "Proxy / VPN Flag",
            "detail": "ip-api.com flagged this IP as a VPN, Tor, or anonymous proxy endpoint.",
        }
    elif proxy_flag is False:
        vpn_or_proxy = {
            "status": "not_detected",
            "label": "Not Detected",
            "detail": "ip-api.com proxy/VPN flag is false for this IP.",
        }
    else:
        vpn_or_proxy = {
            "status": "unavailable",
            "label": "Lookup Unavailable",
            "detail": "ip-api.com did not return a separate proxy flag for this IP.",
        }

    if hosting_flag is True:
        hosting_vps = {
            "status": "detected",
            "label": "Cloud / Data Center",
            "detail": "ip-api.com flagged this IP as cloud, colocation, or data center hosting.",
        }
    elif hosting_flag is False:
        hosting_vps = {
            "status": "not_detected",
            "label": "Not Detected",
            "detail": "ip-api.com hosting/data-center flag is false for this IP.",
        }
    else:
        hosting_vps = {
            "status": "unavailable",
            "label": "Lookup Unavailable",
            "detail": "ip-api.com did not return a separate hosting flag for this IP.",
        }

    tor_exit = _check_tor_exit_node(origin_ip)
    botnet_xbl = _check_spamhaus_xbl(origin_ip)

    return {
        "mode": "live",
        "vpn_or_proxy": vpn_or_proxy,
        "hosting_vps": hosting_vps,
        "tor_exit": tor_exit,
        "botnet_xbl": botnet_xbl,
        "open_relay": open_relay_entry,
    }


def analyze_origin(parsed: dict[str, Any], headers_res: dict[str, Any]) -> dict[str, Any]:
    hops = headers_res.get("received_hops", [])
    public_ips: list[str] = []
    for hop in hops:
        ip_str = hop.get("ip", "")
        if _is_public_or_demo_ip(ip_str) and ip_str not in public_ips:
            public_ips.append(ip_str)

    origin_ip = public_ips[0] if public_ips else ""
    origin_geo = _geolocate_ip(origin_ip)
    is_demo_email = bool(origin_geo.get("demo_simulated")) or any(_is_rfc5737(ip) for ip in public_ips)
    anonymization = _build_anonymization_audit(origin_ip, origin_geo, is_demo_email)

    route_points: list[dict[str, Any]] = []
    for idx, ip_str in enumerate(public_ips[:4]):
        geo = origin_geo if ip_str == origin_ip else _geolocate_ip(ip_str)
        if geo.get("lat") is not None and geo.get("lon") is not None:
            role = "origin" if idx == 0 else "relay"
            label_prefix = "Origin Server" if idx == 0 else f"Relay Hop {idx}"
            route_points.append(
                {
                    "label": f"{label_prefix} ({geo['city']}, {geo['country']})",
                    "ip": ip_str,
                    "lat": geo["lat"],
                    "lon": geo["lon"],
                    "role": role,
                }
            )

    # Recipient endpoint for visual trace (Mumbai/IST default if coordinates exist)
    if route_points:
        route_points.append(
            {
                "label": "Recipient Inbox (India)",
                "ip": "",
                "lat": 19.0760,
                "lon": 72.8777,
                "role": "recipient",
            }
        )

    sender_domain = parsed["metadata"].get("sender_domain", "")
    domain_intel = _lookup_domain_intel(sender_domain, is_demo_email=is_demo_email)

    return {
        "origin_ip": origin_ip,
        "country": origin_geo["country"],
        "region": origin_geo["region"],
        "city": origin_geo["city"],
        "lat": origin_geo["lat"],
        "lon": origin_geo["lon"],
        "timezone": origin_geo["timezone"],
        "isp": origin_geo["isp"],
        "org": origin_geo["org"],
        "is_vpn_or_hosting": bool(origin_geo["is_vpn_or_hosting"]),
        "demo_simulated": bool(origin_geo["demo_simulated"]),
        "anonymization": anonymization,
        "route_points": route_points,
        "domain_intel": domain_intel,
    }
