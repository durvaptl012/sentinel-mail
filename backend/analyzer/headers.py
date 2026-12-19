"""Layer 3 Engine B (Part 1): Header & protocol forensics + Time-Zone Lie Detector."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from zoneinfo import ZoneInfo

_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_IPV6_RE = re.compile(r"\[([0-9a-fA-F:]{3,39})\]")
_FROM_HOST_RE = re.compile(r"\bfrom\s+([A-Za-z0-9.\-\[\]]+)", re.IGNORECASE)
_BY_HOST_RE = re.compile(r"\bby\s+([A-Za-z0-9.\-]+)", re.IGNORECASE)

_FREE_WEBMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "proton.me", "protonmail.com", "icloud.com", "aol.com", "zoho.com",
}


def _extract_auth_status(
    auth_headers: list[str],
    spf_headers: list[str],
    dkim_sigs: list[str],
) -> tuple[dict[str, str], dict[str, Any]]:
    top_auth_raw = auth_headers[0].strip() if auth_headers else ""
    top_auth = top_auth_raw.lower()
    joined_spf = " ; ".join(spf_headers).lower()

    def _find(proto: str, text: str) -> str:
        m = re.search(rf"\b{proto}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)", text)
        if not m:
            return "UNKNOWN"
        val = m.group(1).upper()
        if val in {"TEMPERROR", "PERMERROR"}:
            return "FAIL"
        if val == "NEUTRAL":
            return "NONE"
        return val

    spf = _find("spf", top_auth)
    spf_source = "Authentication-Results" if spf != "UNKNOWN" else "missing"
    spf_detail: str | None = None

    if spf != "UNKNOWN":
        m_spf_det = re.search(r"(?:smtp\.mailfrom|header\.from)=([^\s;]+)", top_auth)
        if m_spf_det:
            spf_detail = m_spf_det.group(0)
    elif joined_spf:
        spf_source = "Received-SPF"
        if "pass" in joined_spf:
            spf = "PASS"
        elif "softfail" in joined_spf:
            spf = "SOFTFAIL"
        elif "fail" in joined_spf:
            spf = "FAIL"
        elif "none" in joined_spf:
            spf = "NONE"
        spf_detail = spf_headers[0].strip()[:100]

    dkim = _find("dkim", top_auth)
    if dkim == "UNKNOWN" and dkim_sigs:
        dkim = "NONE"

    dmarc = _find("dmarc", top_auth)

    authserv_id: str | None = None
    if top_auth_raw:
        first_chunk = top_auth_raw.split(";", 1)[0].strip()
        if first_chunk and "=" not in first_chunk:
            authserv_id = first_chunk.split()[0].strip()

    dkim_domain: str | None = None
    dkim_selector: str | None = None
    if dkim_sigs:
        joined_dkim_sigs = " ; ".join(dkim_sigs)
        m_d = re.search(r"(?:^|[;\s])d=([^\s;]+)", joined_dkim_sigs, re.IGNORECASE)
        m_s = re.search(r"(?:^|[;\s])s=([^\s;]+)", joined_dkim_sigs, re.IGNORECASE)
        if m_d:
            dkim_domain = m_d.group(1).strip()
        if m_s:
            dkim_selector = m_s.group(1).strip()
    if not dkim_domain and top_auth:
        m_hd = re.search(r"\bheader\.d=([^\s;]+)", top_auth)
        if m_hd:
            dkim_domain = m_hd.group(1).strip()
    if not dkim_selector and top_auth:
        m_hs = re.search(r"\bheader\.s=([^\s;]+)", top_auth)
        if m_hs:
            dkim_selector = m_hs.group(1).strip()

    dmarc_policy: str | None = None
    dmarc_header_from: str | None = None
    if top_auth:
        m_pol = re.search(r"\bp=(none|quarantine|reject)\b", top_auth)
        if m_pol:
            dmarc_policy = m_pol.group(1).lower()
        m_hf = re.search(r"\bheader\.from=([^\s;]+)", top_auth)
        if m_hf:
            dmarc_header_from = m_hf.group(1).strip()

    auth_header_count = len(auth_headers)
    duplicate_auth_headers = auth_header_count > 1
    warning = (
        "Multiple Authentication-Results headers found; only the topmost receiving-server header was trusted to reduce spoofing risk."
        if duplicate_auth_headers
        else None
    )

    auth_details = {
        "authserv_id": authserv_id,
        "auth_header_count": auth_header_count,
        "duplicate_auth_headers": duplicate_auth_headers,
        "spf_source": spf_source,
        "spf_detail": spf_detail,
        "dkim_domain": dkim_domain,
        "dkim_selector": dkim_selector,
        "dmarc_policy": dmarc_policy,
        "dmarc_header_from": dmarc_header_from,
        "warning": warning,
    }
    return {"spf": spf, "dkim": dkim, "dmarc": dmarc}, auth_details


def _is_valid_ip(ip_str: str) -> bool:
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False


def _parse_received_hops(received_headers: list[str]) -> list[dict[str, Any]]:
    """Parse Received headers bottom-to-top (earliest origin -> recipient)."""
    hops: list[dict[str, Any]] = []
    ordered = list(reversed(received_headers))
    for idx, hdr in enumerate(ordered, start=1):
        from_m = _FROM_HOST_RE.search(hdr)
        by_m = _BY_HOST_RE.search(hdr)
        ip_found = ""
        for cand in _IPV4_RE.findall(hdr):
            if _is_valid_ip(cand):
                ip_found = cand
                break
        if not ip_found:
            for cand in _IPV6_RE.findall(hdr):
                if _is_valid_ip(cand):
                    ip_found = cand
                    break

        ts_part = hdr.rsplit(";", 1)[1].strip() if ";" in hdr else ""
        hops.append(
            {
                "hop": idx,
                "from_host": from_m.group(1) if from_m else "unknown",
                "by_host": by_m.group(1) if by_m else "unknown",
                "ip": ip_found,
                "timestamp": ts_part[:80],
                "raw": hdr[:260],
            }
        )
    return hops


def _format_offset(hours: float) -> str:
    sign = "+" if hours >= 0 else "-"
    total_mins = int(round(abs(hours) * 60))
    hh, mm = divmod(total_mins, 60)
    return f"UTC{sign}{hh:02d}:{mm:02d}"


def _validate_message_id_format(message_id: str) -> bool | None:
    raw = (message_id or "").strip()
    if not raw:
        return None
    if not (raw.startswith("<") and raw.endswith(">")):
        return False
    inner = raw[1:-1]
    if not inner or any(ch.isspace() for ch in inner):
        return False
    if inner.count("@") != 1:
        return False
    local, domain = inner.split("@", 1)
    if not local or not domain or "." not in domain:
        return False
    if any(not part for part in domain.split(".")):
        return False
    return True


def _audit_received_chain(received_hops: list[dict[str, Any]]) -> dict[str, Any]:
    parsed_points: list[tuple[int, datetime]] = []
    for hop in received_hops:
        ts = (hop.get("timestamp") or "").strip()
        if not ts:
            continue
        try:
            dt = parsedate_to_datetime(ts)
            if dt and dt.utcoffset() is not None:
                parsed_points.append((int(hop["hop"]), dt.astimezone(timezone.utc)))
        except Exception:
            continue

    timestamp_order_issue = False
    time_order_note = (
        "Chronological order OK"
        if len(parsed_points) >= 2
        else "Insufficient parseable timestamps"
    )

    for i in range(1, len(parsed_points)):
        prev_hop, prev_dt = parsed_points[i - 1]
        curr_hop, curr_dt = parsed_points[i]
        diff = prev_dt - curr_dt
        if diff > timedelta(minutes=5):
            mins = int(round(diff.total_seconds() / 60.0))
            timestamp_order_issue = True
            time_order_note = (
                f"Hop {curr_hop} is {mins} min earlier than Hop {prev_hop} (clock skew or forged header)."
            )
            break

    return {
        "hop_count": len(received_hops),
        "timestamp_order_issue": timestamp_order_issue,
        "time_order_note": time_order_note,
    }


def analyze_headers(parsed: dict[str, Any]) -> dict[str, Any]:
    meta = parsed["metadata"]
    raw_hdrs = parsed["raw_headers"]

    auth, auth_details = _extract_auth_status(
        raw_hdrs.get("authentication_results", []),
        raw_hdrs.get("received_spf", []),
        raw_hdrs.get("dkim_signatures", []),
    )

    sender_email = meta.get("sender_email", "")
    sender_domain = meta.get("sender_domain", "")
    sender_display = meta.get("sender_display", "")
    reply_to_email = meta.get("reply_to_email", "")
    reply_to_domain = meta.get("reply_to_domain", "")
    return_path = meta.get("return_path", "")
    return_path_domain = meta.get("return_path_domain", "")
    message_id = meta.get("message_id", "")

    reply_to_mismatch = bool(
        reply_to_email and sender_email and reply_to_email.lower() != sender_email.lower()
    )
    return_path_mismatch = bool(
        return_path_domain and sender_domain and return_path_domain.lower() != sender_domain.lower()
    )

    message_id_format_valid = _validate_message_id_format(message_id)
    msg_id_domain = ""
    if "@" in message_id:
        msg_id_domain = message_id.split("@", 1)[1].strip("<> ").lower()
    message_id_mismatch = bool(
        msg_id_domain
        and sender_domain
        and not msg_id_domain.endswith(sender_domain)
        and sender_domain not in msg_id_domain
    )

    # Display-name spoofing detection
    display_name_spoofing = False
    display_lower = sender_display.lower()
    embedded_email_in_display = re.search(r"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}", display_lower)
    if embedded_email_in_display and embedded_email_in_display.group(0) != sender_email:
        display_name_spoofing = True
    elif sender_domain in _FREE_WEBMAIL_DOMAINS and any(
        kw in display_lower
        for kw in ("accounts", "finance", "billing", "ceo", "director", "hr ", "payroll", "support", "bank", "admin", "security")
    ):
        display_name_spoofing = True
    elif reply_to_mismatch and reply_to_domain in _FREE_WEBMAIL_DOMAINS and sender_domain not in _FREE_WEBMAIL_DOMAINS:
        display_name_spoofing = True

    received_hops = _parse_received_hops(raw_hdrs.get("received", []))
    sparse_or_missing_hops = len(received_hops) < 2
    received_audit = _audit_received_chain(received_hops)

    anomalies: list[str] = []

    def _add_anomaly(note: str) -> None:
        if note and note not in anomalies:
            anomalies.append(note)

    if auth["spf"] in {"FAIL", "SOFTFAIL"}:
        _add_anomaly(f"SPF check returned {auth['spf']} (unauthorized sending server).")
    if auth["dkim"] == "FAIL":
        _add_anomaly("DKIM cryptographic signature verification FAILED.")
    if auth["dmarc"] == "FAIL":
        _add_anomaly("DMARC domain alignment policy FAILED.")
    if auth_details.get("duplicate_auth_headers") and auth_details.get("warning"):
        _add_anomaly(auth_details["warning"])
    if reply_to_mismatch:
        _add_anomaly(f"Reply-To ({reply_to_email}) differs from From address ({sender_email}).")
    if return_path_mismatch:
        _add_anomaly(f"Return-Path domain ({return_path_domain}) mismatches From domain ({sender_domain}).")
    if display_name_spoofing:
        _add_anomaly(f"Display-name spoofing clue in '{sender_display} <{sender_email}>'.")
    if message_id_format_valid is False:
        _add_anomaly(f"Message-ID ('{message_id}') has an invalid RFC format.")
    if message_id_mismatch:
        _add_anomaly(f"Message-ID domain ({msg_id_domain}) differs from From domain ({sender_domain}).")
    if sparse_or_missing_hops:
        _add_anomaly("Fewer than 2 Received relay hops detected (possible forged or stripped headers).")
    if received_audit.get("timestamp_order_issue"):
        _add_anomaly(received_audit["time_order_note"])

    # Parse Date header offset for Time-Zone Lie Detector (finalized once origin geo/claimed region are known)
    email_offset_hours: float | None = None
    email_offset_str = "Unknown"
    date_str = meta.get("email_date", "")
    if date_str:
        try:
            dt = parsedate_to_datetime(date_str)
            if dt and dt.utcoffset() is not None:
                email_offset_hours = dt.utcoffset().total_seconds() / 3600.0
                email_offset_str = _format_offset(email_offset_hours)
        except Exception:
            pass

    return {
        "spf": auth["spf"],
        "dkim": auth["dkim"],
        "dmarc": auth["dmarc"],
        "auth_details": auth_details,
        "reply_to_mismatch": reply_to_mismatch,
        "return_path_mismatch": return_path_mismatch,
        "message_id_mismatch": message_id_mismatch,
        "message_id_format_valid": message_id_format_valid,
        "display_name_spoofing": display_name_spoofing,
        "sparse_or_missing_hops": sparse_or_missing_hops,
        "received_hops": received_hops,
        "received_audit": received_audit,
        "anomalies": anomalies,
        "email_offset_hours": email_offset_hours,
        "email_offset_str": email_offset_str,
        "timezone_check": {
            "email_offset": email_offset_str,
            "expected_offset": "UTC+05:30",
            "diff_hours": 0.0,
            "mismatch_flagged": False,
            "note": "No significant time-zone discrepancy detected.",
        },
    }


def evaluate_timezone_lie_detector(
    headers_res: dict[str, Any],
    origin_res: dict[str, Any],
    claimed_city_or_region: str | None = None,
) -> dict[str, Any]:
    """Compare Date header UTC offset against IP timezone or claimed location context."""
    email_offset_hours = headers_res.get("email_offset_hours")
    email_offset_str = headers_res.get("email_offset_str", "Unknown")

    if email_offset_hours is None:
        return {
            "email_offset": "Unknown",
            "expected_offset": "Unknown",
            "diff_hours": 0.0,
            "mismatch_flagged": False,
            "note": "Email Date header did not include a parseable UTC offset.",
        }

    # Expected context offset: prioritize claimed Indian/city context if present, else IP geo timezone, else IST default
    expected_hours: float | None = None
    expected_label = ""

    claimed_lower = (claimed_city_or_region or "").lower()
    if any(k in claimed_lower for k in ("india", "mumbai", "delhi", "bengaluru", "bangalore", "ahmedabad", "surat", "pune", "hyderabad", "chennai", "kolkata")):
        expected_hours = 5.5
        expected_label = f"UTC+05:30 ({claimed_city_or_region})"
    elif origin_res.get("timezone"):
        try:
            tz = ZoneInfo(origin_res["timezone"])
            off = datetime.now(tz).utcoffset()
            if off is not None:
                expected_hours = off.total_seconds() / 3600.0
                expected_label = f"{_format_offset(expected_hours)} ({origin_res.get('city') or origin_res['timezone']})"
        except Exception:
            expected_hours = None

    if expected_hours is None:
        expected_hours = 5.5
        expected_label = "UTC+05:30 (Recipient local context)"

    diff = abs(email_offset_hours - expected_hours)
    if diff >= 2.0:
        note = (
            f"Time-Zone Mismatch Clue — Email header shows {email_offset_str} while claimed location/recipient "
            f"context is {expected_label}. Treat as a clue only, NOT definitive proof (travel or VPNs can also cause mismatches)."
        )
        flagged = True
    else:
        note = f"Email header offset ({email_offset_str}) aligns reasonably with {expected_label}."
        flagged = False

    tz_result = {
        "email_offset": email_offset_str,
        "expected_offset": expected_label,
        "diff_hours": round(diff, 2),
        "mismatch_flagged": flagged,
        "note": note,
    }
    headers_res["timezone_check"] = tz_result
    return tz_result
