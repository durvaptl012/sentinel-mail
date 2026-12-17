"""Layer 3 Engine D: Deterministic + AI blended Fraud Score, Attribution Score, 5-class & 4-class tags, Takedown draft."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

_FREE_WEBMAIL = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me", "protonmail.com", "icloud.com"
}


def compute_scores_and_verdict(
    *,
    parsed: dict[str, Any],
    headers_res: dict[str, Any],
    origin_res: dict[str, Any],
    payload_res: dict[str, Any],
    ai_res: dict[str, Any],
) -> dict[str, Any]:
    meta = parsed["metadata"]
    dom_intel = origin_res.get("domain_intel", {})
    tz_check = headers_res.get("timezone_check", {})

    # --- 1. Deterministic Signal Breakdown ---
    det_points = 0
    breakdown: list[str] = []

    if headers_res.get("spf") in {"FAIL", "SOFTFAIL"}:
        det_points += 12
        breakdown.append(f"SPF {headers_res['spf']} (+12)")
    if headers_res.get("dkim") == "FAIL":
        det_points += 10
        breakdown.append("DKIM FAIL (+10)")
    if headers_res.get("dmarc") == "FAIL":
        det_points += 10
        breakdown.append("DMARC FAIL (+10)")
    if headers_res.get("reply_to_mismatch"):
        det_points += 15
        breakdown.append("Reply-To mismatch (+15)")
    if headers_res.get("display_name_spoofing"):
        det_points += 10
        breakdown.append("Display-name spoofing (+10)")

    if dom_intel.get("lookalike_match"):
        det_points += 20
        breakdown.append(f"Lookalike domain ({dom_intel['lookalike_match']}) (+20)")
    elif dom_intel.get("has_risky_tld"):
        det_points += 10
        breakdown.append("High-risk TLD (+10)")

    age_days = dom_intel.get("domain_age_days")
    if age_days is not None:
        if age_days < 14:
            det_points += 18
            breakdown.append(f"Newly registered domain ({age_days}d) (+18)")
        elif age_days < 90:
            det_points += 8
            breakdown.append(f"Young domain ({age_days}d) (+8)")

    if origin_res.get("is_vpn_or_hosting"):
        det_points += 8
        breakdown.append("VPN / Cloud VPS origin (+8)")

    if tz_check.get("mismatch_flagged"):
        det_points += 6
        breakdown.append("Time-Zone mismatch clue (+6)")

    urls = payload_res.get("urls", [])
    if any(u.get("is_shortened") or u.get("is_suspicious") for u in urls):
        det_points += 10
        breakdown.append("Suspicious / shortened URL (+10)")

    vt_url_hits = sum(1 for u in urls if u.get("virustotal", {}).get("positives", 0) > 0)
    vt_att_hits = sum(
        1 for a in payload_res.get("attachments", [])
        if a.get("virustotal", {}).get("positives", 0) > 0
    )
    if vt_url_hits or vt_att_hits:
        det_points += 25
        breakdown.append("VirusTotal positive detection (+25)")

    if any(a.get("is_risky_extension") for a in payload_res.get("attachments", [])):
        det_points += 18
        breakdown.append("Risky attachment extension (+18)")

    qr_codes = payload_res.get("qr_codes", [])
    if qr_codes:
        if any(q.get("is_suspicious") for q in qr_codes):
            det_points += 25
            breakdown.append("Suspicious QR payment/URL trap (+25)")
        else:
            det_points += 15
            breakdown.append("Embedded QR code (+15)")

    abuse_score = payload_res.get("abuseipdb", {}).get("abuse_confidence_score", 0)
    if abuse_score >= 50:
        det_points += 15
        breakdown.append(f"AbuseIPDB high score ({abuse_score}%) (+15)")

    # NLP/urgency points from X-Ray highlights
    highlights = ai_res.get("xray_highlights", [])
    nlp_points = min(25, len(highlights) * 8) if highlights else 0

    det_total = min(100, det_points + nlp_points)
    ai_score = int(ai_res.get("ai_risk_score", det_total))

    if ai_res.get("analysis_source") == "gemini_ai":
        fraud_score = min(100, max(0, round(0.45 * min(100, det_points) + 0.55 * ai_score)))
        # Never let strong deterministic evidence (e.g. QR trap + auth failure) be washed out
        if det_total >= 70 and fraud_score < 70:
            fraud_score = round(0.65 * det_total + 0.35 * ai_score)
    else:
        fraud_score = det_total

    # --- 2. Mandatory 5-Class Tag ---
    combined_text = f"{meta.get('subject', '')}\n{parsed.get('body_text', '')}".lower()
    has_payment_or_bec = (
        any(k in combined_text for k in ("pay", "invoice", "upi", "bank", "₹", "rs.", "rs ", "inr", "vendor", "transfer"))
        or any(q.get("kind") == "upi_payment" for q in qr_codes)
    )
    has_impersonation = bool(
        headers_res.get("reply_to_mismatch")
        or headers_res.get("display_name_spoofing")
        or dom_intel.get("lookalike_match")
    )

    if fraud_score <= 24:
        det_class = "Legitimate"
    elif fraud_score <= 54:
        det_class = "Suspicious"
    elif fraud_score <= 74:
        det_class = "Impersonated" if has_impersonation else "Phishing"
    else:
        det_class = "Fraud-related" if has_payment_or_bec else "Phishing"

    ai_class = ai_res.get("classification", det_class)
    severity_rank = {
        "Legitimate": 0,
        "Suspicious": 1,
        "Impersonated": 2,
        "Phishing": 3,
        "Fraud-related": 4,
    }
    # If AI disagrees sharply, prefer higher-severity evidence
    if abs(severity_rank.get(ai_class, 0) - severity_rank.get(det_class, 0)) >= 2:
        classification = det_class if severity_rank.get(det_class, 0) >= severity_rank.get(ai_class, 0) else ai_class
    elif ai_res.get("analysis_source") == "gemini_ai" and fraud_score >= 25:
        classification = ai_class if ai_class != "Legitimate" else det_class
    else:
        classification = det_class

    if fraud_score <= 24 and det_points < 20:
        classification = "Legitimate"

    # --- 3. Attribution Confidence Score (0-100%, clamped 5-98) ---
    attr = 75
    if headers_res.get("spf") == "PASS" and headers_res.get("dkim") == "PASS":
        attr += 10
    if age_days is not None and age_days > 365:
        attr += 10
    if origin_res.get("is_vpn_or_hosting"):
        attr -= 30
    if headers_res.get("sparse_or_missing_hops"):
        attr -= 15
    sender_domain = (meta.get("sender_domain") or "").lower()
    whois_reg = (dom_intel.get("whois_registrar") or "").lower()
    if sender_domain in _FREE_WEBMAIL or "unavailable" in whois_reg or "privacy" in whois_reg:
        attr -= 15
    attribution_score = max(5, min(98, attr))

    # --- 4. Mandatory 4-Class Source Category ---
    if origin_res.get("is_vpn_or_hosting") and (fraud_score >= 50 or has_impersonation):
        source_type = "Hidden/Anonymized Server"
    elif (
        dom_intel.get("lookalike_match")
        or (age_days is not None and age_days < 30)
        or headers_res.get("spf") == "FAIL"
        or headers_res.get("dmarc") == "FAIL"
    ):
        source_type = "Fake/Spoofed Website"
    elif (
        headers_res.get("spf") == "PASS"
        and headers_res.get("dkim") == "PASS"
        and (age_days is None or age_days >= 180)
        and fraud_score >= 40
    ):
        source_type = "Hacked/Compromised Account"
    else:
        source_type = "Direct Attacker"

    risk_level = "critical" if fraud_score >= 70 else ("warning" if fraud_score >= 40 else "safe")

    return {
        "fraud_score": fraud_score,
        "attribution_score": attribution_score,
        "classification": classification,
        "source_type": source_type,
        "risk_level": risk_level,
        "signal_breakdown": breakdown,
    }


def build_takedown_draft(case_row_or_result: dict[str, Any]) -> dict[str, Any]:
    """Generate a ready-to-copy abuse takedown email draft + mailto link (NEVER auto-sent)."""
    res = case_row_or_result
    meta = res.get("metadata", {})
    origin = res.get("origin", {})
    dom_intel = origin.get("domain_intel", {})
    custody = res.get("chain_of_custody", {})
    payloads = res.get("payloads", {})
    scores = res.get("scores", {})

    sender_domain = meta.get("sender_domain") or "unknown-domain"
    abuse_to = dom_intel.get("abuse_email") or f"abuse@{sender_domain}"
    verify_note = "Verify abuse email before sending — Sentinel Mail NEVER sends emails automatically."

    malicious_urls = [u.get("final_url") for u in payloads.get("urls", []) if u.get("final_url")]
    qr_payloads = [q.get("payload") for q in payloads.get("qr_codes", []) if q.get("payload")]

    subject = (
        f"[Abuse Report] Phishing / Fraud Infrastructure Notice — "
        f"{sender_domain} ({origin.get('origin_ip') or 'No IP'}) [{res.get('case_code')}]"
    )

    lines = [
        "Dear Abuse & Trust/Safety Team,",
        "",
        "We are reporting confirmed malicious / fraudulent email infrastructure observed in an active incident.",
        "",
        "--- INCIDENT SUMMARY ---",
        f"Case Reference: {res.get('case_code')}",
        f"Classification: {scores.get('classification')} (Risk Score: {scores.get('fraud_score')}/100)",
        f"Spoofed / Impersonated Target: {dom_intel.get('lookalike_match') or meta.get('sender_display') or 'N/A'}",
        f"From Header: {meta.get('sender_display')} <{meta.get('sender_email')}>",
        f"Reply-To Address: {meta.get('reply_to_email') or 'None'}",
        f"Sender Domain: {sender_domain} (Registrar: {dom_intel.get('whois_registrar') or 'Unknown'})",
        f"Originating IP: {origin.get('origin_ip') or 'Unknown'} ({origin.get('city')}, {origin.get('country')} | ISP: {origin.get('isp')})",
        f"Observed Timestamp (UTC): {custody.get('ingested_utc')}",
        f"Raw Email Evidence SHA-256: {custody.get('sha256')}",
        "",
        "--- EXTRACTED MALICIOUS INDICATORS ---",
    ]
    if malicious_urls:
        lines.append("Malicious / Suspicious URLs:")
        for u in malicious_urls[:10]:
            lines.append(f"  - {u}")
    if qr_payloads:
        lines.append("QR Code Payloads:")
        for q in qr_payloads[:5]:
            lines.append(f"  - {q}")
    if not malicious_urls and not qr_payloads:
        lines.append("  - Domain / Reply-To social engineering impersonation (no external links).")

    lines.extend(
        [
            "",
            "Please investigate and suspend the abusive domain/hosting account per your Acceptable Use Policy.",
            "",
            "Prepared using Sentinel Mail Forensic Intelligence (Human-Verified Submission).",
        ]
    )

    body = "\n".join(lines)
    mailto_url = f"mailto:{quote(abuse_to)}?subject={quote(subject)}&body={quote(body)}"

    return {
        "to": abuse_to,
        "subject": subject,
        "body": body,
        "mailto_url": mailto_url,
        "verify_note": verify_note,
    }
