"""Shared analysis pipeline (Layers 2-4) used by BOTH .eml/raw uploads and live IMAP polling."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

import database
from analyzer.ai_engine import run_ai_analysis
from analyzer.campaign import correlate_and_link_case
from analyzer.headers import analyze_headers, evaluate_timezone_lie_detector
from analyzer.origin import analyze_origin
from analyzer.parser import parse_raw_email
from analyzer.payload import analyze_payloads
from analyzer.scoring import compute_scores_and_verdict
from security import apply_pii_mask_to_result, compute_sha256_bytes, utc_and_ist_timestamps

logger = logging.getLogger("sentinel_mail.pipeline")


def run_analysis_pipeline(
    raw_bytes: bytes,
    *,
    source_mode: str,
    mask_pii: bool | None = None,
    retention_days: int | None = None,
) -> dict[str, Any]:
    """Run the complete 5-layer forensic pipeline on raw RFC 5322 email bytes."""
    app_cfg = database.get_app_settings()
    effective_mask = app_cfg["mask_pii_default"] if mask_pii is None else bool(mask_pii)
    effective_retention = retention_days or app_cfg["retention_days"]

    # Layer 2 — Chain-of-Custody & Safe Parsing
    now_utc = datetime.now(timezone.utc)
    expires_utc = now_utc + timedelta(days=effective_retention)
    ts = utc_and_ist_timestamps(now_utc)
    expires_iso = expires_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    sha256_hash = compute_sha256_bytes(raw_bytes)

    parsed = parse_raw_email(raw_bytes)
    meta = parsed["metadata"]

    # Layer 3 Engine B — Headers & Origin
    headers_res = analyze_headers(parsed)
    origin_res = analyze_origin(parsed, headers_res)

    # Layer 3 Engine C — Payloads (URL unwrapper, QR scanner, VT, AbuseIPDB)
    payload_res = analyze_payloads(
        parsed.get("urls", []),
        parsed.get("attachments", []),
        origin_ip=origin_res.get("origin_ip", ""),
        is_demo_email=bool(origin_res.get("demo_simulated")),
    )

    # Layer 3 Engine A — AI / Hinglish / X-Ray Engine (with heuristic fallback)
    ai_res = run_ai_analysis(
        subject=meta["subject"],
        body_text=parsed["body_text"],
        sender_display=meta["sender_display"],
        sender_email=meta["sender_email"],
        reply_to_email=meta["reply_to_email"],
        headers_res=headers_res,
        origin_res=origin_res,
        payload_res=payload_res,
    )

    # Finalize Time-Zone Lie Detector using IP geo + AI claimed city/region
    evaluate_timezone_lie_detector(
        headers_res,
        origin_res,
        claimed_city_or_region=ai_res.get("claimed_sender_city_or_region"),
    )

    # Layer 3 Engine D — Blended Scores & Classifications
    scores_res = compute_scores_and_verdict(
        parsed=parsed,
        headers_res=headers_res,
        origin_res=origin_res,
        payload_res=payload_res,
        ai_res=ai_res,
    )

    existing_case = database.get_case_by_content_hash(sha256_hash)
    deduplicated = existing_case is not None
    case_code = existing_case["case_code"] if existing_case else database.generate_next_case_code()

    full_result: dict[str, Any] = {
        "case_code": case_code,
        "source_mode": source_mode,
        "is_demo": False,
        "deduplicated": deduplicated,
        "pii_masked": effective_mask,
        "analysis_source": ai_res.get("analysis_source", "heuristic_fallback"),
        "chain_of_custody": {
            "sha256": sha256_hash,
            "ingested_utc": ts["utc_iso"],
            "ingested_ist": ts["ist_iso"],
            "expires_at": expires_iso,
            "retention_days": effective_retention,
            "legal_notice": "Prepared for human review — Sentinel Mail does NOT automatically transmit reports to law enforcement.",
        },
        "metadata": {
            "subject": meta["subject"],
            "sender_display": meta["sender_display"],
            "sender_email": meta["sender_email"],
            "sender_domain": meta["sender_domain"],
            "reply_to_email": meta["reply_to_email"],
            "return_path": meta["return_path"],
            "recipient_email": meta["recipient_email"],
            "recipient_email_display": meta["recipient_email"],
            "email_date": meta["email_date"],
            "message_id": meta["message_id"],
        },
        "body_text": parsed["body_text"],
        "body_preview": parsed["body_text"][:320],
        "scores": {
            "fraud_score": scores_res["fraud_score"],
            "attribution_score": scores_res["attribution_score"],
            "classification": scores_res["classification"],
            "source_type": scores_res["source_type"],
            "risk_level": scores_res["risk_level"],
            "signal_breakdown": scores_res["signal_breakdown"],
        },
        "simple_view": {
            "verdict_title": ai_res["simple_verdict_title"],
            "summary": ai_res.get("translation_summary") or "",
            "reasons": ai_res["simple_reasons"],
            "next_steps": ai_res["simple_next_steps"],
        },
        "headers": {
            "spf": headers_res["spf"],
            "dkim": headers_res["dkim"],
            "dmarc": headers_res["dmarc"],
            "auth_details": headers_res.get("auth_details"),
            "reply_to_mismatch": headers_res["reply_to_mismatch"],
            "return_path_mismatch": headers_res["return_path_mismatch"],
            "display_name_spoofing": headers_res["display_name_spoofing"],
            "message_id_mismatch": headers_res["message_id_mismatch"],
            "message_id_format_valid": headers_res.get("message_id_format_valid"),
            "sparse_or_missing_hops": headers_res["sparse_or_missing_hops"],
            "received_hops": headers_res["received_hops"],
            "received_audit": headers_res.get("received_audit"),
            "anomalies": headers_res["anomalies"],
            "timezone_check": headers_res["timezone_check"],
        },
        "origin": origin_res,
        "payloads": payload_res,
        "ai_analysis": {
            "ai_risk_score": ai_res["ai_risk_score"],
            "classification": ai_res["classification"],
            "detected_languages": ai_res["detected_languages"],
            "translation_summary": ai_res["translation_summary"],
            "tactics_detected": ai_res["tactics_detected"],
            "claimed_sender_city_or_region": ai_res.get("claimed_sender_city_or_region"),
            "xray_highlights": ai_res["xray_highlights"],
        },
        "campaign": {
            "campaign_id": None,
            "campaign_name": None,
            "linked_cases": [],
        },
    }

    # Layer 4 — Persist Case (or refresh in place if exact content_hash exists) & Correlate Campaigns
    if existing_case:
        database.delete_case_links_for_case(existing_case["id"])
        persisted = database.update_case_in_place(
            existing_case["id"],
            source_mode=source_mode,
            subject=meta["subject"],
            sender_display=meta["sender_display"],
            sender_email=meta["sender_email"],
            sender_domain=meta["sender_domain"],
            reply_to_email=meta["reply_to_email"],
            recipient_email=meta["recipient_email"],
            email_date=meta["email_date"],
            ingested_at=ts["utc_iso"],
            expires_at=expires_iso,
            sha256_hash=sha256_hash,
            fraud_score=scores_res["fraud_score"],
            attribution_score=scores_res["attribution_score"],
            classification=scores_res["classification"],
            source_type=scores_res["source_type"],
            origin_ip=origin_res.get("origin_ip", ""),
            origin_country=origin_res.get("country", "Unknown"),
            origin_city=origin_res.get("city", "Unknown"),
            is_vpn_or_hosting=bool(origin_res.get("is_vpn_or_hosting")),
            analysis_source=ai_res.get("analysis_source", "heuristic_fallback"),
            full_result=full_result,
            content_hash=sha256_hash,
        )
    else:
        persisted = database.insert_case(
            case_code=case_code,
            source_mode=source_mode,
            subject=meta["subject"],
            sender_display=meta["sender_display"],
            sender_email=meta["sender_email"],
            sender_domain=meta["sender_domain"],
            reply_to_email=meta["reply_to_email"],
            recipient_email=meta["recipient_email"],
            email_date=meta["email_date"],
            ingested_at=ts["utc_iso"],
            expires_at=expires_iso,
            sha256_hash=sha256_hash,
            fraud_score=scores_res["fraud_score"],
            attribution_score=scores_res["attribution_score"],
            classification=scores_res["classification"],
            source_type=scores_res["source_type"],
            origin_ip=origin_res.get("origin_ip", ""),
            origin_country=origin_res.get("country", "Unknown"),
            origin_city=origin_res.get("city", "Unknown"),
            is_vpn_or_hosting=bool(origin_res.get("is_vpn_or_hosting")),
            campaign_id=None,
            analysis_source=ai_res.get("analysis_source", "heuristic_fallback"),
            full_result=full_result,
            is_demo=False,
            content_hash=sha256_hash,
        )

    campaign_info = correlate_and_link_case(persisted, full_result)
    full_result["campaign"] = campaign_info
    database.update_case_full_result(case_code, full_result)

    event_name = "EMAIL_SCANNED_IMAP" if source_mode == "live_imap" else "EMAIL_SCANNED_EML"
    action_verb = "Refreshed duplicate" if deduplicated else "Scanned"
    database.log_audit(
        event_name,
        f"{action_verb} '{meta['subject'][:60]}' via {source_mode} -> {scores_res['classification']} ({scores_res['fraud_score']}/100).",
        case_code=case_code,
    )

    return apply_pii_mask_to_result(full_result, effective_mask)
