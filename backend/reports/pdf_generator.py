"""Forensic A4 PDF Report Generator using ReportLab (honors PII masking state)."""

from __future__ import annotations

import io
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def _p(text: Any, style: ParagraphStyle) -> Paragraph:
    safe = escape(str(text if text is not None else "N/A")).replace("\n", "<br/>")
    return Paragraph(safe, style)


def _table_style(header_bg: colors.Color = colors.HexColor("#111827")) -> TableStyle:
    return TableStyle(
        [
            ("BACKGROUND", (0, 0), (-1, 0), header_bg),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 9),
            ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F8FAFC")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#FFFFFF"), colors.HexColor("#F1F5F9")]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ]
    )


def generate_forensic_pdf(result: dict[str, Any], audit_logs: list[dict[str, Any]] | None = None) -> bytes:
    """Build an A4 forensic incident PDF bytes buffer from a (masked or unmasked) case result."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
        title=f"Sentinel Mail Forensic Report - {result.get('case_code')}",
    )

    base_styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "SMTitle",
        parent=base_styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=15,
        leading=19,
        textColor=colors.white,
    )
    subtitle_style = ParagraphStyle(
        "SMSub",
        parent=base_styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#93C5FD"),
    )
    h2_style = ParagraphStyle(
        "SMH2",
        parent=base_styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=11,
        leading=15,
        spaceBefore=10,
        spaceAfter=4,
        textColor=colors.HexColor("#0F172A"),
    )
    body_style = ParagraphStyle(
        "SMBody",
        parent=base_styles["Normal"],
        fontName="Helvetica",
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor("#1E293B"),
    )
    mono_style = ParagraphStyle(
        "SMMono",
        parent=base_styles["Normal"],
        fontName="Courier",
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#0F172A"),
    )
    notice_style = ParagraphStyle(
        "SMNotice",
        parent=base_styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor("#7F1D1D"),
    )

    custody = result.get("chain_of_custody", {})
    meta = result.get("metadata", {})
    scores = result.get("scores", {})
    headers = result.get("headers", {})
    origin = result.get("origin", {})
    dom_intel = origin.get("domain_intel", {})
    payloads = result.get("payloads", {})
    ai = result.get("ai_analysis", {})
    campaign = result.get("campaign", {})

    story: list[Any] = []

    # 1. Obsidian Header Banner
    banner_data = [
        [
            _p("SENTINEL MAIL — FORENSIC EMAIL INCIDENT REPORT", title_style),
            _p(f"Case: {result.get('case_code')}\nVerdict: {scores.get('classification')}", subtitle_style),
        ],
        [
            _p(
                f"Generated (UTC): {custody.get('ingested_utc')} | IST: {custody.get('ingested_ist')} | "
                f"PII Masking: {'ENABLED' if result.get('pii_masked') else 'DISABLED'}",
                subtitle_style,
            ),
            _p(f"Fraud Risk: {scores.get('fraud_score')}/100", subtitle_style),
        ],
    ]
    banner_table = Table(banner_data, colWidths=[125 * mm, 53 * mm])
    banner_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#090D16")),
                ("LINEBELOW", (0, 1), (-1, 1), 2.5, colors.HexColor("#3B82F6")),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(banner_table)
    story.append(Spacer(1, 6))

    # 2. Explicit Legal & Custody Notice Box
    notice_tbl = Table(
        [
            [
                _p(
                    "LEGAL & CUSTODY NOTICE: Prepared for human review — Sentinel Mail does NOT automatically "
                    "transmit reports to law enforcement or police. An authorized human investigator must decide "
                    "whether to submit this evidence to IT security, legal counsel, or cyber crime authorities.",
                    notice_style,
                )
            ]
        ],
        colWidths=[178 * mm],
    )
    notice_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#FEF2F2")),
                ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#EF4444")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(notice_tbl)

    # 3. Executive Summary Table
    story.append(Paragraph("1. Executive Threat Assessment", h2_style))
    exec_rows = [
        [_p("Metric", body_style), _p("Forensic Finding", body_style)],
        [_p("Fraud Risk Score", body_style), _p(f"{scores.get('fraud_score')} / 100 ({scores.get('risk_level', '').upper()})", body_style)],
        [_p("Attribution Confidence", body_style), _p(f"{scores.get('attribution_score')}%", body_style)],
        [_p("Threat Classification (5-Class)", body_style), _p(scores.get("classification"), body_style)],
        [_p("Attack Source Type (4-Class)", body_style), _p(scores.get("source_type"), body_style)],
        [_p("Languages Detected", body_style), _p(", ".join(ai.get("detected_languages", [])), body_style)],
        [_p("Regional / AI Summary", body_style), _p(ai.get("translation_summary") or "N/A", body_style)],
        [_p("Tactics Detected", body_style), _p(", ".join(ai.get("tactics_detected", [])), body_style)],
    ]
    exec_tbl = Table(exec_rows, colWidths=[56 * mm, 122 * mm])
    exec_tbl.setStyle(_table_style())
    story.append(exec_tbl)

    # 4. Email Metadata & Masked Content Excerpt + X-Ray Tactics
    story.append(Paragraph("2. Email Metadata, Content Excerpt & X-Ray Tactics", h2_style))
    excerpt = (result.get("body_text") or "")[:900]
    meta_rows = [
        [_p("Field", body_style), _p("Value", body_style)],
        [_p("Subject", body_style), _p(meta.get("subject"), body_style)],
        [_p("From Header", body_style), _p(f"{meta.get('sender_display')} <{meta.get('sender_email')}>", body_style)],
        [_p("Reply-To", body_style), _p(meta.get("reply_to_email") or "None", body_style)],
        [_p("Recipient", body_style), _p(meta.get("recipient_email_display") or meta.get("recipient_email") or "N/A", body_style)],
        [_p("Return-Path", body_style), _p(meta.get("return_path") or "None", body_style)],
        [_p("Message-ID", body_style), _p(meta.get("message_id") or "None", mono_style)],
        [_p("Body Excerpt (PII-Respected)", body_style), _p(excerpt, body_style)],
    ]
    meta_tbl = Table(meta_rows, colWidths=[56 * mm, 122 * mm])
    meta_tbl.setStyle(_table_style())
    story.append(meta_tbl)

    highlights = ai.get("xray_highlights", [])
    if highlights:
        story.append(Spacer(1, 5))
        hl_rows = [[_p("Highlighted Phrase", body_style), _p("Tactic", body_style), _p("Severity", body_style)]]
        for h in highlights[:8]:
            hl_rows.append([_p(h.get("phrase"), body_style), _p(h.get("tactic"), body_style), _p(h.get("severity", "").upper(), body_style)])
        hl_tbl = Table(hl_rows, colWidths=[80 * mm, 68 * mm, 30 * mm])
        hl_tbl.setStyle(_table_style(colors.HexColor("#1E293B")))
        story.append(hl_tbl)

    # 5. Header & Protocol Analysis
    story.append(Paragraph("3. Header, Authentication & Time-Zone Forensics", h2_style))
    tz = headers.get("timezone_check", {})
    hdr_rows = [
        [_p("Check", body_style), _p("Result / Detail", body_style)],
        [_p("SPF / DKIM / DMARC", body_style), _p(f"SPF: {headers.get('spf')}  |  DKIM: {headers.get('dkim')}  |  DMARC: {headers.get('dmarc')}", mono_style)],
        [_p("Reply-To Mismatch", body_style), _p("YES — Mismatch Detected" if headers.get("reply_to_mismatch") else "No", body_style)],
        [_p("Display-Name Spoofing", body_style), _p("YES — Suspicious Alias" if headers.get("display_name_spoofing") else "No", body_style)],
        [_p("Time-Zone Check", body_style), _p(tz.get("note") or "N/A", body_style)],
    ]
    hdr_tbl = Table(hdr_rows, colWidths=[56 * mm, 122 * mm])
    hdr_tbl.setStyle(_table_style())
    story.append(hdr_tbl)

    # 6. Origin, Geolocation & WHOIS
    story.append(Paragraph("4. Origin Traceability, Geolocation & Domain WHOIS", h2_style))
    hops_summary = "\n".join(
        f"Hop {h.get('hop')}: {h.get('from_host')} [{h.get('ip') or 'no-ip'}] -> {h.get('by_host')}"
        for h in headers.get("received_hops", [])[:6]
    ) or "No Received hops parsed."
    orig_rows = [
        [_p("Attribute", body_style), _p("Value", body_style)],
        [_p("Earliest Origin IP", body_style), _p(f"{origin.get('origin_ip') or 'Unknown'} {'(Demo RFC 5737)' if origin.get('demo_simulated') else ''}", mono_style)],
        [_p("Geo Location", body_style), _p(f"{origin.get('city')}, {origin.get('region')}, {origin.get('country')}", body_style)],
        [_p("ISP / VPN / VPS Flag", body_style), _p(f"{origin.get('isp')} | VPN/Cloud Hosting: {'YES' if origin.get('is_vpn_or_hosting') else 'No'}", body_style)],
        [_p("WHOIS Registrar & Age", body_style), _p(f"{dom_intel.get('whois_registrar')} | Age: {dom_intel.get('domain_age_days')} day(s) (Created: {dom_intel.get('creation_date') or 'Unknown'})", body_style)],
        [_p("Lookalike & Abuse Contact", body_style), _p(f"Lookalike: {dom_intel.get('lookalike_match') or 'None'} | Abuse Email: {dom_intel.get('abuse_email') or 'N/A'}", body_style)],
        [_p("Received Relay Hops", body_style), _p(hops_summary, mono_style)],
    ]
    orig_tbl = Table(orig_rows, colWidths=[56 * mm, 122 * mm])
    orig_tbl.setStyle(_table_style())
    story.append(orig_tbl)

    # 7. Links, Attachments & QR Code Forensics
    story.append(Paragraph("5. Links, Attachments & QR Code Forensics", h2_style))
    url_lines = "\n".join(
        f"- {u.get('final_url')} (Flags: {', '.join(u.get('flags', [])) or 'None'}; VT positives: {u.get('virustotal', {}).get('positives', 0)})"
        for u in payloads.get("urls", [])[:10]
    ) or "No URLs extracted."
    qr_lines = "\n".join(
        f"- [{q.get('filename')}] {q.get('kind')}: {q.get('payload')} ({', '.join(q.get('flags', []))})"
        for q in payloads.get("qr_codes", [])
    ) or "No QR codes decoded."
    att_lines = "\n".join(
        f"- {a.get('filename')} ({a.get('content_type')}, {a.get('size_bytes')} bytes) SHA-256: {a.get('sha256')}"
        for a in payloads.get("attachments", [])
    ) or "No attachments."
    abuse_info = payloads.get("abuseipdb", {})
    pay_rows = [
        [_p("Artifact Type", body_style), _p("Forensic Findings", body_style)],
        [_p("Extracted / Unwrapped URLs", body_style), _p(url_lines, mono_style)],
        [_p("Decoded QR Payloads", body_style), _p(qr_lines, mono_style)],
        [_p("Attachments & Hashes", body_style), _p(att_lines, mono_style)],
        [_p("AbuseIPDB Reputation", body_style), _p(f"Status: {abuse_info.get('status')} | Confidence: {abuse_info.get('abuse_confidence_score', 0)}% ({abuse_info.get('total_reports', 0)} reports)", body_style)],
    ]
    pay_tbl = Table(pay_rows, colWidths=[56 * mm, 122 * mm])
    pay_tbl.setStyle(_table_style())
    story.append(pay_tbl)

    # 8. Campaign Correlation
    story.append(Paragraph("6. Campaign Correlation & Chain-of-Custody", h2_style))
    linked_str = ", ".join(
        f"{lc.get('case_code')} ({', '.join(l.get('link_type') for l in lc.get('links', []))})"
        for lc in campaign.get("linked_cases", [])
    ) or "No linked prior cases."
    audit_lines = "\n".join(
        f"{a.get('created_at')} | {a.get('event_type')} | {a.get('summary')}"
        for a in (audit_logs or [])[:6]
    ) or "Initial ingestion logged."

    cust_rows = [
        [_p("Record", body_style), _p("Value", body_style)],
        [_p("Assigned Campaign", body_style), _p(campaign.get("campaign_name") or "Standalone Case", body_style)],
        [_p("Linked Cases", body_style), _p(linked_str, body_style)],
        [_p("Evidence SHA-256 Seal", body_style), _p(custody.get("sha256"), mono_style)],
        [_p("Ingestion & Retention", body_style), _p(f"Ingested: {custody.get('ingested_utc')} | Auto-Delete: {custody.get('expires_at')}", body_style)],
        [_p("Audit Trail", body_style), _p(audit_lines, mono_style)],
    ]
    cust_tbl = Table(cust_rows, colWidths=[56 * mm, 122 * mm])
    cust_tbl.setStyle(_table_style())
    story.append(cust_tbl)

    doc.build(story)
    return buf.getvalue()
