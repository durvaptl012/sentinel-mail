"""Layer 4: Automatic case graph-linking & campaign clustering across SQLite cases."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

import database

_GENERIC_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "icloud.com", "proton.me", "protonmail.com", "aol.com",
}
_GENERIC_URL_DOMAINS = {
    "google.com", "linkedin.com", "facebook.com",
    "twitter.com", "x.com", "youtube.com", "microsoft.com",
    "c.gle", "goo.gl", "gstatic.com", "googleapis.com",
}


def _is_generic_url_domain(dom: str) -> bool:
    if not dom:
        return True
    d = dom.lower().strip().rstrip(".")
    return any(d == g or d.endswith(f".{g}") for g in _GENERIC_URL_DOMAINS)


def _extract_indicators(result_json: dict[str, Any]) -> dict[str, Any]:
    meta = result_json.get("metadata", {})
    origin = result_json.get("origin", {})
    payloads = result_json.get("payloads", {})

    url_domains: set[str] = set()
    for u in payloads.get("urls", []):
        dom = (u.get("domain") or "").lower().strip()
        if dom and not _is_generic_url_domain(dom) and dom != "upi-payment-uri":
            url_domains.add(dom)
    for q in payloads.get("qr_codes", []):
        dom = (q.get("domain") or "").lower().strip()
        if dom and not _is_generic_url_domain(dom):
            url_domains.add(dom)
        if q.get("kind") == "upi_payment":
            vpa = (q.get("upi_details", {}).get("payee_vpa") or "").lower().strip()
            if vpa:
                url_domains.add(vpa)

    sender_domain = (meta.get("sender_domain") or "").lower().strip()
    if sender_domain in _GENERIC_EMAIL_DOMAINS:
        sender_domain = ""

    reply_to = (meta.get("reply_to_email") or "").lower().strip()
    origin_ip = (origin.get("origin_ip") or "").strip()
    sender_display = (meta.get("sender_display") or "").lower().strip()

    return {
        "origin_ip": origin_ip,
        "sender_domain": sender_domain,
        "reply_to_email": reply_to,
        "url_domains": url_domains,
        "sender_display": sender_display,
    }


def correlate_and_link_case(new_case_row: dict[str, Any], new_result: dict[str, Any]) -> dict[str, Any]:
    """Compare new case against all prior cases, insert typed edges, and cluster into Campaigns."""
    new_id = new_case_row["id"]
    new_ind = _extract_indicators(new_result)
    new_fraud_score = int(new_case_row["fraud_score"])

    existing_cases = database.get_all_cases_raw()
    linked_items: list[dict[str, Any]] = []
    matched_campaign_ids: list[int] = []

    for other in existing_cases:
        if other["id"] == new_id:
            continue
        try:
            other_res = json.loads(other["full_result_json"])
        except Exception:
            continue

        other_ind = _extract_indicators(other_res)
        links_found: list[tuple[str, str]] = []

        if new_ind["origin_ip"] and new_ind["origin_ip"] == other_ind["origin_ip"]:
            links_found.append(("shared_ip", new_ind["origin_ip"]))

        if new_ind["reply_to_email"] and new_ind["reply_to_email"] == other_ind["reply_to_email"]:
            links_found.append(("shared_reply_to", new_ind["reply_to_email"]))

        if new_ind["sender_domain"] and new_ind["sender_domain"] == other_ind["sender_domain"]:
            links_found.append(("shared_domain", new_ind["sender_domain"]))

        shared_urls = new_ind["url_domains"].intersection(other_ind["url_domains"])
        for udom in sorted(shared_urls):
            links_found.append(("shared_url_domain", udom))

        if (
            new_ind["sender_display"]
            and new_ind["sender_display"] == other_ind["sender_display"]
            and new_fraud_score >= 45
            and int(other["fraud_score"]) >= 45
            and len(new_ind["sender_display"]) >= 4
        ):
            links_found.append(("shared_alias", new_case_row.get("sender_display") or new_ind["sender_display"]))

        if links_found:
            for l_type, l_val in links_found:
                database.insert_case_link(new_id, other["id"], l_type, l_val)
            linked_items.append(
                {
                    "case_code": other["case_code"],
                    "subject": other["subject"],
                    "fraud_score": other["fraud_score"],
                    "links": [{"link_type": t, "shared_value": v} for t, v in links_found],
                }
            )
            if other.get("campaign_id"):
                matched_campaign_ids.append(int(other["campaign_id"]))

    campaign_id: int | None = None
    campaign_name: str | None = None

    if matched_campaign_ids:
        campaign_id = matched_campaign_ids[0]
        camp = database.assign_case_campaign(new_case_row["case_code"], campaign_id)
        campaign_name = camp["name"] if camp else None
    elif linked_items and new_fraud_score >= 40:
        first_link = linked_items[0]["links"][0]
        indicator = first_link["shared_value"]
        camp_title = f"Linked Threat Wave — {indicator}"
        camp = database.create_or_get_campaign(
            camp_title,
            description=f"Auto-clustered campaign sharing indicator '{indicator}'.",
            primary_indicator=indicator,
        )
        campaign_id = camp["id"]
        campaign_name = camp["name"]
        database.assign_case_campaign(new_case_row["case_code"], campaign_id)
        for item in linked_items:
            database.assign_case_campaign(item["case_code"], campaign_id)

    return {
        "campaign_id": campaign_id,
        "campaign_name": campaign_name,
        "linked_cases": linked_items,
    }
