"""Sentinel Mail FastAPI application entrypoint and REST API routes."""

from __future__ import annotations

import asyncio
import json
import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, File, HTTPException, Query, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

import database
from analyzer.pipeline import run_analysis_pipeline
from analyzer.payload import run_urlscan
from analyzer.scoring import build_takedown_draft
from config import settings
from imap_watcher import imap_watcher, resolve_imap_server, test_imap_login_sync
from reports.pdf_generator import generate_forensic_pdf
from security import apply_pii_mask_to_result, encrypt_secret

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("sentinel_mail.api")

_RETENTION_TASK: asyncio.Task[None] | None = None


async def _retention_cleanup_loop() -> None:
    while True:
        try:
            await asyncio.sleep(3600)
            await asyncio.to_thread(database.purge_expired_cases)
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.warning("Hourly retention cleanup error: %s", exc)


@asynccontextmanager
async def lifespan(_: FastAPI):
    global _RETENTION_TASK
    database.init_db()
    database.purge_expired_cases()
    imap_watcher.start()
    _RETENTION_TASK = asyncio.create_task(_retention_cleanup_loop(), name="retention_cleanup_loop")
    yield
    await imap_watcher.stop()
    if _RETENTION_TASK and not _RETENTION_TASK.done():
        _RETENTION_TASK.cancel()
        try:
            await _RETENTION_TASK
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title="Sentinel Mail API",
    description="AI-Powered Email Threat Detection & Forensic Intelligence Platform",
    version=settings.APP_VERSION,
    lifespan=lifespan,
)

cors_kwargs: dict[str, Any] = {
    "allow_origins": settings.ALLOWED_ORIGINS,
    "allow_credentials": True,
    "allow_methods": ["*"],
    "allow_headers": ["*"],
}
if settings.ALLOWED_ORIGIN_REGEX:
    cors_kwargs["allow_origin_regex"] = settings.ALLOWED_ORIGIN_REGEX
app.add_middleware(CORSMiddleware, **cors_kwargs)


# --- Request Models ---

class ConnectInboxRequest(BaseModel):
    provider: str = "gmail"
    imap_host: str | None = None
    imap_port: int | None = 993
    email_address: str
    app_password: str
    scan_interval_seconds: int = Field(default=10, ge=5, le=3600)
    retention_days: int = Field(default=30, ge=1, le=365)
    mask_pii_default: bool = True


class RawScanRequest(BaseModel):
    raw_email: str
    mask_pii: bool | None = None


class UrlscanRequest(BaseModel):
    url: str
    case_code: str | None = None


class AssignCampaignRequest(BaseModel):
    campaign_id: int | None = None
    new_campaign_name: str | None = None
    description: str | None = None


class UpdateSettingsRequest(BaseModel):
    scan_interval_seconds: int | None = Field(default=None, ge=5, le=3600)
    retention_days: int | None = Field(default=None, ge=1, le=365)
    mask_pii_default: bool | None = None


class AuditEventRequest(BaseModel):
    event_type: str
    case_code: str | None = None
    summary: str


# --- Health & Inbox Status ---

@app.get("/health")
def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "ai_configured": settings.ai_configured,
        "virustotal_configured": settings.virustotal_configured,
        "urlscan_configured": settings.urlscan_configured,
        "abuseipdb_configured": settings.abuseipdb_configured,
        "imap_polling_enabled": settings.ENABLE_IMAP_POLLING,
        "version": settings.APP_VERSION,
    }


@app.get("/api/inbox/status")
def inbox_status() -> dict[str, Any]:
    inbox = database.get_active_inbox()
    app_cfg = database.get_app_settings()
    if not inbox:
        return {
            "has_saved_inbox": False,
            "email_address": None,
            "provider": None,
            "status": None,
            "last_checked_at": None,
            "last_error": None,
            "scan_interval_seconds": app_cfg["scan_interval_seconds"],
            "retention_days": app_cfg["retention_days"],
            "mask_pii_default": app_cfg["mask_pii_default"],
        }
    return {
        "has_saved_inbox": True,
        "email_address": inbox["email_address"],
        "provider": inbox["provider"],
        "status": inbox["status"],
        "last_checked_at": inbox["last_checked_at"],
        "last_error": inbox["last_error"],
        "scan_interval_seconds": inbox["scan_interval_seconds"],
        "retention_days": inbox["retention_days"],
        "mask_pii_default": bool(inbox["mask_pii_default"]),
    }


@app.post("/api/inbox/connect")
async def connect_inbox(payload: ConnectInboxRequest) -> dict[str, Any]:
    email_addr = payload.email_address.strip()
    if "@" not in email_addr:
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")

    # Google & others display 16-digit App Passwords with spaces; strip whitespace safely
    cleaned_password = "".join(payload.app_password.split())
    if len(cleaned_password) < 6:
        raise HTTPException(status_code=400, detail="Please enter your App Password.")

    try:
        host, port = resolve_imap_server(payload.provider, payload.imap_host, payload.imap_port)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    try:
        highest_uid = await asyncio.to_thread(
            test_imap_login_sync, payload.provider, host, port, email_addr, cleaned_password
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    encrypted_pw = encrypt_secret(cleaned_password)
    # Start watching from highest_uid - 3 (or 0 if small inbox) so recent emails can appear immediately, or just newest
    start_uid = max(0, highest_uid - 2)
    database.save_active_inbox(
        provider=payload.provider,
        imap_host=host,
        imap_port=port,
        email_address=email_addr,
        encrypted_app_password=encrypted_pw,
        scan_interval_seconds=payload.scan_interval_seconds,
        retention_days=payload.retention_days,
        mask_pii_default=payload.mask_pii_default,
        last_seen_uid=start_uid,
    )
    database.log_audit("INBOX_CONNECTED", f"Connected live IMAP monitoring for {email_addr} ({payload.provider}).")
    imap_watcher.start()
    imap_watcher.trigger_wake()
    return inbox_status()


@app.post("/api/inbox/poll-now")
async def poll_inbox_now() -> dict[str, Any]:
    res = await imap_watcher.poll_now()
    return {"poll_result": res, "inbox": inbox_status()}


@app.delete("/api/inbox/disconnect")
def disconnect_inbox() -> dict[str, Any]:
    removed_email = database.disconnect_active_inbox()
    if removed_email:
        database.log_audit("INBOX_DISCONNECTED", f"Disconnected live inbox {removed_email} and deleted encrypted credentials.")
    return {"disconnected": bool(removed_email), "inbox": inbox_status()}


# --- Scanning Endpoints ---

@app.post("/api/scan/eml")
async def scan_eml_file(
    file: UploadFile = File(...),
    mask_pii: bool | None = Query(default=None),
) -> dict[str, Any]:
    raw_bytes = await file.read(settings.MAX_UPLOAD_BYTES + 1)
    if len(raw_bytes) > settings.MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds 25 MB size limit.")
    if not raw_bytes.strip():
        raise HTTPException(status_code=400, detail="Uploaded email file is empty.")

    result = await asyncio.to_thread(
        run_analysis_pipeline,
        raw_bytes,
        source_mode="eml_upload",
        mask_pii=mask_pii,
    )
    return result


@app.post("/api/scan/raw")
async def scan_raw_email(payload: RawScanRequest) -> dict[str, Any]:
    raw_text = payload.raw_email or ""
    if not raw_text.strip():
        raise HTTPException(status_code=400, detail="Raw email content cannot be empty.")
    raw_bytes = raw_text.encode("utf-8", errors="replace")
    if len(raw_bytes) > settings.MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Email content exceeds 25 MB limit.")

    result = await asyncio.to_thread(
        run_analysis_pipeline,
        raw_bytes,
        source_mode="raw_paste",
        mask_pii=payload.mask_pii,
    )
    return result


_SAMPLE_MAP = {
    "safe": "01_safe_college_notice.eml",
    "hinglish": "02_hinglish_bec_scam.eml",
    "qr": "03_qr_phishing_trap.eml",
}


@app.post("/api/scan/sample/{sample_key}")
async def scan_sample_email(
    sample_key: str,
    mask_pii: bool | None = Query(default=None),
) -> dict[str, Any]:
    filename = _SAMPLE_MAP.get(sample_key.lower().strip())
    if not filename:
        raise HTTPException(status_code=404, detail="Unknown sample key. Use safe, hinglish, or qr.")
    sample_path = settings.SAMPLE_EMAILS_DIR / filename
    if not sample_path.exists():
        raise HTTPException(status_code=404, detail=f"Sample file {filename} not found.")
    raw_bytes = sample_path.read_bytes()
    return await asyncio.to_thread(
        run_analysis_pipeline,
        raw_bytes,
        source_mode="eml_upload",
        mask_pii=mask_pii,
    )


@app.post("/api/scan/urlscan")
async def scan_url_preview(payload: UrlscanRequest) -> dict[str, Any]:
    url = (payload.url or "").strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL is required.")
    res = await asyncio.to_thread(run_urlscan, url)
    return res


# --- Case Management ---

@app.get("/api/cases")
def list_cases(
    search: str | None = Query(default=None),
    classification: str | None = Query(default=None),
    source_mode: str | None = Query(default=None),
    campaign_id: int | None = Query(default=None),
    min_score: int | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, Any]:
    items = database.list_cases(
        search=search,
        classification=classification,
        source_mode=source_mode,
        campaign_id=campaign_id,
        min_score=min_score,
        limit=limit,
    )
    return {"cases": items, "total": len(items)}


@app.get("/api/cases/{case_code}")
def get_case_detail(
    case_code: str,
    mask_pii: bool | None = Query(default=None),
) -> dict[str, Any]:
    row = database.get_case_by_code(case_code)
    if not row:
        raise HTTPException(status_code=404, detail=f"Case {case_code} not found.")

    app_cfg = database.get_app_settings()
    effective_mask = app_cfg["mask_pii_default"] if mask_pii is None else bool(mask_pii)

    full_res = json.loads(row["full_result_json"])
    if row.get("campaign_id") is not None:
        full_res.setdefault("campaign", {})
        full_res["campaign"]["campaign_id"] = row["campaign_id"]
        full_res["campaign"]["campaign_name"] = row.get("campaign_name")

    return apply_pii_mask_to_result(full_res, effective_mask)


@app.delete("/api/cases/{case_code}")
def delete_case(case_code: str) -> dict[str, Any]:
    ok = database.delete_case_by_code(case_code)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Case {case_code} not found.")
    database.log_audit("CASE_DELETED", f"Deleted case {case_code}.", case_code=case_code)
    return {"deleted": True, "case_code": case_code}


@app.get("/api/cases/{case_code}/report.pdf")
def download_case_pdf(
    case_code: str,
    mask_pii: bool | None = Query(default=None),
) -> Response:
    row = database.get_case_by_code(case_code)
    if not row:
        raise HTTPException(status_code=404, detail=f"Case {case_code} not found.")

    app_cfg = database.get_app_settings()
    effective_mask = app_cfg["mask_pii_default"] if mask_pii is None else bool(mask_pii)
    full_res = json.loads(row["full_result_json"])
    if row.get("campaign_id") is not None:
        full_res.setdefault("campaign", {})
        full_res["campaign"]["campaign_id"] = row["campaign_id"]
        full_res["campaign"]["campaign_name"] = row.get("campaign_name")

    masked_res = apply_pii_mask_to_result(full_res, effective_mask)
    database.log_audit(
        "PDF_DOWNLOADED",
        f"Exported forensic PDF for {case_code} (PII Masking={'ON' if effective_mask else 'OFF'}).",
        case_code=case_code,
    )
    case_audits = database.get_audit_logs(limit=10, case_code=case_code)
    pdf_bytes = generate_forensic_pdf(masked_res, audit_logs=case_audits)

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{case_code}_forensic_report.pdf"'},
    )


@app.post("/api/cases/{case_code}/takedown")
def generate_takedown(case_code: str) -> dict[str, Any]:
    row = database.get_case_by_code(case_code)
    if not row:
        raise HTTPException(status_code=404, detail=f"Case {case_code} not found.")
    full_res = json.loads(row["full_result_json"])
    draft = build_takedown_draft(full_res)
    database.log_audit(
        "TAKEDOWN_DRAFTED",
        f"Prepared abuse takedown email draft for {case_code} addressed to {draft['to']}.",
        case_code=case_code,
    )
    return draft


@app.post("/api/cases/{case_code}/assign-campaign")
def assign_campaign(case_code: str, payload: AssignCampaignRequest) -> dict[str, Any]:
    row = database.get_case_by_code(case_code)
    if not row:
        raise HTTPException(status_code=404, detail=f"Case {case_code} not found.")

    if payload.new_campaign_name and payload.new_campaign_name.strip():
        camp = database.create_or_get_campaign(
            payload.new_campaign_name.strip(),
            description=(payload.description or "").strip(),
            primary_indicator=row.get("reply_to_email") or row.get("sender_domain") or row.get("origin_ip") or "",
        )
        target_id = camp["id"]
    elif payload.campaign_id is not None:
        target_id = payload.campaign_id
    else:
        raise HTTPException(status_code=400, detail="Provide either campaign_id or new_campaign_name.")

    camp = database.assign_case_campaign(case_code, target_id)
    if not camp:
        raise HTTPException(status_code=404, detail="Campaign not found.")

    full_res = json.loads(row["full_result_json"])
    full_res.setdefault("campaign", {})
    full_res["campaign"]["campaign_id"] = camp["id"]
    full_res["campaign"]["campaign_name"] = camp["name"]
    database.update_case_full_result(case_code, full_res)

    database.log_audit("CAMPAIGN_ASSIGNED", f"Assigned {case_code} to campaign '{camp['name']}'.", case_code=case_code)
    return {"case_code": case_code, "campaign": camp}


# --- Campaigns, Graph & Threat Intelligence ---

@app.get("/api/campaigns")
def get_campaigns() -> dict[str, Any]:
    return {"campaigns": database.list_campaigns()}


@app.get("/api/graph")
def get_graph(
    case_code: str | None = Query(default=None),
    campaign_id: int | None = Query(default=None),
) -> dict[str, Any]:
    return database.get_graph_data(case_code=case_code, campaign_id=campaign_id)


@app.get("/api/threat-intel")
def get_threat_intel() -> dict[str, Any]:
    all_cases = database.get_all_cases_raw()
    campaigns = database.list_campaigns()

    classification_counts = {
        "Legitimate": 0,
        "Suspicious": 0,
        "Impersonated": 0,
        "Phishing": 0,
        "Fraud-related": 0,
    }
    ip_map: dict[str, dict[str, Any]] = {}
    domain_map: dict[str, dict[str, Any]] = {}
    reply_map: dict[str, dict[str, Any]] = {}
    tactic_counts: dict[str, int] = {}

    for c in all_cases:
        cls = c.get("classification", "Suspicious")
        classification_counts[cls] = classification_counts.get(cls, 0) + 1
        try:
            full = json.loads(c["full_result_json"])
        except Exception:
            full = {}

        is_threat = int(c.get("fraud_score", 0)) >= 40
        ip = c.get("origin_ip") or ""
        if ip and is_threat:
            entry = ip_map.setdefault(
                ip,
                {
                    "indicator": ip,
                    "type": "Origin IP",
                    "country": c.get("origin_country") or "Unknown",
                    "city": c.get("origin_city") or "Unknown",
                    "is_vpn_or_hosting": bool(c.get("is_vpn_or_hosting")),
                    "count": 0,
                    "max_score": 0,
                    "cases": [],
                },
            )
            entry["count"] += 1
            entry["max_score"] = max(entry["max_score"], int(c["fraud_score"]))
            entry["cases"].append(c["case_code"])

        sdom = c.get("sender_domain") or ""
        dom_intel = full.get("origin", {}).get("domain_intel", {})
        if sdom and is_threat:
            entry = domain_map.setdefault(
                sdom,
                {
                    "indicator": sdom,
                    "type": "Sender Domain",
                    "lookalike_match": dom_intel.get("lookalike_match"),
                    "abuse_email": dom_intel.get("abuse_email") or f"abuse@{sdom}",
                    "domain_age_days": dom_intel.get("domain_age_days"),
                    "count": 0,
                    "max_score": 0,
                    "cases": [],
                },
            )
            entry["count"] += 1
            entry["max_score"] = max(entry["max_score"], int(c["fraud_score"]))
            entry["cases"].append(c["case_code"])

        rto = c.get("reply_to_email") or ""
        if rto and is_threat:
            entry = reply_map.setdefault(
                rto,
                {
                    "indicator": rto,
                    "type": "Reply-To Address",
                    "count": 0,
                    "max_score": 0,
                    "cases": [],
                },
            )
            entry["count"] += 1
            entry["max_score"] = max(entry["max_score"], int(c["fraud_score"]))
            entry["cases"].append(c["case_code"])

        for t in full.get("ai_analysis", {}).get("tactics_detected", []):
            if t and t != "None detected":
                tactic_counts[t] = tactic_counts.get(t, 0) + 1

    threats_blocked = sum(
        1 for c in all_cases if int(c.get("fraud_score", 0)) >= 40
    )

    return {
        "summary": {
            "total_scanned": len(all_cases),
            "threats_blocked": threats_blocked,
            "active_campaigns": len(campaigns),
            "unique_threat_ips": len(ip_map),
            "unique_threat_domains": len(domain_map),
        },
        "classification_breakdown": classification_counts,
        "top_tactics": sorted(
            [{"tactic": k, "count": v} for k, v in tactic_counts.items()],
            key=lambda x: x["count"],
            reverse=True,
        )[:8],
        "suspicious_ips": sorted(ip_map.values(), key=lambda x: (x["count"], x["max_score"]), reverse=True),
        "suspicious_domains": sorted(domain_map.values(), key=lambda x: (x["count"], x["max_score"]), reverse=True),
        "reply_to_addresses": sorted(reply_map.values(), key=lambda x: (x["count"], x["max_score"]), reverse=True),
    }


# --- Settings, Demo & Audit Logs ---

@app.get("/api/settings")
def get_settings() -> dict[str, Any]:
    return database.get_app_settings()


@app.patch("/api/settings")
def patch_settings(payload: UpdateSettingsRequest) -> dict[str, Any]:
    prev = database.get_app_settings()
    updated = database.update_app_settings(
        retention_days=payload.retention_days,
        mask_pii_default=payload.mask_pii_default,
        scan_interval_seconds=payload.scan_interval_seconds,
    )
    if payload.mask_pii_default is not None and payload.mask_pii_default != prev["mask_pii_default"]:
        database.log_audit(
            "PII_TOGGLE_CHANGED",
            f"Default PII Masking switched to {'ON' if payload.mask_pii_default else 'OFF'}.",
        )
    if (
        payload.retention_days is not None
        or payload.scan_interval_seconds is not None
    ):
        database.log_audit(
            "SETTINGS_UPDATED",
            f"Updated settings: scan_interval={updated['scan_interval_seconds']}s, retention={updated['retention_days']}d.",
        )
    if payload.retention_days is not None and payload.retention_days < prev["retention_days"]:
        database.purge_expired_cases()
    imap_watcher.trigger_wake()
    return updated


@app.post("/api/demo/seed")
def seed_demo() -> dict[str, Any]:
    return database.seed_demo_cases()


@app.delete("/api/demo/clear")
def clear_demo() -> dict[str, Any]:
    removed = database.clear_demo_cases()
    return {"removed": removed}


@app.get("/api/audit-logs")
def get_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    case_code: str | None = Query(default=None),
) -> dict[str, Any]:
    return {"logs": database.get_audit_logs(limit=limit, case_code=case_code)}


@app.post("/api/audit-logs")
def record_ui_audit(payload: AuditEventRequest) -> dict[str, Any]:
    allowed = {"VIEW_TOGGLED", "PII_TOGGLE_CHANGED"}
    ev = payload.event_type if payload.event_type in allowed else "VIEW_TOGGLED"
    database.log_audit(ev, payload.summary[:250], case_code=payload.case_code)
    return {"logged": True}
