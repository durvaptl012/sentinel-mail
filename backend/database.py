"""SQLite database layer (WAL mode) for Sentinel Mail."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any

from config import settings
from security import compute_sha256_bytes, utc_and_ist_timestamps

_DB_LOCK = threading.RLock()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso_utc(dt: datetime | None = None) -> str:
    return (dt or _utcnow()).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@contextmanager
def get_conn():
    settings.DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _DB_LOCK:
        conn = sqlite3.connect(str(settings.DATABASE_PATH), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS inbox_config (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                provider TEXT NOT NULL,
                imap_host TEXT NOT NULL,
                imap_port INTEGER NOT NULL DEFAULT 993,
                email_address TEXT NOT NULL,
                encrypted_app_password TEXT NOT NULL,
                scan_interval_seconds INTEGER NOT NULL DEFAULT 10,
                retention_days INTEGER NOT NULL DEFAULT 30,
                mask_pii_default INTEGER NOT NULL DEFAULT 1,
                last_seen_uid INTEGER DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'connected',
                last_checked_at TEXT,
                last_error TEXT,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS campaigns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                description TEXT,
                primary_indicator TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_code TEXT UNIQUE NOT NULL,
                source_mode TEXT NOT NULL,
                subject TEXT,
                sender_display TEXT,
                sender_email TEXT,
                sender_domain TEXT,
                reply_to_email TEXT,
                recipient_email TEXT,
                email_date TEXT,
                ingested_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                sha256_hash TEXT NOT NULL,
                fraud_score INTEGER NOT NULL,
                attribution_score INTEGER NOT NULL,
                classification TEXT NOT NULL,
                source_type TEXT NOT NULL,
                origin_ip TEXT,
                origin_country TEXT,
                origin_city TEXT,
                is_vpn_or_hosting INTEGER DEFAULT 0,
                campaign_id INTEGER REFERENCES campaigns(id) ON DELETE SET NULL,
                analysis_source TEXT NOT NULL,
                full_result_json TEXT NOT NULL,
                is_demo INTEGER DEFAULT 0,
                content_hash TEXT
            );

            CREATE TABLE IF NOT EXISTS case_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                target_case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                link_type TEXT NOT NULL,
                shared_value TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(source_case_id, target_case_id, link_type, shared_value)
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                case_code TEXT,
                summary TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )

        # Safe migration for existing databases missing content_hash
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(cases)").fetchall()}
        if "content_hash" not in cols:
            conn.execute("ALTER TABLE cases ADD COLUMN content_hash TEXT")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_cases_content_hash ON cases(content_hash)")

        # Default global settings
        defaults = {
            "retention_days": str(settings.DEFAULT_RETENTION_DAYS),
            "mask_pii_default": "1" if settings.DEFAULT_MASK_PII else "0",
            "scan_interval_seconds": str(settings.DEFAULT_SCAN_INTERVAL),
        }
        for k, v in defaults.items():
            conn.execute(
                "INSERT OR IGNORE INTO app_settings (key, value) VALUES (?, ?)",
                (k, v),
            )

        row = conn.execute(
            "SELECT value FROM app_settings WHERE key = 'demo_initialized_once'"
        ).fetchone()
        case_count = conn.execute("SELECT COUNT(*) AS cnt FROM cases").fetchone()["cnt"]
        if row is None and case_count == 0:
            conn.execute(
                "INSERT OR REPLACE INTO app_settings (key, value) VALUES ('demo_initialized_once', '1')"
            )

    if row is None and case_count == 0:
        seed_demo_cases()


# --- App Settings Helpers ---

def get_app_settings() -> dict[str, Any]:
    with get_conn() as conn:
        rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
        kv = {r["key"]: r["value"] for r in rows}
    return {
        "retention_days": int(kv.get("retention_days", settings.DEFAULT_RETENTION_DAYS)),
        "mask_pii_default": kv.get("mask_pii_default", "1") == "1",
        "scan_interval_seconds": int(kv.get("scan_interval_seconds", settings.DEFAULT_SCAN_INTERVAL)),
    }


def update_app_settings(
    retention_days: int | None = None,
    mask_pii_default: bool | None = None,
    scan_interval_seconds: int | None = None,
) -> dict[str, Any]:
    with get_conn() as conn:
        if retention_days is not None:
            conn.execute(
                "INSERT OR REPLACE INTO app_settings (key, value) VALUES ('retention_days', ?)",
                (str(retention_days),),
            )
            conn.execute("UPDATE inbox_config SET retention_days = ? WHERE is_active = 1", (retention_days,))
        if mask_pii_default is not None:
            val = "1" if mask_pii_default else "0"
            conn.execute(
                "INSERT OR REPLACE INTO app_settings (key, value) VALUES ('mask_pii_default', ?)",
                (val,),
            )
            conn.execute("UPDATE inbox_config SET mask_pii_default = ? WHERE is_active = 1", (1 if mask_pii_default else 0,))
        if scan_interval_seconds is not None:
            conn.execute(
                "INSERT OR REPLACE INTO app_settings (key, value) VALUES ('scan_interval_seconds', ?)",
                (str(scan_interval_seconds),),
            )
            conn.execute(
                "UPDATE inbox_config SET scan_interval_seconds = ? WHERE is_active = 1",
                (scan_interval_seconds,),
            )
    return get_app_settings()


# --- Audit Logs ---

def log_audit(event_type: str, summary: str, case_code: str | None = None) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO audit_logs (event_type, case_code, summary, created_at) VALUES (?, ?, ?, ?)",
            (event_type, case_code, summary, _iso_utc()),
        )


def get_audit_logs(limit: int = 100, case_code: str | None = None) -> list[dict[str, Any]]:
    with get_conn() as conn:
        if case_code:
            rows = conn.execute(
                "SELECT * FROM audit_logs WHERE case_code = ? ORDER BY id DESC LIMIT ?",
                (case_code, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
    return [dict(r) for r in rows]


# --- Inbox Config CRUD ---

def get_active_inbox() -> dict[str, Any] | None:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM inbox_config WHERE is_active = 1 ORDER BY id DESC LIMIT 1"
        ).fetchone()
    return dict(row) if row else None


def save_active_inbox(
    *,
    provider: str,
    imap_host: str,
    imap_port: int,
    email_address: str,
    encrypted_app_password: str,
    scan_interval_seconds: int,
    retention_days: int,
    mask_pii_default: bool,
    last_seen_uid: int = 0,
) -> dict[str, Any]:
    now_iso = _iso_utc()
    with get_conn() as conn:
        conn.execute("UPDATE inbox_config SET is_active = 0 WHERE is_active = 1")
        cur = conn.execute(
            """
            INSERT INTO inbox_config (
                provider, imap_host, imap_port, email_address, encrypted_app_password,
                scan_interval_seconds, retention_days, mask_pii_default, last_seen_uid,
                status, last_checked_at, last_error, is_active, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'connected', ?, NULL, 1, ?)
            """,
            (
                provider,
                imap_host,
                imap_port,
                email_address,
                encrypted_app_password,
                scan_interval_seconds,
                retention_days,
                1 if mask_pii_default else 0,
                last_seen_uid,
                now_iso,
                now_iso,
            ),
        )
        new_id = cur.lastrowid
        row = conn.execute("SELECT * FROM inbox_config WHERE id = ?", (new_id,)).fetchone()
    update_app_settings(
        retention_days=retention_days,
        mask_pii_default=mask_pii_default,
        scan_interval_seconds=scan_interval_seconds,
    )
    return dict(row)


def update_inbox_sync_state(
    inbox_id: int,
    *,
    last_seen_uid: int | None = None,
    status: str | None = None,
    last_error: str | None = None,
    clear_error: bool = False,
) -> None:
    with get_conn() as conn:
        fields = ["last_checked_at = ?"]
        params: list[Any] = [_iso_utc()]
        if last_seen_uid is not None:
            fields.append("last_seen_uid = ?")
            params.append(last_seen_uid)
        if status is not None:
            fields.append("status = ?")
            params.append(status)
        if clear_error:
            fields.append("last_error = NULL")
        elif last_error is not None:
            fields.append("last_error = ?")
            params.append(last_error)
        params.append(inbox_id)
        conn.execute(f"UPDATE inbox_config SET {', '.join(fields)} WHERE id = ?", params)


def disconnect_active_inbox() -> str | None:
    active = get_active_inbox()
    if not active:
        return None
    with get_conn() as conn:
        conn.execute("DELETE FROM inbox_config")
    return active["email_address"]


# --- Cases & Case Codes ---

def generate_next_case_code() -> str:
    year = _utcnow().year
    prefix = f"CASE-{year}-"
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT case_code FROM cases WHERE case_code LIKE ?",
            (f"{prefix}%",),
        ).fetchall()
    max_num = 101  # keep 098-101 reserved for historical demo cases
    for r in rows:
        code = r["case_code"]
        tail = code.replace(prefix, "")
        if tail.isdigit():
            max_num = max(max_num, int(tail))
    return f"{prefix}{max_num + 1:03d}"


def insert_case(
    *,
    case_code: str,
    source_mode: str,
    subject: str,
    sender_display: str,
    sender_email: str,
    sender_domain: str,
    reply_to_email: str,
    recipient_email: str,
    email_date: str,
    ingested_at: str,
    expires_at: str,
    sha256_hash: str,
    fraud_score: int,
    attribution_score: int,
    classification: str,
    source_type: str,
    origin_ip: str,
    origin_country: str,
    origin_city: str,
    is_vpn_or_hosting: bool,
    campaign_id: int | None,
    analysis_source: str,
    full_result: dict[str, Any],
    is_demo: bool = False,
    content_hash: str | None = None,
) -> dict[str, Any]:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO cases (
                case_code, source_mode, subject, sender_display, sender_email, sender_domain,
                reply_to_email, recipient_email, email_date, ingested_at, expires_at,
                sha256_hash, fraud_score, attribution_score, classification, source_type,
                origin_ip, origin_country, origin_city, is_vpn_or_hosting, campaign_id,
                analysis_source, full_result_json, is_demo, content_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_code,
                source_mode,
                subject,
                sender_display,
                sender_email,
                sender_domain,
                reply_to_email,
                recipient_email,
                email_date,
                ingested_at,
                expires_at,
                sha256_hash,
                fraud_score,
                attribution_score,
                classification,
                source_type,
                origin_ip,
                origin_country,
                origin_city,
                1 if is_vpn_or_hosting else 0,
                campaign_id,
                analysis_source,
                json.dumps(full_result, ensure_ascii=False),
                1 if is_demo else 0,
                content_hash,
            ),
        )
        case_id = cur.lastrowid
        row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    return dict(row)


def get_case_by_content_hash(content_hash: str) -> dict[str, Any] | None:
    if not content_hash:
        return None
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM cases WHERE content_hash = ? AND is_demo = 0 ORDER BY id DESC LIMIT 1",
            (content_hash,),
        ).fetchone()
    return dict(row) if row else None


def update_case_in_place(
    case_id: int,
    *,
    source_mode: str,
    subject: str,
    sender_display: str,
    sender_email: str,
    sender_domain: str,
    reply_to_email: str,
    recipient_email: str,
    email_date: str,
    ingested_at: str,
    expires_at: str,
    sha256_hash: str,
    fraud_score: int,
    attribution_score: int,
    classification: str,
    source_type: str,
    origin_ip: str,
    origin_country: str,
    origin_city: str,
    is_vpn_or_hosting: bool,
    analysis_source: str,
    full_result: dict[str, Any],
    content_hash: str | None = None,
) -> dict[str, Any]:
    with get_conn() as conn:
        conn.execute(
            """
            UPDATE cases SET
                source_mode = ?, subject = ?, sender_display = ?, sender_email = ?, sender_domain = ?,
                reply_to_email = ?, recipient_email = ?, email_date = ?, ingested_at = ?, expires_at = ?,
                sha256_hash = ?, fraud_score = ?, attribution_score = ?, classification = ?, source_type = ?,
                origin_ip = ?, origin_country = ?, origin_city = ?, is_vpn_or_hosting = ?,
                analysis_source = ?, full_result_json = ?, content_hash = ?
            WHERE id = ?
            """,
            (
                source_mode,
                subject,
                sender_display,
                sender_email,
                sender_domain,
                reply_to_email,
                recipient_email,
                email_date,
                ingested_at,
                expires_at,
                sha256_hash,
                fraud_score,
                attribution_score,
                classification,
                source_type,
                origin_ip,
                origin_country,
                origin_city,
                1 if is_vpn_or_hosting else 0,
                analysis_source,
                json.dumps(full_result, ensure_ascii=False),
                content_hash,
                case_id,
            ),
        )
        row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    return dict(row)


def delete_case_links_for_case(case_id: int) -> None:
    with get_conn() as conn:
        conn.execute(
            "DELETE FROM case_links WHERE source_case_id = ? OR target_case_id = ?",
            (case_id, case_id),
        )


def update_case_full_result(case_code: str, full_result: dict[str, Any]) -> None:
    with get_conn() as conn:
        conn.execute(
            "UPDATE cases SET full_result_json = ? WHERE case_code = ?",
            (json.dumps(full_result, ensure_ascii=False), case_code),
        )


def get_case_by_code(case_code: str) -> dict[str, Any] | None:
    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT c.*, camp.name AS campaign_name
            FROM cases c
            LEFT JOIN campaigns camp ON camp.id = c.campaign_id
            WHERE c.case_code = ?
            """,
            (case_code,),
        ).fetchone()
    return dict(row) if row else None


def get_all_cases_raw() -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT c.*, camp.name AS campaign_name
            FROM cases c
            LEFT JOIN campaigns camp ON camp.id = c.campaign_id
            ORDER BY c.ingested_at DESC, c.id DESC
            """
        ).fetchall()
    return [dict(r) for r in rows]


def list_cases(
    *,
    search: str | None = None,
    classification: str | None = None,
    source_mode: str | None = None,
    campaign_id: int | None = None,
    min_score: int | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    query = """
        SELECT
            c.id, c.case_code, c.source_mode, c.subject, c.sender_display, c.sender_email,
            c.sender_domain, c.reply_to_email, c.recipient_email, c.email_date,
            c.ingested_at, c.expires_at, c.sha256_hash, c.fraud_score, c.attribution_score,
            c.classification, c.source_type, c.origin_ip, c.origin_country, c.origin_city,
            c.is_vpn_or_hosting, c.campaign_id, c.analysis_source, c.is_demo,
            camp.name AS campaign_name
        FROM cases c
        LEFT JOIN campaigns camp ON camp.id = c.campaign_id
        WHERE 1=1
    """
    params: list[Any] = []
    if search and search.strip():
        like = f"%{search.strip()}%"
        query += """
            AND (
                c.case_code LIKE ? OR c.subject LIKE ? OR c.sender_email LIKE ?
                OR c.sender_display LIKE ? OR c.reply_to_email LIKE ? OR c.origin_ip LIKE ?
            )
        """
        params.extend([like, like, like, like, like, like])
    if classification and classification.strip() and classification.lower() != "all":
        query += " AND c.classification = ?"
        params.append(classification.strip())
    if source_mode and source_mode.strip() and source_mode.lower() != "all":
        query += " AND c.source_mode = ?"
        params.append(source_mode.strip())
    if campaign_id is not None:
        query += " AND c.campaign_id = ?"
        params.append(campaign_id)
    if min_score is not None:
        query += " AND c.fraud_score >= ?"
        params.append(min_score)

    query += " ORDER BY c.ingested_at DESC, c.id DESC LIMIT ?"
    params.append(limit)

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def delete_case_by_code(case_code: str) -> bool:
    with get_conn() as conn:
        row = conn.execute("SELECT id, campaign_id FROM cases WHERE case_code = ?", (case_code,)).fetchone()
        if not row:
            return False
        conn.execute("DELETE FROM cases WHERE id = ?", (row["id"],))
        # Clean up empty campaigns
        conn.execute(
            "DELETE FROM campaigns WHERE id NOT IN (SELECT DISTINCT campaign_id FROM cases WHERE campaign_id IS NOT NULL)"
        )
    return True


def purge_expired_cases() -> int:
    now_iso = _iso_utc()
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, case_code FROM cases WHERE expires_at <= ?",
            (now_iso,),
        ).fetchall()
        if not rows:
            return 0
        count = len(rows)
        conn.execute("DELETE FROM cases WHERE expires_at <= ?", (now_iso,))
        conn.execute(
            "DELETE FROM campaigns WHERE id NOT IN (SELECT DISTINCT campaign_id FROM cases WHERE campaign_id IS NOT NULL)"
        )
        conn.execute(
            "INSERT INTO audit_logs (event_type, case_code, summary, created_at) VALUES (?, NULL, ?, ?)",
            ("RETENTION_PURGE", f"Auto-deleted {count} expired case(s) past retention window.", now_iso),
        )
    return count


# --- Campaigns & Case Links ---

def create_or_get_campaign(name: str, description: str = "", primary_indicator: str = "") -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM campaigns WHERE name = ?", (name,)).fetchone()
        if row:
            return dict(row)
        cur = conn.execute(
            "INSERT INTO campaigns (name, description, primary_indicator, created_at) VALUES (?, ?, ?, ?)",
            (name, description, primary_indicator, _iso_utc()),
        )
        row = conn.execute("SELECT * FROM campaigns WHERE id = ?", (cur.lastrowid,)).fetchone()
    return dict(row)


def assign_case_campaign(case_code: str, campaign_id: int | None) -> dict[str, Any] | None:
    with get_conn() as conn:
        row = conn.execute("SELECT id FROM cases WHERE case_code = ?", (case_code,)).fetchone()
        if not row:
            return None
        conn.execute("UPDATE cases SET campaign_id = ? WHERE case_code = ?", (campaign_id, case_code))
        if campaign_id is not None:
            camp = conn.execute("SELECT * FROM campaigns WHERE id = ?", (campaign_id,)).fetchone()
            return dict(camp) if camp else None
    return None


def list_campaigns() -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT
                camp.*,
                COUNT(c.id) AS case_count,
                COALESCE(MAX(c.fraud_score), 0) AS max_risk_score,
                MIN(c.ingested_at) AS first_seen,
                MAX(c.ingested_at) AS last_seen
            FROM campaigns camp
            LEFT JOIN cases c ON c.campaign_id = camp.id
            GROUP BY camp.id
            ORDER BY last_seen DESC, camp.id DESC
            """
        ).fetchall()
    return [dict(r) for r in rows]


def insert_case_link(source_case_id: int, target_case_id: int, link_type: str, shared_value: str) -> None:
    if source_case_id == target_case_id:
        return
    a, b = min(source_case_id, target_case_id), max(source_case_id, target_case_id)
    with get_conn() as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO case_links (source_case_id, target_case_id, link_type, shared_value, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (a, b, link_type, shared_value, _iso_utc()),
        )


def get_graph_data(case_code: str | None = None, campaign_id: int | None = None) -> dict[str, Any]:
    with get_conn() as conn:
        cases = conn.execute(
            """
            SELECT c.id, c.case_code, c.subject, c.sender_email, c.sender_domain, c.reply_to_email,
                   c.fraud_score, c.attribution_score, c.classification, c.source_type,
                   c.origin_ip, c.origin_country, c.campaign_id, c.is_demo, camp.name AS campaign_name
            FROM cases c
            LEFT JOIN campaigns camp ON camp.id = c.campaign_id
            ORDER BY c.id ASC
            """
        ).fetchall()
        links = conn.execute("SELECT * FROM case_links ORDER BY id ASC").fetchall()

    case_dicts = [dict(r) for r in cases]
    link_dicts = [dict(l) for l in links]

    if campaign_id is not None:
        allowed_ids = {c["id"] for c in case_dicts if c["campaign_id"] == campaign_id}
        case_dicts = [c for c in case_dicts if c["id"] in allowed_ids]
        link_dicts = [
            l for l in link_dicts if l["source_case_id"] in allowed_ids and l["target_case_id"] in allowed_ids
        ]
    elif case_code:
        target = next((c for c in case_dicts if c["case_code"] == case_code), None)
        if target:
            tid = target["id"]
            # Include direct neighbors & same-campaign nodes
            neighbor_ids = {tid}
            for l in link_dicts:
                if l["source_case_id"] == tid:
                    neighbor_ids.add(l["target_case_id"])
                elif l["target_case_id"] == tid:
                    neighbor_ids.add(l["source_case_id"])
            if target["campaign_id"] is not None:
                for c in case_dicts:
                    if c["campaign_id"] == target["campaign_id"]:
                        neighbor_ids.add(c["id"])
            case_dicts = [c for c in case_dicts if c["id"] in neighbor_ids]
            link_dicts = [
                l
                for l in link_dicts
                if l["source_case_id"] in neighbor_ids and l["target_case_id"] in neighbor_ids
            ]

    nodes = [
        {
            "id": c["id"],
            "case_code": c["case_code"],
            "label": c["case_code"],
            "subject": c["subject"],
            "sender_email": c["sender_email"],
            "reply_to_email": c["reply_to_email"],
            "origin_ip": c["origin_ip"],
            "fraud_score": c["fraud_score"],
            "classification": c["classification"],
            "campaign_id": c["campaign_id"],
            "campaign_name": c["campaign_name"],
            "is_demo": bool(c["is_demo"]),
        }
        for c in case_dicts
    ]
    _TYPE_PRIORITY = {
        "shared_ip": 0,
        "shared_reply_to": 1,
        "shared_url_domain": 2,
        "shared_domain": 3,
        "shared_alias": 4,
    }

    pair_map: dict[tuple[int, int], list[dict[str, str]]] = {}
    for l in link_dicts:
        a = min(int(l["source_case_id"]), int(l["target_case_id"]))
        b = max(int(l["source_case_id"]), int(l["target_case_id"]))
        if a == b:
            continue
        reasons = pair_map.setdefault((a, b), [])
        item = {"link_type": l["link_type"], "shared_value": l["shared_value"]}
        if item not in reasons:
            reasons.append(item)

    edges = []
    for (src, tgt), reasons in sorted(pair_map.items()):
        sorted_reasons = sorted(
            reasons,
            key=lambda r: (_TYPE_PRIORITY.get(r["link_type"], 99), r["shared_value"]),
        )
        primary = sorted_reasons[0]
        edges.append(
            {
                "id": f"{src}-{tgt}",
                "source": src,
                "target": tgt,
                "link_count": len(sorted_reasons),
                "reasons": sorted_reasons,
                "primary_type": primary["link_type"],
                "link_type": primary["link_type"],
                "shared_value": primary["shared_value"],
            }
        )
    return {"nodes": nodes, "edges": edges}


# --- Demo Campaign Seed & Clear ---

def _build_demo_result(
    *,
    case_code: str,
    subject: str,
    sender_display: str,
    sender_email: str,
    sender_domain: str,
    reply_to_email: str,
    recipient_email: str,
    body_text: str,
    ingested_at: str,
    expires_at: str,
    sha256_hash: str,
    fraud_score: int,
    attribution_score: int,
    campaign_id: int,
    campaign_name: str,
    tactics: list[str],
    xray_highlights: list[dict[str, str]],
) -> dict[str, Any]:
    ts = utc_and_ist_timestamps(datetime.fromisoformat(ingested_at.replace("Z", "+00:00")))
    return {
        "case_code": case_code,
        "source_mode": "demo_seed",
        "is_demo": True,
        "pii_masked": True,
        "analysis_source": "heuristic_fallback",
        "chain_of_custody": {
            "sha256": sha256_hash,
            "ingested_utc": ts["utc_iso"],
            "ingested_ist": ts["ist_iso"],
            "expires_at": expires_at,
            "retention_days": 30,
            "legal_notice": "Prepared for human review — Sentinel Mail does NOT automatically transmit reports to law enforcement.",
        },
        "metadata": {
            "subject": subject,
            "sender_display": sender_display,
            "sender_email": sender_email,
            "sender_domain": sender_domain,
            "reply_to_email": reply_to_email,
            "return_path": f"bounce@{sender_domain}",
            "recipient_email": recipient_email,
            "recipient_email_display": recipient_email,
            "email_date": ingested_at,
            "message_id": f"<{case_code.lower()}@{sender_domain}>",
        },
        "body_text": body_text,
        "body_preview": body_text[:320],
        "scores": {
            "fraud_score": fraud_score,
            "attribution_score": attribution_score,
            "classification": "Fraud-related",
            "source_type": "Hidden/Anonymized Server",
            "risk_level": "critical",
        },
        "simple_view": {
            "verdict_title": "DANGER: HIGH CHANCE OF SCAM",
            "summary": "This historical demo email matches a known fake vendor payment campaign using Reply-To redirection and urgency.",
            "reasons": [
                f"The Reply-To address ({reply_to_email}) sends replies to a free Gmail account instead of the claimed company.",
                "Authentication checks (SPF/DKIM/DMARC) failed, showing the sender forged the company domain.",
                "The email pressures you to pay urgently without normal verification.",
            ],
            "next_steps": [
                "Do NOT transfer money or reply to this email.",
                "Verify any invoice directly with the vendor on a known phone number.",
                "Download the Forensic PDF if your IT or finance team needs evidence.",
            ],
        },
        "headers": {
            "spf": "FAIL",
            "dkim": "FAIL",
            "dmarc": "FAIL",
            "reply_to_mismatch": True,
            "display_name_spoofing": True,
            "message_id_mismatch": False,
            "received_hops": [
                {
                    "hop": 1,
                    "from_host": "vps-edge-de.example",
                    "ip": "198.51.100.23",
                    "by_host": "relay-nl.example",
                    "timestamp": ingested_at,
                },
                {
                    "hop": 2,
                    "from_host": "relay-nl.example",
                    "ip": "203.0.113.45",
                    "by_host": "mx.company-target.example",
                    "timestamp": ingested_at,
                },
            ],
            "timezone_check": {
                "email_offset": "UTC+02:00",
                "expected_offset": "UTC+05:30",
                "diff_hours": 3.5,
                "mismatch_flagged": True,
                "note": "Time-Zone Mismatch Clue — Email header shows UTC+02:00 while claimed location/recipient context is UTC+05:30. Treat as a clue only, NOT definitive proof (travel or VPNs can also cause mismatches).",
            },
        },
        "origin": {
            "origin_ip": "198.51.100.23",
            "country": "Germany",
            "region": "Hesse",
            "city": "Frankfurt",
            "lat": 50.1109,
            "lon": 8.6821,
            "timezone": "Europe/Berlin",
            "isp": "Demo Cloud VPS Hosting GmbH",
            "org": "AS64512 Demo Hosting",
            "is_vpn_or_hosting": True,
            "demo_simulated": True,
            "route_points": [
                {"label": "Origin Server (Frankfurt, DE)", "ip": "198.51.100.23", "lat": 50.1109, "lon": 8.6821, "role": "origin"},
                {"label": "Relay Hop (Amsterdam, NL)", "ip": "203.0.113.45", "lat": 52.3676, "lon": 4.9041, "role": "relay"},
                {"label": "Recipient Inbox (Mumbai, IN)", "ip": "", "lat": 19.0760, "lon": 72.8777, "role": "recipient"},
            ],
            "domain_intel": {
                "domain": sender_domain,
                "mx_records": [f"10 mail.{sender_domain}"],
                "whois_registrar": "Demo Registrar Ltd",
                "creation_date": "2026-12-05",
                "domain_age_days": 12,
                "abuse_email": f"abuse@{sender_domain}",
                "lookalike_match": "acme-corp.com",
                "lookalike_reason": "Homoglyph / character swap ('rn' -> 'm') + high-risk TLD",
            },
        },
        "payloads": {
            "urls": [
                {
                    "original_url": "http://pay-now-99.example/invoice-portal",
                    "final_url": "http://pay-now-99.example/invoice-portal",
                    "domain": "pay-now-99.example",
                    "redirect_chain": ["http://pay-now-99.example/invoice-portal"],
                    "is_shortened": False,
                    "is_suspicious": True,
                    "flags": ["Synthetic demo threat link", "Payment portal keyword"],
                    "virustotal": {"status": "demo_skipped", "positives": 0, "total": 0},
                    "demo_simulated": True,
                }
            ],
            "attachments": [],
            "qr_codes": [],
            "abuseipdb": {"status": "demo_simulated", "abuse_confidence_score": 82, "total_reports": 19},
        },
        "ai_analysis": {
            "ai_risk_score": fraud_score,
            "classification": "Fraud-related",
            "detected_languages": ["English", "Hinglish"],
            "translation_summary": "Urgent demand to settle a vendor invoice immediately using a Gmail reply address.",
            "tactics_detected": tactics,
            "claimed_sender_city_or_region": "Mumbai, India",
            "xray_highlights": xray_highlights,
        },
        "campaign": {
            "campaign_id": campaign_id,
            "campaign_name": campaign_name,
            "linked_cases": [],
        },
    }


def seed_demo_cases() -> dict[str, Any]:
    with get_conn() as conn:
        existing = conn.execute(
            "SELECT case_code FROM cases WHERE case_code IN ('CASE-2026-098', 'CASE-2026-101')"
        ).fetchall()
        if len(existing) == 2:
            return {"seeded": 0, "message": "Demo campaign cases already loaded."}

    camp = create_or_get_campaign(
        "Fake Vendor Invoice Wave — Dec 2026",
        description="Cluster of BEC vendor invoice scams sharing scammer.cash99@gmail.com and cloud VPS 198.51.100.23.",
        primary_indicator="scammer.cash99@gmail.com",
    )
    now = _utcnow()
    ing1 = _iso_utc(now - timedelta(days=3))
    ing2 = _iso_utc(now - timedelta(days=1))
    exp = _iso_utc(now + timedelta(days=27))

    body1 = (
        "Hi Team, please process vendor settlement Rs 62,500 aaj sham tak clear karo. "
        "Director is travelling so do not call office line. Use portal http://pay-now-99.example/invoice-portal "
        "or reply here urgently."
    )
    body2 = (
        "Reminder: Pending vendor audit fee Rs 38,000 must be paid within 2 hours warna account freeze ho jayega. "
        "Confirm receipt on this email thread only. Link: http://pay-now-99.example/invoice-portal"
    )

    samples = [
        (
            "CASE-2026-098",
            "URGENT: Vendor Settlement Pending Today",
            "Finance Desk",
            "billing@acrne-corp.xyz",
            "acrne-corp.xyz",
            "scammer.cash99@gmail.com",
            "accounts.victim1@company.example",
            ing1,
            body1,
            91,
            34,
            ["Artificial Urgency", "Verification Avoidance", "Payment Diversion"],
            [
                {
                    "phrase": "aaj sham tak clear karo",
                    "tactic": "Artificial Urgency (Hinglish)",
                    "severity": "high",
                    "explanation": "Pressures immediate payment before day-end.",
                },
                {
                    "phrase": "do not call office line",
                    "tactic": "Verification Avoidance",
                    "severity": "high",
                    "explanation": "Discourages out-of-band phone verification.",
                },
            ],
        ),
        (
            "CASE-2026-101",
            "FINAL NOTICE: Audit Fee Settlement Before Freeze",
            "Accounts Dept",
            "audit@acrne-corp.xyz",
            "acrne-corp.xyz",
            "scammer.cash99@gmail.com",
            "finance.victim2@company.example",
            ing2,
            body2,
            93,
            35,
            ["Fear Inducement", "Artificial Urgency", "Reply-To Hijack"],
            [
                {
                    "phrase": "within 2 hours warna account freeze ho jayega",
                    "tactic": "Fear & Urgency (Hinglish)",
                    "severity": "high",
                    "explanation": "Threatens account freeze to force rushed payment.",
                },
                {
                    "phrase": "Confirm receipt on this email thread only",
                    "tactic": "Channel Isolation",
                    "severity": "medium",
                    "explanation": "Keeps victim talking to attacker's Reply-To address.",
                },
            ],
        ),
    ]

    inserted_ids: list[int] = []
    for (
        code,
        subj,
        s_disp,
        s_email,
        s_dom,
        r_to,
        recip,
        ing,
        body,
        f_score,
        a_score,
        tactics,
        xrays,
    ) in samples:
        existing = get_case_by_code(code)
        if existing:
            inserted_ids.append(existing["id"])
            continue
        sha = compute_sha256_bytes(f"{code}:{body}".encode("utf-8"))
        full_res = _build_demo_result(
            case_code=code,
            subject=subj,
            sender_display=s_disp,
            sender_email=s_email,
            sender_domain=s_dom,
            reply_to_email=r_to,
            recipient_email=recip,
            body_text=body,
            ingested_at=ing,
            expires_at=exp,
            sha256_hash=sha,
            fraud_score=f_score,
            attribution_score=a_score,
            campaign_id=camp["id"],
            campaign_name=camp["name"],
            tactics=tactics,
            xray_highlights=xrays,
        )
        row = insert_case(
            case_code=code,
            source_mode="demo_seed",
            subject=subj,
            sender_display=s_disp,
            sender_email=s_email,
            sender_domain=s_dom,
            reply_to_email=r_to,
            recipient_email=recip,
            email_date=ing,
            ingested_at=ing,
            expires_at=exp,
            sha256_hash=sha,
            fraud_score=f_score,
            attribution_score=a_score,
            classification="Fraud-related",
            source_type="Hidden/Anonymized Server",
            origin_ip="198.51.100.23",
            origin_country="Germany",
            origin_city="Frankfurt",
            is_vpn_or_hosting=True,
            campaign_id=camp["id"],
            analysis_source="heuristic_fallback",
            full_result=full_res,
            is_demo=True,
        )
        inserted_ids.append(row["id"])

    if len(inserted_ids) == 2:
        insert_case_link(inserted_ids[0], inserted_ids[1], "shared_reply_to", "scammer.cash99@gmail.com")
        insert_case_link(inserted_ids[0], inserted_ids[1], "shared_ip", "198.51.100.23")
        insert_case_link(inserted_ids[0], inserted_ids[1], "shared_domain", "acrne-corp.xyz")
        insert_case_link(inserted_ids[0], inserted_ids[1], "shared_url_domain", "pay-now-99.example")

    log_audit("DEMO_SEEDED", "Seeded historical demo campaign cases CASE-2026-098 and CASE-2026-101.")
    return {"seeded": len(inserted_ids), "campaign_name": camp["name"]}


def clear_demo_cases() -> int:
    with get_conn() as conn:
        cnt = conn.execute("SELECT COUNT(*) AS cnt FROM cases WHERE is_demo = 1").fetchone()["cnt"]
        conn.execute("DELETE FROM cases WHERE is_demo = 1")
        conn.execute(
            "DELETE FROM campaigns WHERE id NOT IN (SELECT DISTINCT campaign_id FROM cases WHERE campaign_id IS NOT NULL)"
        )
    if cnt:
        log_audit("DEMO_CLEARED", f"Removed {cnt} demo campaign case(s).")
    return int(cnt)
