"""Async background IMAP watcher using UID tracking and BODY.PEEK[] via asyncio.to_thread()."""

from __future__ import annotations

import asyncio
import imaplib
import logging
import ssl
from typing import Any

import database
from analyzer.pipeline import run_analysis_pipeline
from config import settings
from security import decrypt_secret

logger = logging.getLogger("sentinel_mail.imap")

PROVIDER_DEFAULTS: dict[str, tuple[str, int]] = {
    "gmail": ("imap.gmail.com", 993),
    "yahoo": ("imap.mail.yahoo.com", 993),
    "zoho_global": ("imap.zoho.com", 993),
    "zoho_in": ("imap.zoho.in", 993),
}


def resolve_imap_server(provider: str, custom_host: str | None, custom_port: int | None) -> tuple[str, int]:
    p = (provider or "gmail").lower().strip()
    if p in PROVIDER_DEFAULTS:
        return PROVIDER_DEFAULTS[p]
    host = (custom_host or "").strip()
    port = int(custom_port or 993)
    if not host:
        raise ValueError("Custom IMAP host is required when provider is 'custom'.")
    return host, port


def _humanize_imap_error(exc: Exception, provider: str) -> str:
    msg = str(exc)
    low = msg.lower()
    if "authenticationfailed" in low or "invalid credentials" in low or "application-specific password" in low or "login failed" in low:
        if provider == "gmail":
            return (
                "Gmail rejected login. Make sure 2-Step Verification is ON and you pasted a 16-digit "
                "Google App Password (NOT your regular Gmail password) with IMAP enabled in Gmail Settings."
            )
        return (
            "Email server rejected credentials. Verify your email address, confirm IMAP access is enabled, "
            "and use an App Password instead of your regular login password."
        )
    if "timed out" in low or "timeout" in low:
        return "IMAP connection timed out (10s). Check the IMAP server hostname, port 993, and network access."
    if "getaddrinfo" in low or "name or service not known" in low:
        return "Could not resolve IMAP server hostname. Double-check the server address."
    return f"IMAP connection failed: {msg}"


def test_imap_login_sync(provider: str, host: str, port: int, email_addr: str, app_password: str) -> int:
    """Test SSL IMAP login synchronously with 10s timeout; return current highest UID."""
    ctx = ssl.create_default_context()
    try:
        conn = imaplib.IMAP4_SSL(host, port, ssl_context=ctx, timeout=10)
        try:
            conn.login(email_addr, app_password)
            typ, _ = conn.select("INBOX", readonly=True)
            if typ != "OK":
                raise RuntimeError("Could not open INBOX folder.")
            typ2, data = conn.uid("search", None, "ALL")
            highest_uid = 0
            if typ2 == "OK" and data and data[0]:
                uids = [int(x) for x in data[0].split() if x.isdigit()]
                if uids:
                    highest_uid = max(uids)
            return highest_uid
        finally:
            try:
                conn.logout()
            except Exception:
                pass
    except Exception as exc:
        raise ValueError(_humanize_imap_error(exc, provider)) from exc


def poll_inbox_once_sync(inbox_row: dict[str, Any]) -> dict[str, Any]:
    """Check active IMAP inbox for new UIDs using BODY.PEEK[] (never marks unread emails as read)."""
    inbox_id = inbox_row["id"]
    provider = inbox_row["provider"]
    host = inbox_row["imap_host"]
    port = int(inbox_row["imap_port"])
    email_addr = inbox_row["email_address"]
    last_seen_uid = int(inbox_row.get("last_seen_uid") or 0)
    retention_days = int(inbox_row.get("retention_days") or 30)
    mask_pii = bool(inbox_row.get("mask_pii_default", 1))

    app_password = decrypt_secret(inbox_row["encrypted_app_password"])
    ctx = ssl.create_default_context()
    processed = 0

    try:
        conn = imaplib.IMAP4_SSL(host, port, ssl_context=ctx, timeout=15)
        try:
            conn.login(email_addr, app_password)
            conn.select("INBOX", readonly=True)
            start_uid = max(1, last_seen_uid + 1)
            typ, data = conn.uid("search", None, f"UID {start_uid}:*")
            new_uids: list[int] = []
            if typ == "OK" and data and data[0]:
                for token in data[0].split():
                    if token.isdigit():
                        uid_num = int(token)
                        if uid_num > last_seen_uid:
                            new_uids.append(uid_num)

            new_uids.sort()
            # Cap single poll batch to 5 newest emails to protect memory on free tier
            if len(new_uids) > 5:
                new_uids = new_uids[-5:]

            max_uid = last_seen_uid
            for uid_num in new_uids:
                ftyp, fdata = conn.uid("fetch", str(uid_num), "(BODY.PEEK[])")
                if ftyp == "OK" and fdata:
                    raw_bytes: bytes | None = None
                    for item in fdata:
                        if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], (bytes, bytearray)):
                            raw_bytes = bytes(item[1])
                            break
                    if raw_bytes:
                        run_analysis_pipeline(
                            raw_bytes,
                            source_mode="live_imap",
                            mask_pii=mask_pii,
                            retention_days=retention_days,
                        )
                        processed += 1
                max_uid = max(max_uid, uid_num)

            database.update_inbox_sync_state(
                inbox_id,
                last_seen_uid=max_uid,
                status="connected",
                clear_error=True,
            )
            return {"status": "ok", "processed": processed, "last_seen_uid": max_uid}
        finally:
            try:
                conn.logout()
            except Exception:
                pass
    except Exception as exc:
        err_msg = _humanize_imap_error(exc, provider)
        logger.warning("IMAP poll error for %s: %s", email_addr, err_msg)
        database.update_inbox_sync_state(inbox_id, status="error", last_error=err_msg)
        return {"status": "error", "processed": processed, "error": err_msg}


class ImapWatcherService:
    """Manages background asyncio polling loop and immediate poll triggers."""

    def __init__(self) -> None:
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._wake_event = asyncio.Event()
        self._poll_lock = asyncio.Lock()

    def start(self) -> None:
        if not settings.ENABLE_IMAP_POLLING:
            logger.info("IMAP polling disabled by ENABLE_IMAP_POLLING=false.")
            return
        if self._task is None or self._task.done():
            self._stop_event.clear()
            self._task = asyncio.create_task(self._loop(), name="imap_watcher_loop")

    async def stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    def trigger_wake(self) -> None:
        self._wake_event.set()

    async def poll_now(self) -> dict[str, Any]:
        inbox = database.get_active_inbox()
        if not inbox:
            return {"status": "no_inbox", "processed": 0}
        async with self._poll_lock:
            return await asyncio.to_thread(poll_inbox_once_sync, inbox)

    async def _loop(self) -> None:
        while not self._stop_event.is_set():
            interval = 10
            try:
                inbox = database.get_active_inbox()
                if inbox and inbox.get("status") != "paused":
                    interval = max(5, int(inbox.get("scan_interval_seconds") or 10))
                    async with self._poll_lock:
                        await asyncio.to_thread(poll_inbox_once_sync, inbox)
                else:
                    cfg = database.get_app_settings()
                    interval = max(5, int(cfg.get("scan_interval_seconds") or 10))
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning("IMAP loop iteration error: %s", exc)

            try:
                await asyncio.wait_for(self._wake_event.wait(), timeout=interval)
                self._wake_event.clear()
            except asyncio.TimeoutError:
                pass


imap_watcher = ImapWatcherService()
