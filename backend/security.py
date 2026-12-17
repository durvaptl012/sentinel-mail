"""Security helpers: Fernet encryption, SHA-256 Chain-of-Custody, PII masking, and SSRF guard."""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import logging
import re
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken

from config import settings

logger = logging.getLogger("sentinel_mail.security")

IST_TZ = timezone(timedelta(hours=5, minutes=30))
_CACHED_FERNET: Fernet | None = None

DEMO_SYNTHETIC_DOMAINS = ("example", "example.com", "example.org", "example.net")


def _load_or_create_fernet_key() -> bytes:
    if settings.ENCRYPTION_KEY:
        key_bytes = settings.ENCRYPTION_KEY.encode("utf-8")
        # Validate format
        Fernet(key_bytes)
        return key_bytes

    local_key_path: Path = settings.BASE_DIR / ".local_key"
    if local_key_path.exists():
        stored = local_key_path.read_text(encoding="utf-8").strip()
        if stored:
            key_bytes = stored.encode("utf-8")
            Fernet(key_bytes)
            return key_bytes

    generated = Fernet.generate_key()
    try:
        local_key_path.write_text(generated.decode("utf-8"), encoding="utf-8")
    except OSError as exc:
        logger.warning("Could not persist .local_key (%s); using ephemeral key.", exc)
    logger.warning(
        "ENCRYPTION_KEY is not set in environment; generated/loaded local key in .local_key. "
        "Set ENCRYPTION_KEY in backend/.env for persistent production deployments."
    )
    return generated


def get_fernet() -> Fernet:
    global _CACHED_FERNET
    if _CACHED_FERNET is None:
        _CACHED_FERNET = Fernet(_load_or_create_fernet_key())
    return _CACHED_FERNET


def encrypt_secret(plaintext: str) -> str:
    if not plaintext:
        return ""
    token = get_fernet().encrypt(plaintext.encode("utf-8"))
    return token.decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    if not ciphertext:
        return ""
    try:
        return get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("Stored credentials could not be decrypted with current encryption key.") from exc


def compute_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def utc_and_ist_timestamps(dt: datetime | None = None) -> dict[str, str]:
    now_utc = (dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
    now_ist = now_utc.astimezone(IST_TZ)
    return {
        "utc_iso": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ist_iso": now_ist.strftime("%Y-%m-%d %H:%M:%S IST (UTC+05:30)"),
    }


def sanitize_filename(filename: str | None) -> str:
    if not filename:
        return "unnamed_attachment"
    base = Path(filename).name
    cleaned = re.sub(r"[^A-Za-z0-9._\- ]+", "_", base).strip()
    return cleaned[:180] or "unnamed_attachment"


# --- Regex PII Masking Engine (Lightweight, Zero Heavy NLP Dependencies) ---

_PAN_RE = re.compile(r"\b([A-Z]{2})([A-Z]{3}\d{2})(\d{2}[A-Z])\b")
_AADHAAR_RE = re.compile(r"(?<!\d)(\d{4})([\s\-]?)(\d{4})\2(\d{4})(?!\d)")
_CARD_RE = re.compile(r"(?<!\d)(?:\d{4}[\s\-]?){3}(\d{4})(?!\d)")
_ACCOUNT_CTX_RE = re.compile(
    r"(\b(?:account|acct|a/c|bank\s*account)\s*(?:no\.?|number|#|:)?\s*[:\-]?\s*)(\d{5,14})(\d{4})\b",
    re.IGNORECASE,
)
_OTP_RE = re.compile(
    r"(\b(?:otp|one[\s\-]*time\s*password|verification\s*code|passcode|pin)\b(?:\s*(?:is|:|=|-|code))*\s*)(\d{4,8})\b",
    re.IGNORECASE,
)
_INTL_PHONE_RE = re.compile(
    r"(\+\d{1,3}[\s\-]?)(\d{2})([\d\s\-]{4,9})(\d{2})(?!\d)"
)
_IN_PHONE_RE = re.compile(r"(?<!\d)([6-9]\d)(\d{6})(\d{2})(?!\d)")
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+\-]+)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b")


def _mask_email_match(match: re.Match[str], preserve_domains: set[str], target_emails: set[str]) -> str:
    local, domain = match.group(1), match.group(2)
    full = f"{local}@{domain}".lower()
    dom_lower = domain.lower()
    if dom_lower in preserve_domains and full not in target_emails:
        return match.group(0)
    if len(local) <= 2:
        masked_local = local[0] + "*" * max(1, len(local) - 1)
    else:
        masked_local = local[:2] + "*" * min(6, len(local) - 2)
    return f"{masked_local}@{domain}"


def mask_pii_text(
    text: str,
    extra_emails: list[str] | None = None,
    preserve_domains: set[str] | None = None,
) -> str:
    if not text:
        return text

    preserved = {d.lower() for d in (preserve_domains or set()) if d}
    targets = {e.lower() for e in (extra_emails or []) if e}

    out = text

    # 1. OTP codes
    out = _OTP_RE.sub(lambda m: f"{m.group(1)}{'X' * len(m.group(2))}", out)

    # 2. PAN numbers (e.g., ABCDE1234F -> ABXXXXX34F)
    out = _PAN_RE.sub(lambda m: f"{m.group(1)}XXXXX{m.group(3)}", out)

    # 3. Credit/Debit cards (16 digits -> XXXX XXXX XXXX 4444)
    def _mask_card(m: re.Match[str]) -> str:
        raw = m.group(0)
        sep = " " if " " in raw else ("-" if "-" in raw else "")
        return f"XXXX{sep}XXXX{sep}XXXX{sep}{m.group(1)}"

    out = _CARD_RE.sub(_mask_card, out)

    # 4. Aadhaar-like 12-digit IDs (1234 5678 9012 -> XXXX XXXX 9012)
    out = _AADHAAR_RE.sub(lambda m: f"XXXX{m.group(2)}XXXX{m.group(2)}{m.group(4)}", out)

    # 5. Bank account numbers with context
    out = _ACCOUNT_CTX_RE.sub(lambda m: f"{m.group(1)}{'X' * len(m.group(2))}{m.group(3)}", out)

    # 6. International phone numbers (e.g. +91-98765-43210 -> +91-98XXXXXX10)
    def _mask_intl(m: re.Match[str]) -> str:
        mid_len = len(re.sub(r"\D", "", m.group(3)))
        return f"{m.group(1)}{m.group(2)}{'X' * max(4, mid_len)}{m.group(4)}"

    out = _INTL_PHONE_RE.sub(_mask_intl, out)

    # 7. Indian 10-digit phone numbers (9876543210 -> 98XXXXXX10)
    out = _IN_PHONE_RE.sub(lambda m: f"{m.group(1)}XXXXXX{m.group(3)}", out)

    # 8. Victim / personal emails
    out = _EMAIL_RE.sub(lambda m: _mask_email_match(m, preserved, targets), out)

    return out


def apply_pii_mask_to_result(result: dict, mask_pii: bool) -> dict:
    """Return a copy of the analysis payload with PII masked if mask_pii is True."""
    cloned = copy.deepcopy(result)
    cloned["pii_masked"] = bool(mask_pii)
    if not mask_pii:
        return cloned

    meta = cloned.get("metadata", {})
    recipient = meta.get("recipient_email") or ""
    extra_emails = [recipient] if recipient else []

    # Preserve attacker domains in IOC tables, mask victim/recipient & personal info in prose
    sender_domain = (meta.get("sender_domain") or "").lower()
    preserve_domains: set[str] = set()
    if sender_domain and sender_domain not in {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com"}:
        preserve_domains.add(sender_domain)

    if recipient:
        meta["recipient_email_display"] = mask_pii_text(recipient, extra_emails=extra_emails)
    else:
        meta["recipient_email_display"] = ""

    body_text = cloned.get("body_text", "")
    cloned["body_text"] = mask_pii_text(body_text, extra_emails=extra_emails, preserve_domains=preserve_domains)

    if cloned.get("body_preview"):
        cloned["body_preview"] = mask_pii_text(
            cloned["body_preview"], extra_emails=extra_emails, preserve_domains=preserve_domains
        )

    ai_section = cloned.get("ai_analysis", {})
    if ai_section.get("translation_summary"):
        ai_section["translation_summary"] = mask_pii_text(
            ai_section["translation_summary"], extra_emails=extra_emails, preserve_domains=preserve_domains
        )
    for hl in ai_section.get("xray_highlights", []):
        if hl.get("phrase"):
            hl["phrase"] = mask_pii_text(
                hl["phrase"], extra_emails=extra_emails, preserve_domains=preserve_domains
            )
        if hl.get("explanation"):
            hl["explanation"] = mask_pii_text(
                hl["explanation"], extra_emails=extra_emails, preserve_domains=preserve_domains
            )

    simple = cloned.get("simple_view", {})
    if simple.get("reasons"):
        simple["reasons"] = [
            mask_pii_text(r, extra_emails=extra_emails, preserve_domains=preserve_domains)
            for r in simple["reasons"]
        ]

    return cloned


# --- SSRF Guard & Safe URL Validation ---

_RFC5737_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]


def is_demo_synthetic_url(url: str) -> bool:
    try:
        parsed = urlparse(url.strip())
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return False
        return any(host == d or host.endswith(f".{d}") for d in DEMO_SYNTHETIC_DOMAINS)
    except Exception:
        return False


def _is_forbidden_ip(ip_str: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if any(ip_obj in net for net in _RFC5737_NETS):
        return True
    return False


def is_safe_public_url(url: str) -> tuple[bool, str]:
    """Validate scheme and resolve DNS to block localhost/private/link-local/reserved IPs (SSRF Guard)."""
    try:
        parsed = urlparse(url.strip())
    except Exception:
        return False, "Malformed URL"

    if parsed.scheme.lower() not in {"http", "https"}:
        return False, f"Blocked non-HTTP(S) scheme: {parsed.scheme or 'none'}"

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "Missing hostname"

    if host in {"localhost", "localhost.localdomain"} or host.endswith((".local", ".internal", ".localhost")):
        return False, f"Blocked internal hostname: {host}"

    # Direct IP literal check
    try:
        if _is_forbidden_ip(host):
            return False, f"Blocked private/reserved IP address: {host}"
        return True, "ok"
    except ValueError:
        pass

    # Resolve DNS and check every returned IP
    try:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return False, f"DNS resolution failed for {host}"
    except Exception as exc:
        return False, f"DNS check error: {exc}"

    if not infos:
        return False, f"No DNS records resolved for {host}"

    for info in infos:
        sockaddr = info[4]
        ip_addr = sockaddr[0]
        # Strip IPv6 zone index if present
        ip_clean = ip_addr.split("%")[0]
        try:
            if _is_forbidden_ip(ip_clean):
                return False, f"Blocked DNS resolution to private/reserved IP: {ip_clean}"
        except ValueError:
            return False, f"Invalid resolved IP: {ip_clean}"

    return True, "ok"
