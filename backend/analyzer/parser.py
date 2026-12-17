"""Layer 2: Safe RFC 5322 email parser, HTML text extractor, URL & attachment unpacker."""

from __future__ import annotations

import email
import email.policy
import re
from email.header import decode_header
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from typing import Any

from security import compute_sha256_bytes, sanitize_filename

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse",
    ".wsf", ".hta", ".iso", ".img", ".xlsm", ".docm", ".pptm",
    ".html", ".htm", ".lnk", ".msi", ".dll", ".jar",
}

URL_REGEX = re.compile(
    r"(?:https?://|upi://)[^\s<>\"'\)\]]+",
    re.IGNORECASE,
)


class _SafeHTMLTextExtractor(HTMLParser):
    """Strip scripts/styles and safely extract readable text and href links from HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._chunks: list[str] = []
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in {"script", "style", "noscript", "iframe", "object", "embed"}:
            self._skip_depth += 1
            return
        if t in {"br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4"}:
            self._chunks.append("\n")
        if t == "a":
            for k, v in attrs:
                if k.lower() == "href" and v:
                    cleaned = v.strip()
                    if cleaned.lower().startswith(("http://", "https://", "upi://")):
                        self.links.append(cleaned)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in {"script", "style", "noscript", "iframe", "object", "embed"} and self._skip_depth > 0:
            self._skip_depth -= 1
        elif t in {"p", "div", "li", "tr"}:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data:
            self._chunks.append(data)

    def get_text(self) -> str:
        raw = "".join(self._chunks)
        lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw.splitlines()]
        compact = "\n".join(ln for ln in lines if ln)
        return compact


def _decode_mime_header(value: str | None) -> str:
    if not value:
        return ""
    parts: list[str] = []
    for chunk, charset in decode_header(value):
        if isinstance(chunk, bytes):
            enc = charset or "utf-8"
            try:
                parts.append(chunk.decode(enc, errors="replace"))
            except LookupError:
                parts.append(chunk.decode("utf-8", errors="replace"))
        else:
            parts.append(str(chunk))
    return "".join(parts).strip()


def _extract_email_tuple(raw_header: str | None) -> tuple[str, str, str]:
    """Return (display_name, email_address, domain)."""
    decoded = _decode_mime_header(raw_header)
    disp, addr = parseaddr(decoded)
    addr_clean = addr.strip().lower()
    domain = addr_clean.split("@", 1)[1] if "@" in addr_clean else ""
    return disp.strip(), addr_clean, domain


def _has_double_extension(filename: str) -> bool:
    lower = filename.lower()
    parts = lower.split(".")
    if len(parts) < 3:
        return False
    last_ext = f".{parts[-1]}"
    prev_ext = f".{parts[-2]}"
    decoy_exts = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"}
    return prev_ext in decoy_exts and last_ext in RISKY_EXTENSIONS


def parse_raw_email(raw_bytes: bytes) -> dict[str, Any]:
    """Parse raw RFC 5322 email bytes strictly as passive data."""
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)

    subject = _decode_mime_header(msg.get("Subject")) or "(No Subject)"
    sender_display, sender_email, sender_domain = _extract_email_tuple(msg.get("From"))
    _, reply_to_email, reply_to_domain = _extract_email_tuple(msg.get("Reply-To"))
    _, return_path_email, return_path_domain = _extract_email_tuple(msg.get("Return-Path"))

    to_addrs = getaddresses([_decode_mime_header(v) for v in msg.get_all("To", [])])
    cc_addrs = getaddresses([_decode_mime_header(v) for v in msg.get_all("Cc", [])])
    recipient_email = (to_addrs[0][1] or "").strip().lower() if to_addrs else ""
    all_recipients = [a.strip().lower() for _, a in (to_addrs + cc_addrs) if a]

    email_date = _decode_mime_header(msg.get("Date"))
    message_id = _decode_mime_header(msg.get("Message-ID"))

    received_headers = [_decode_mime_header(h) for h in msg.get_all("Received", [])]
    auth_results = [_decode_mime_header(h) for h in msg.get_all("Authentication-Results", [])]
    received_spf = [_decode_mime_header(h) for h in msg.get_all("Received-SPF", [])]
    dkim_signatures = [_decode_mime_header(h) for h in msg.get_all("DKIM-Signature", [])]

    plain_parts: list[str] = []
    html_parts: list[str] = []
    html_links: list[str] = []
    attachments: list[dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = (part.get_content_type() or "application/octet-stream").lower()
            disp = (part.get_content_disposition() or "").lower()
            raw_fname = part.get_filename()
            fname = sanitize_filename(_decode_mime_header(raw_fname)) if raw_fname else ""
            content_id = _decode_mime_header(part.get("Content-ID")).strip("<>")

            payload = part.get_payload(decode=True)
            if payload is None:
                text_val = part.get_content()
                payload = text_val.encode("utf-8", errors="replace") if isinstance(text_val, str) else b""

            if disp == "attachment" or fname or ctype.startswith("image/"):
                # Still extract text if it's inline text without filename
                if ctype in {"text/plain", "text/html"} and not fname and disp != "attachment":
                    pass
                else:
                    ext = f".{fname.rsplit('.', 1)[-1].lower()}" if "." in fname else ""
                    is_risky = ext in RISKY_EXTENSIONS or _has_double_extension(fname)
                    attachments.append(
                        {
                            "filename": fname or f"inline_{len(attachments) + 1}.{ctype.split('/')[-1]}",
                            "content_type": ctype,
                            "size_bytes": len(payload),
                            "sha256": compute_sha256_bytes(payload),
                            "is_inline": disp == "inline" or bool(content_id),
                            "is_image": ctype.startswith("image/"),
                            "is_risky_extension": is_risky,
                            "risk_reason": (
                                f"Potentially dangerous attachment extension ({ext or 'double extension'})"
                                if is_risky
                                else None
                            ),
                            "_raw_bytes": payload,  # stripped before DB persistence
                        }
                    )
                    if disp == "attachment":
                        continue

            charset = part.get_content_charset() or "utf-8"
            try:
                decoded_text = payload.decode(charset, errors="replace")
            except LookupError:
                decoded_text = payload.decode("utf-8", errors="replace")

            if ctype == "text/plain":
                plain_parts.append(decoded_text)
            elif ctype == "text/html":
                html_parts.append(decoded_text)
    else:
        ctype = (msg.get_content_type() or "text/plain").lower()
        payload = msg.get_payload(decode=True) or b""
        charset = msg.get_content_charset() or "utf-8"
        try:
            decoded_text = payload.decode(charset, errors="replace")
        except LookupError:
            decoded_text = payload.decode("utf-8", errors="replace")
        if ctype == "text/html":
            html_parts.append(decoded_text)
        else:
            plain_parts.append(decoded_text)

    for html_str in html_parts:
        extractor = _SafeHTMLTextExtractor()
        extractor.feed(html_str)
        extractor.close()
        html_links.extend(extractor.links)
        if not plain_parts:
            extracted = extractor.get_text()
            if extracted:
                plain_parts.append(extracted)

    body_text = "\n\n".join(p.strip() for p in plain_parts if p.strip()).strip()
    if not body_text and html_parts:
        extractor = _SafeHTMLTextExtractor()
        extractor.feed("\n".join(html_parts))
        extractor.close()
        body_text = extractor.get_text()

    # Collect unique URLs from body text + HTML hrefs
    raw_urls: list[str] = []
    for match in URL_REGEX.findall(body_text):
        cleaned = match.rstrip(".,;:!?\"'")
        raw_urls.append(cleaned)
    raw_urls.extend(html_links)

    seen_urls: set[str] = set()
    unique_urls: list[str] = []
    for u in raw_urls:
        if u not in seen_urls:
            seen_urls.add(u)
            unique_urls.append(u)

    return {
        "metadata": {
            "subject": subject,
            "sender_display": sender_display,
            "sender_email": sender_email,
            "sender_domain": sender_domain,
            "reply_to_email": reply_to_email,
            "reply_to_domain": reply_to_domain,
            "return_path": return_path_email,
            "return_path_domain": return_path_domain,
            "recipient_email": recipient_email,
            "all_recipients": all_recipients,
            "email_date": email_date,
            "message_id": message_id,
        },
        "raw_headers": {
            "received": received_headers,
            "authentication_results": auth_results,
            "received_spf": received_spf,
            "dkim_signatures": dkim_signatures,
        },
        "body_text": body_text or "(Empty email body)",
        "urls": unique_urls,
        "attachments": attachments,
    }
