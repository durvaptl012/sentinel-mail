"""Layer 3 Engine C: SSRF-safe link unwrapper, OpenCV QR scanner, VirusTotal, AbuseIPDB, urlscan.io."""

from __future__ import annotations

import base64
import io
import logging
import re
import time
from typing import Any
from urllib.parse import parse_qs, urljoin, urlparse

import cv2
import httpx
import numpy as np
from PIL import Image

from config import settings
from security import is_demo_synthetic_url, is_safe_public_url

logger = logging.getLogger("sentinel_mail.payload")

_SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "ow.ly", "is.gd", "cutt.ly", "goo.gl", "tiny.cc", "shorturl.at"
}
_SUSPICIOUS_URL_KEYWORDS = (
    "login", "signin", "verify", "update", "secure", "pay-now", "payment", "invoice",
    "kyc", "account", "bank", "upi", "wallet", "reset", "confirm", "portal",
)
_IP_URL_RE = re.compile(r"^https?://\d{1,3}(?:\.\d{1,3}){3}(?:[:/]|$)", re.IGNORECASE)


def _check_url_heuristics(url: str, redirect_chain: list[str]) -> tuple[bool, list[str]]:
    flags: list[str] = []
    lower = url.lower()

    if lower.startswith("upi://"):
        flags.append("UPI payment URI trap")
        return True, flags

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()

    if host in _SHORTENER_DOMAINS:
        flags.append(f"URL shortener ({host}) hides final destination")
    if "@" in (parsed.netloc or ""):
        flags.append("Obfuscated '@' credential trick in URL")
    if _IP_URL_RE.match(url):
        flags.append("Raw IP address used instead of domain name")
    if len(redirect_chain) > 1:
        flags.append(f"Redirected across {len(redirect_chain) - 1} hop(s)")
    if any(kw in lower for kw in _SUSPICIOUS_URL_KEYWORDS):
        flags.append("Contains high-risk phishing/payment keywords")
    if any(host.endswith(tld) for tld in (".xyz", ".top", ".ru", ".click", ".zip", ".tk", ".buzz")):
        flags.append("Uses high-risk TLD")

    return len(flags) > 0, flags


def unwrap_url_safely(url: str, max_hops: int = 5) -> dict[str, Any]:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    is_shortened = host in _SHORTENER_DOMAINS

    if url.lower().startswith("upi://"):
        is_susp, flags = _check_url_heuristics(url, [url])
        return {
            "original_url": url,
            "final_url": url,
            "domain": "upi-payment-uri",
            "redirect_chain": [url],
            "is_shortened": False,
            "is_suspicious": is_susp,
            "flags": flags,
            "virustotal": {"status": "not_applicable", "positives": 0, "total": 0},
            "demo_simulated": is_demo_synthetic_url(url),
        }

    if is_demo_synthetic_url(url):
        simulated_final = url if "pay-now" in url else url
        chain = [url]
        is_susp, flags = _check_url_heuristics(url, chain)
        if "Synthetic demo threat link" not in flags and is_susp:
            flags.append("Synthetic demo link (outbound fetch safely skipped)")
        return {
            "original_url": url,
            "final_url": simulated_final,
            "domain": host,
            "redirect_chain": chain,
            "is_shortened": is_shortened,
            "is_suspicious": is_susp,
            "flags": flags,
            "virustotal": {"status": "demo_skipped", "positives": 0, "total": 0},
            "demo_simulated": True,
        }

    chain = [url]
    current = url
    blocked_reason: str | None = None

    for _ in range(max_hops):
        safe, reason = is_safe_public_url(current)
        if not safe:
            blocked_reason = reason
            break
        try:
            with httpx.Client(follow_redirects=False, timeout=4.0) as client:
                resp = client.head(current, headers={"User-Agent": "SentinelMail-Scanner/1.0"})
                if resp.status_code in {301, 302, 303, 307, 308} and resp.headers.get("location"):
                    nxt = urljoin(current, resp.headers["location"].strip())
                    if nxt in chain:
                        break
                    chain.append(nxt)
                    current = nxt
                else:
                    break
        except Exception:
            break

    final_parsed = urlparse(current)
    final_host = (final_parsed.hostname or host).lower()
    is_susp, flags = _check_url_heuristics(current, chain)
    if blocked_reason:
        flags.append(f"SSRF Guard: {blocked_reason}")
        is_susp = True

    vt = check_virustotal_url(current)
    if vt.get("positives", 0) > 0:
        is_susp = True
        flags.append(f"VirusTotal flagged by {vt['positives']} engine(s)")

    return {
        "original_url": url,
        "final_url": current,
        "domain": final_host,
        "redirect_chain": chain,
        "is_shortened": is_shortened,
        "is_suspicious": is_susp,
        "flags": flags,
        "virustotal": vt,
        "demo_simulated": False,
    }


def check_virustotal_url(url: str) -> dict[str, Any]:
    if not settings.VIRUSTOTAL_API_KEY:
        return {"status": "not_configured", "positives": 0, "total": 0}
    if is_demo_synthetic_url(url) or url.lower().startswith("upi://"):
        return {"status": "skipped", "positives": 0, "total": 0}
    try:
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        with httpx.Client(timeout=5.0) as client:
            resp = client.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
            )
            if resp.status_code == 200:
                stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                malicious = int(stats.get("malicious", 0))
                suspicious = int(stats.get("suspicious", 0))
                total = sum(int(v) for v in stats.values() if isinstance(v, int))
                return {"status": "checked", "positives": malicious + suspicious, "total": total}
            return {"status": f"http_{resp.status_code}", "positives": 0, "total": 0}
    except Exception as exc:
        logger.debug("VirusTotal URL check failed: %s", exc)
        return {"status": "error", "positives": 0, "total": 0}


def check_virustotal_hash(sha256_hash: str) -> dict[str, Any]:
    if not settings.VIRUSTOTAL_API_KEY or not sha256_hash:
        return {"status": "not_configured", "positives": 0, "total": 0}
    try:
        with httpx.Client(timeout=5.0) as client:
            resp = client.get(
                f"https://www.virustotal.com/api/v3/files/{sha256_hash}",
                headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
            )
            if resp.status_code == 200:
                stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                malicious = int(stats.get("malicious", 0))
                suspicious = int(stats.get("suspicious", 0))
                total = sum(int(v) for v in stats.values() if isinstance(v, int))
                return {"status": "checked", "positives": malicious + suspicious, "total": total}
            return {"status": f"http_{resp.status_code}", "positives": 0, "total": 0}
    except Exception:
        return {"status": "error", "positives": 0, "total": 0}


def check_abuseipdb(ip_str: str, is_demo: bool) -> dict[str, Any]:
    if not ip_str:
        return {"status": "no_ip", "abuse_confidence_score": 0, "total_reports": 0}
    if is_demo:
        return {"status": "demo_simulated", "abuse_confidence_score": 82 if ip_str == "198.51.100.23" else 5, "total_reports": 19 if ip_str == "198.51.100.23" else 0}
    if not settings.ABUSEIPDB_API_KEY:
        return {"status": "not_configured", "abuse_confidence_score": 0, "total_reports": 0}
    try:
        with httpx.Client(timeout=5.0) as client:
            resp = client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip_str, "maxAgeInDays": "90"},
                headers={"Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json"},
            )
            if resp.status_code == 200:
                data = resp.json().get("data", {})
                return {
                    "status": "checked",
                    "abuse_confidence_score": int(data.get("abuseConfidenceScore", 0)),
                    "total_reports": int(data.get("totalReports", 0)),
                }
            return {"status": f"http_{resp.status_code}", "abuse_confidence_score": 0, "total_reports": 0}
    except Exception:
        return {"status": "error", "abuse_confidence_score": 0, "total_reports": 0}


# --- QR Code Scanner (opencv-python-headless + Pillow) ---

def _make_safe_thumbnail(pil_img: Image.Image) -> str | None:
    try:
        thumb = pil_img.convert("RGB")
        thumb.thumbnail((240, 240))
        buf = io.BytesIO()
        thumb.save(buf, format="PNG")
        b64 = base64.b64encode(buf.getvalue()).decode("ascii")
        return f"data:image/png;base64,{b64}"
    except Exception:
        return None


def _decode_qr_from_bytes(image_bytes: bytes) -> tuple[list[str], str | None, str]:
    """Validate image with Pillow, decode QR codes with OpenCV, return (payloads, thumbnail_data_uri, status)."""
    try:
        pil_img = Image.open(io.BytesIO(image_bytes))
        pil_img.verify()
        pil_img = Image.open(io.BytesIO(image_bytes))
    except Exception:
        return [], None, "decode_warning"

    thumbnail_uri = _make_safe_thumbnail(pil_img)

    try:
        rgb_img = pil_img.convert("RGB")
        np_arr = np.array(rgb_img)
        bgr_img = cv2.cvtColor(np_arr, cv2.COLOR_RGB2BGR)
        detector = cv2.QRCodeDetector()

        decoded_items: list[str] = []
        ok, texts, _, _ = detector.detectAndDecodeMulti(bgr_img)
        if ok and texts:
            decoded_items.extend([t.strip() for t in texts if t and t.strip()])

        if not decoded_items:
            single_text, _, _ = detector.detectAndDecode(bgr_img)
            if single_text and single_text.strip():
                decoded_items.append(single_text.strip())

        if not decoded_items:
            # Grayscale + Otsu thresholding fallback for low-contrast QR images
            gray = cv2.cvtColor(bgr_img, cv2.COLOR_BGR2GRAY)
            _, thresh = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
            ok2, texts2, _, _ = detector.detectAndDecodeMulti(thresh)
            if ok2 and texts2:
                decoded_items.extend([t.strip() for t in texts2 if t and t.strip()])
            if not decoded_items:
                single2, _, _ = detector.detectAndDecode(thresh)
                if single2 and single2.strip():
                    decoded_items.append(single2.strip())

        unique_items = list(dict.fromkeys(decoded_items))
        if unique_items:
            return unique_items, thumbnail_uri, "decoded"
        return [], thumbnail_uri, "no_qr_found"
    except Exception as exc:
        logger.debug("QR decode warning: %s", exc)
        return [], thumbnail_uri, "decode_warning"


def _analyze_qr_payload(raw_payload: str) -> dict[str, Any]:
    lower = raw_payload.lower()
    is_upi = lower.startswith("upi://")
    is_url = lower.startswith(("http://", "https://"))
    flags: list[str] = []
    suspicious = False
    domain = ""
    upi_details: dict[str, str] = {}

    if is_upi:
        suspicious = True
        parsed = urlparse(raw_payload)
        qs = parse_qs(parsed.query)
        upi_details = {
            "payee_vpa": (qs.get("pa") or [""])[0],
            "payee_name": (qs.get("pn") or [""])[0],
            "amount": (qs.get("am") or [""])[0],
        }
        flags.append("QR encodes a UPI payment/collect URI — scanning & entering PIN sends money!")
        if "example" in lower or "verify" in lower or "urgent" in lower:
            flags.append("Suspicious verification/urgency label inside UPI QR payload")
    elif is_url:
        parsed = urlparse(raw_payload)
        domain = (parsed.hostname or "").lower()
        is_susp, u_flags = _check_url_heuristics(raw_payload, [raw_payload])
        suspicious = is_susp or True  # QR-embedded links in emails are elevated risk
        flags.extend(u_flags or ["Hidden URL embedded inside QR code image"])
    else:
        flags.append("Decoded text payload inside QR code")

    return {
        "payload": raw_payload,
        "kind": "upi_payment" if is_upi else ("url" if is_url else "text"),
        "domain": domain,
        "upi_details": upi_details,
        "is_suspicious": suspicious,
        "flags": flags,
        "virustotal": check_virustotal_url(raw_payload) if is_url else {"status": "not_applicable", "positives": 0, "total": 0},
    }


def analyze_payloads(
    urls: list[str],
    attachments: list[dict[str, Any]],
    origin_ip: str,
    is_demo_email: bool,
) -> dict[str, Any]:
    analyzed_urls = [unwrap_url_safely(u) for u in urls[:15]]

    clean_attachments: list[dict[str, Any]] = []
    qr_results: list[dict[str, Any]] = []

    for att in attachments:
        raw_bytes = att.get("_raw_bytes", b"")
        vt_att = check_virustotal_hash(att["sha256"]) if att.get("is_risky_extension") else {"status": "skipped", "positives": 0, "total": 0}
        att_entry = {
            "filename": att["filename"],
            "content_type": att["content_type"],
            "size_bytes": att["size_bytes"],
            "sha256": att["sha256"],
            "is_inline": att["is_inline"],
            "is_image": att["is_image"],
            "is_risky_extension": att["is_risky_extension"],
            "risk_reason": att["risk_reason"],
            "virustotal": vt_att,
        }
        clean_attachments.append(att_entry)

        if att.get("is_image") and raw_bytes:
            payloads, thumb_uri, status = _decode_qr_from_bytes(raw_bytes)
            if payloads:
                for p in payloads:
                    analyzed_qr = _analyze_qr_payload(p)
                    qr_results.append(
                        {
                            "filename": att["filename"],
                            "status": status,
                            "thumbnail_data_uri": thumb_uri,
                            **analyzed_qr,
                        }
                    )

    abuseipdb = check_abuseipdb(origin_ip, is_demo=is_demo_email)

    return {
        "urls": analyzed_urls,
        "attachments": clean_attachments,
        "qr_codes": qr_results,
        "abuseipdb": abuseipdb,
    }


# --- On-Demand urlscan.io Safe Webpage Preview ---

def run_urlscan(url: str) -> dict[str, Any]:
    if is_demo_synthetic_url(url):
        return {
            "status": "unavailable",
            "reason": "Synthetic .example demo link cannot be scanned on public urlscan.io. Upload a real suspicious URL or set URLSCAN_API_KEY in backend/.env for live previews.",
            "screenshot_url": None,
            "report_url": None,
        }

    safe, reason = is_safe_public_url(url)
    if not safe:
        return {
            "status": "blocked",
            "reason": f"SSRF Guard blocked URL: {reason}",
            "screenshot_url": None,
            "report_url": None,
        }

    if not settings.URLSCAN_API_KEY:
        return {
            "status": "unavailable",
            "reason": "Remote sandbox screenshot standby — URL unwrapped safely above; live capture activates when urlscan sandbox is linked.",
            "screenshot_url": None,
            "report_url": None,
        }

    headers = {"API-Key": settings.URLSCAN_API_KEY, "Content-Type": "application/json"}
    try:
        with httpx.Client(timeout=10.0) as client:
            submit_resp = client.post(
                "https://urlscan.io/api/v1/scan/",
                headers=headers,
                json={"url": url, "visibility": "unlisted"},
            )
            if submit_resp.status_code == 429:
                return {
                    "status": "unavailable",
                    "reason": "urlscan.io rate limit reached. Please try again in a minute.",
                    "screenshot_url": None,
                    "report_url": None,
                }
            if submit_resp.status_code >= 400:
                return {
                    "status": "unavailable",
                    "reason": f"urlscan.io rejected scan ({submit_resp.status_code}).",
                    "screenshot_url": None,
                    "report_url": None,
                }
            uuid = submit_resp.json().get("uuid")
            if not uuid:
                return {
                    "status": "unavailable",
                    "reason": "urlscan.io did not return a scan UUID.",
                    "screenshot_url": None,
                    "report_url": None,
                }

            result_url = f"https://urlscan.io/api/v1/result/{uuid}/"
            for _ in range(10):
                time.sleep(2.5)
                poll_resp = client.get(result_url, headers={"API-Key": settings.URLSCAN_API_KEY})
                if poll_resp.status_code == 200:
                    data = poll_resp.json()
                    verdicts = data.get("verdicts", {}).get("overall", {})
                    return {
                        "status": "ready",
                        "uuid": uuid,
                        "screenshot_url": f"https://urlscan.io/screenshots/{uuid}.png",
                        "report_url": f"https://urlscan.io/result/{uuid}/",
                        "malicious": bool(verdicts.get("malicious", False)),
                        "score": verdicts.get("score", 0),
                    }

            return {
                "status": "pending",
                "uuid": uuid,
                "reason": "Screenshot is still rendering remotely. Check the urlscan report link shortly.",
                "screenshot_url": f"https://urlscan.io/screenshots/{uuid}.png",
                "report_url": f"https://urlscan.io/result/{uuid}/",
            }
    except Exception as exc:
        logger.debug("urlscan error: %s", exc)
        return {
            "status": "unavailable",
            "reason": "urlscan.io timed out or could not be reached.",
            "screenshot_url": None,
            "report_url": None,
        }
