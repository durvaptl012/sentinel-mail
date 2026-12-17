"""Application configuration loader with safe local defaults."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

logger = logging.getLogger("sentinel_mail")


def _parse_bool(val: str | None, default: bool) -> bool:
    if val is None or val.strip() == "":
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _parse_origins(raw: str | None) -> list[str]:
    if not raw or not raw.strip():
        return ["http://localhost:5173", "http://127.0.0.1:5173"]
    origins = []
    for part in raw.split(","):
        cleaned = part.strip().rstrip("/")
        if cleaned:
            origins.append(cleaned)
    return origins or ["http://localhost:5173", "http://127.0.0.1:5173"]


class Settings:
    APP_VERSION: str = "1.0.0"
    BASE_DIR: Path = BASE_DIR
    PROJECT_ROOT: Path = BASE_DIR.parent
    SAMPLE_EMAILS_DIR: Path = PROJECT_ROOT / "sample_emails"

    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "").strip()
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-4-hydrogen").strip() or "gemini-4-hydrogen"
    GEMINI_FALLBACK_MODEL: str = "gemini-3.8-flash"

    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    URLSCAN_API_KEY: str = os.getenv("URLSCAN_API_KEY", "").strip()
    ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "").strip()

    ENCRYPTION_KEY: str = os.getenv("ENCRYPTION_KEY", "").strip()
    ALLOWED_ORIGINS: list[str] = _parse_origins(os.getenv("ALLOWED_ORIGINS"))
    ALLOWED_ORIGIN_REGEX: str | None = os.getenv("ALLOWED_ORIGIN_REGEX", "").strip() or None

    _raw_db_path: str = os.getenv("DATABASE_PATH", "./sentinel_mail.db").strip() or "./sentinel_mail.db"
    DATABASE_PATH: Path = (
        Path(_raw_db_path)
        if Path(_raw_db_path).is_absolute()
        else (BASE_DIR / _raw_db_path).resolve()
    )

    ENABLE_IMAP_POLLING: bool = _parse_bool(os.getenv("ENABLE_IMAP_POLLING"), True)
    MAX_UPLOAD_BYTES: int = 25 * 1024 * 1024  # 25 MB
    DEFAULT_RETENTION_DAYS: int = 30
    DEFAULT_SCAN_INTERVAL: int = 10
    DEFAULT_MASK_PII: bool = True

    @property
    def ai_configured(self) -> bool:
        return bool(self.GEMINI_API_KEY)

    @property
    def virustotal_configured(self) -> bool:
        return bool(self.VIRUSTOTAL_API_KEY)

    @property
    def urlscan_configured(self) -> bool:
        return bool(self.URLSCAN_API_KEY)

    @property
    def abuseipdb_configured(self) -> bool:
        return bool(self.ABUSEIPDB_API_KEY)


settings = Settings()
