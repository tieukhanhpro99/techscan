from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parents[1]


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(slots=True)
class Settings:
    app_access_token: str = field(default_factory=lambda: os.getenv("APP_ACCESS_TOKEN", "").strip())
    database_url: str = field(
        default_factory=lambda: os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR / 'data' / 'history.db'}")
    )
    rules_dir: Path = field(default_factory=lambda: Path(os.getenv("RULES_DIR", str(BASE_DIR / "data" / "rules"))))
    screenshot_dir: Path = field(
        default_factory=lambda: Path(os.getenv("SCREENSHOT_DIR", str(BASE_DIR / "data" / "screenshots")))
    )
    frontend_dist_dir: Path = field(
        default_factory=lambda: Path(os.getenv("FRONTEND_DIST_DIR", str(BASE_DIR / "frontend" / "dist")))
    )
    retention_days: int = field(default_factory=lambda: _env_int("RETENTION_DAYS", 30, minimum=0))
    max_concurrent_browsers: int = field(default_factory=lambda: _env_int("MAX_CONCURRENT_BROWSERS", 2))
    max_concurrent_fast_scans: int = field(default_factory=lambda: _env_int("MAX_CONCURRENT_FAST_SCANS", 5))
    default_proxy_url: str = field(default_factory=lambda: os.getenv("DEFAULT_PROXY_URL", "").strip())
    tier1_timeout: int = field(default_factory=lambda: _env_int("TIER1_TIMEOUT", 10))
    tier2_timeout: int = field(default_factory=lambda: _env_int("TIER2_TIMEOUT", 20))
    tier3_timeout: int = field(default_factory=lambda: _env_int("TIER3_TIMEOUT", 45))
    tier4_timeout: int = field(default_factory=lambda: _env_int("TIER4_TIMEOUT", 90))
    job_timeout: int = field(default_factory=lambda: _env_int("JOB_TIMEOUT", 180))
    max_response_bytes: int = field(default_factory=lambda: _env_int("MAX_RESPONSE_BYTES", 2_097_152))
    max_requests_per_job: int = field(default_factory=lambda: _env_int("MAX_REQUESTS_PER_JOB", 300))
    serve_frontend: bool = field(default_factory=lambda: _env_bool("SERVE_FRONTEND", True))

    def ensure_dirs(self) -> None:
        self.screenshot_dir.mkdir(parents=True, exist_ok=True)
        (self.rules_dir / "community").mkdir(parents=True, exist_ok=True)
        (self.rules_dir / "custom").mkdir(parents=True, exist_ok=True)
        if self.database_url.startswith("sqlite:///"):
            db_path = self.database_url.replace("sqlite:///", "", 1)
            if db_path and db_path != ":memory:":
                Path(db_path).parent.mkdir(parents=True, exist_ok=True)
