"""Configuration loaded from environment variables and the local .env file."""

import os
from pathlib import Path

from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

DATABASE_PATH = BASE_DIR / Path(
    os.getenv("DATABASE_PATH") or "data/sentinellog.db"
).expanduser()

WEF_ENABLED = os.getenv("WEF_ENABLED", "").strip().lower() in {"1", "true", "yes"}


def adguard_settings():
    return (
        os.getenv("ADGUARD_URL", "").strip().rstrip("/"),
        os.getenv("ADGUARD_USER", "").strip(),
        os.getenv("ADGUARD_PASSWORD", ""),
    )
