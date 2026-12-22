"""Central configuration. Values come from environment variables / .env."""
import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "change-me")
    DEBUG = os.getenv("DEBUG", "true").lower() == "true"
    DATABASE_PATH = os.getenv("DATABASE_PATH", str(BASE_DIR / "data" / "sentinel.db"))
    SAMPLE_DATA_DIR = BASE_DIR / "sample_data"
