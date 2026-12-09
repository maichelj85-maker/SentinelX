import os
from pathlib import Path
from dotenv import load_dotenv

# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent

DATABASE_DIR = BASE_DIR / "database"
REPORTS_DIR = BASE_DIR / "reports"

DATABASE_PATH = DATABASE_DIR / "sentinelx.db"

# Load environment variables
load_dotenv(BASE_DIR / ".env")

# API configuration
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")

# Application configuration
APP_NAME = "SentinelX"
APP_VERSION = "1.0.0"

# Theme configuration
COLORS = {
    "background": "#080D18",
    "sidebar": "#0D1525",
    "card": "#111D31",
    "primary": "#2563EB",
    "accent": "#00BFFF",
    "text": "#F1F5F9",
    "secondary": "#94A3B8",
    "border": "#233550",
    "success": "#10B981",
    "danger": "#EF4444",
    "warning": "#F59E0B"
}

# Create required directories
DATABASE_DIR.mkdir(exist_ok=True)
REPORTS_DIR.mkdir(exist_ok=True)