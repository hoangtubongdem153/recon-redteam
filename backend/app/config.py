import os
from pathlib import Path

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./data/recon.db")
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "")
ARTIFACT_DIR = Path(os.getenv("ARTIFACT_DIR", "./data/artifacts"))
MAX_TOOL_SECONDS = int(os.getenv("MAX_TOOL_SECONDS", "900"))

