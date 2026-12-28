import os
from uuid import uuid4

os.environ["ADMIN_TOKEN"] = "test-admin-token-at-least-20-characters"
os.environ["DATABASE_URL"] = f"sqlite:///./data/test-recon-{uuid4()}.db"
os.environ["ARTIFACT_DIR"] = "./data/test-artifacts"
