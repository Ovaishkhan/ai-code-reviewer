import os
import tempfile
from pathlib import Path

import pytest

# Configure an isolated database/storage before the app is imported.
_tmp = Path(tempfile.mkdtemp(prefix="autobugfix-tests-"))
os.environ["DATABASE_URL"] = f"sqlite:///{(_tmp / 'test.db').as_posix()}"
os.environ["STORAGE_DIR"] = str(_tmp / "storage")
os.environ["SECRET_KEY"] = "test-secret-key-for-pytest-only-0123456789"
os.environ["ADMIN_EMAIL"] = "admin@example.com"
os.environ["LLM_API_KEY"] = ""
os.environ["LLM_BASE_URL"] = "https://ai.invalid/v1"

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

SAMPLES = Path(__file__).resolve().parents[2] / "samples"


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


_counter = 0


def register(client, email=None, password="password123"):
    global _counter
    _counter += 1
    email = email or f"user{_counter}@example.com"
    r = client.post("/api/auth/register", json={"name": "Test", "email": email, "password": password})
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def new_project(client, headers, name="Demo"):
    r = client.post("/api/projects", json={"project_name": name}, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()["project_id"]


def upload(client, headers, project_id, files):
    """files: list of (filename, bytes)."""
    payload = [("files", (name, data, "application/octet-stream")) for name, data in files]
    return client.post(f"/api/projects/{project_id}/submissions", files=payload, headers=headers)
