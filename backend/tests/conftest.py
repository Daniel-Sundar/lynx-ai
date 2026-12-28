"""Shared fixtures: one temporary database and one set of accounts for the whole run."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

# Configure isolated temporary SQLite database for tests before importing app
TEST_DB_PATH = BACKEND_ROOT / "test_lynx.db"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH.as_posix()}"
os.environ["APP_ENV"] = "development"
os.environ["SEED_DEMO_DATA"] = "true"
os.environ["ENABLE_EXTERNAL_INTELLIGENCE"] = "false"
os.environ["RATE_LIMIT_PER_MINUTE"] = "2000"
os.environ["AUTH_RATE_LIMIT_PER_MINUTE"] = "2000"

from app.core.config import get_settings  # noqa: E402
get_settings.cache_clear()

from app.database.base import Base  # noqa: E402
from app.database.session import engine  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(scope="session")
def client():
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()
    Base.metadata.create_all(bind=engine)
    with TestClient(app) as tc:
        yield tc
    engine.dispose()
    if TEST_DB_PATH.exists():
        try:
            TEST_DB_PATH.unlink()
        except OSError:
            pass


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="session")
def admin_headers(client: TestClient) -> dict[str, str]:
    return _login(client, "admin@lynxai.dev", "LynxAdmin!2026ChangeMe")


@pytest.fixture(scope="session")
def viewer_headers(client: TestClient) -> dict[str, str]:
    r = client.post(
        "/api/v1/auth/register",
        json={"email": "newcomer@lynxai.dev", "full_name": "New Person", "password": "copper-violin-harbor"},
    )
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="session")
def auth_headers(client: TestClient) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": "tester@lynxai.dev",
            "full_name": "LYNX Test Analyst",
            "password": "StrongTestPassword!2026",
            "department": "QA",
        },
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["user"]["role"] == "viewer"
    admin = _login(client, "admin@lynxai.dev", "LynxAdmin!2026ChangeMe")
    promoted = client.patch(
        f"/api/v1/auth/users/{resp.json()['user']['id']}", json={"role": "analyst"}, headers=admin
    )
    assert promoted.status_code == 200, promoted.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}
