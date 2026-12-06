"""Smoke tests that run without PostgreSQL or a network connection."""

import os
from pathlib import Path


TEST_DATABASE = Path(__file__).with_name("test_cyberguard.db")
if TEST_DATABASE.exists():
    TEST_DATABASE.unlink()

os.environ["APP_ENV"] = "test"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DATABASE.as_posix()}"
os.environ["SEED_DEMO_DATA"] = "false"
os.environ["JWT_SECRET"] = "test-only-secret"
os.environ["BOOTSTRAP_ADMIN_USERNAME"] = "admin"
os.environ["BOOTSTRAP_ADMIN_PASSWORD"] = "ChangeMe123!"
os.environ["INGEST_API_KEY"] = "test-ingest-key"

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402


client = TestClient(app)


def test_liveness_check_is_available():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_login_and_protected_write_endpoint():
    unauthenticated = client.post(
        "/api/v1/incidents",
        json={
            "threat_type": "Test event",
            "severity": "LOW",
            "confidence": 0.1,
            "source_ip": "127.0.0.1",
            "target_service": "Test",
        },
    )
    assert unauthenticated.status_code == 401

    login = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "ChangeMe123!"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]

    created = client.post(
        "/api/v1/incidents",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "threat_type": "Test event",
            "severity": "LOW",
            "confidence": 0.1,
            "source_ip": "127.0.0.1",
            "target_service": "Test",
        },
    )
    assert created.status_code == 201
