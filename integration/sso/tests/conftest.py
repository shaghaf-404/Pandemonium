from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Allow `pytest integration/sso/tests` from the repository root without a
# separate install step; the package is installed normally in Docker.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from pandemonium_sso.app import create_app  # noqa: E402
from pandemonium_sso.config import Settings  # noqa: E402
from pandemonium_sso.keys import SigningKey  # noqa: E402
from pandemonium_sso.users import load_users  # noqa: E402


@pytest.fixture(scope="session")
def keypair() -> SigningKey:
    return SigningKey.generate(2048)


@pytest.fixture()
def settings() -> Settings:
    return Settings(issuer="http://sso.test", ttl_seconds=900).validated()


@pytest.fixture()
def app(settings, keypair):
    return create_app(settings, keypair=keypair, users=load_users())


@pytest.fixture()
def client(app):
    return TestClient(app)


def login(client: TestClient, username: str, password: str) -> str:
    response = client.post("/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


@pytest.fixture()
def token(client) -> str:
    return login(client, "ciso-01", "PDCANARY-000000000003")
