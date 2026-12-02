import pytest
from fastapi.testclient import TestClient

from app import security
from app.main import Settings, create_app


class Clock:
    def __init__(self, start: float = 1_800_000_000.0):
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def settings(tmp_path):
    return Settings(
        db_path=str(tmp_path / "test.db"),
        jwt_secret="x" * 40,
        enc_key=security.load_key(security.generate_key()),
    )


@pytest.fixture
def client(settings, clock):
    return TestClient(create_app(settings, now=clock))


PASSWORD = "correct horse battery"


@pytest.fixture
def register(client):
    def _register(username="alice", password=PASSWORD):
        return client.post("/register", json={"username": username, "password": password})

    return _register


@pytest.fixture
def login(client):
    def _login(username="alice", password=PASSWORD):
        return client.post("/login", json={"username": username, "password": password})

    return _login


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}
