import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app as app_module  # noqa: E402


@pytest.fixture
def client(tmp_path, monkeypatch):
    """A test client with a fresh, empty database for every test."""
    monkeypatch.setattr(app_module, "DATABASE", str(tmp_path / "test.db"))
    app_module.app.config.update(TESTING=True, SECRET_KEY="test-only")
    app_module.init_db()
    with app_module.app.test_client() as c:
        yield c


def register(client, username, password):
    return client.post("/register", data={"username": username, "password": password})


def login(client, username, password):
    return client.post("/login", data={"username": username, "password": password})
