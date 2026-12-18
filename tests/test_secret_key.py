"""Session 5: prove the session-signing key isn't hardcoded (CWE-798)."""
import os

from flask.sessions import SecureCookieSessionInterface

import app as app_module

LEAKED_KEY = "dev-secret-key-123"  # the key that was on the `vulnerable` branch


def forge_cookie(key, data):
    serializer = SecureCookieSessionInterface().get_signing_serializer(app_module.app)
    serializer.secret_keys = [key.encode()]
    return serializer.dumps(data)


def test_no_hardcoded_secret_in_source():
    src_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "app.py")
    source = open(src_path).read()
    assert LEAKED_KEY not in source
    assert 'SECRET_KEY"] = "' not in source  # no string literal assigned
    assert 'os.environ.get("SECRET_KEY")' in source


def test_cookie_forged_with_leaked_key_is_rejected(client):
    forged = forge_cookie(LEAKED_KEY, {"user_id": 1, "username": "alice"})
    client.set_cookie("session", forged)
    resp = client.get("/")
    assert resp.status_code == 302  # sent to login: the forged cookie is ignored
    assert "/login" in resp.headers["Location"]
