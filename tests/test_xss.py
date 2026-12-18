"""Session 3: prove stored XSS (CWE-79) is blocked on `main`."""
from conftest import login, register

PAYLOAD = "<img src=x onerror=\"alert(document.domain)\">"


def save_note(client, body):
    client.post("/notes/new", data={"title": "test", "body": body})


def test_note_body_is_escaped(client):
    register(client, "alice", "correct-horse")
    login(client, "alice", "correct-horse")
    save_note(client, PAYLOAD)
    resp = client.get("/notes/1")
    assert resp.status_code == 200
    # The raw tag must NOT be in the page...
    assert b"<img src=x onerror" not in resp.data
    # ...it must be shown as harmless text instead.
    assert b"&lt;img src=x onerror=" in resp.data


def test_csp_blocks_inline_scripts(client):
    resp = client.get("/login")
    csp = resp.headers.get("Content-Security-Policy", "")
    assert "script-src 'self'" in csp
    assert "unsafe-inline" not in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp


def test_other_security_headers(client):
    resp = client.get("/login")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("Referrer-Policy") == "no-referrer"
    assert "camera=()" in resp.headers.get("Permissions-Policy", "")
    assert resp.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
    assert resp.headers.get("Cross-Origin-Resource-Policy") == "same-origin"


def test_session_cookie_flags(client):
    register(client, "bob", "correct-horse")
    resp = login(client, "bob", "correct-horse")
    cookie = resp.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie
