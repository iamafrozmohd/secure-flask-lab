"""Session 2: prove the login on `main` blocks SQL injection (CWE-89)."""
import hashlib

from conftest import login, register


def attacker_hash(password: str) -> str:
    """A Werkzeug-format password hash the attacker makes up themselves."""
    salt, iterations = "lab", 1000
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), iterations).hex()
    return f"pbkdf2:sha256:{iterations}${salt}${digest}"


# The exact payload that logged in as alice on the `vulnerable` branch.
UNION_PAYLOAD = (
    "nobody' UNION SELECT id, username, '" + attacker_hash("hacked") + "' "
    "FROM users WHERE username='alice' --"
)


def test_normal_login_still_works(client):
    register(client, "alice", "correct-horse")
    resp = login(client, "alice", "correct-horse")
    assert resp.status_code == 302  # redirected to the notes page


def test_union_injection_cannot_log_in_as_alice(client):
    register(client, "alice", "correct-horse")
    resp = login(client, UNION_PAYLOAD, "hacked")
    assert resp.status_code == 200  # stayed on the login page
    assert b"Wrong username or password" in resp.data
    with client.session_transaction() as s:
        assert "user_id" not in s


def test_classic_or_payloads_fail(client):
    register(client, "alice", "correct-horse")
    for payload in ["' OR 1=1 --", "alice' --", "' OR '1'='1"]:
        resp = login(client, payload, "anything")
        assert b"Wrong username or password" in resp.data, payload
