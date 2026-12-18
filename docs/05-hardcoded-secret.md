# Bug 5: Hardcoded secret key

| | |
|---|---|
| **OWASP Top 10 (2025)** | A04 Cryptographic Failures |
| **CWE** | CWE-798: Use of Hard-coded Credentials |
| **Where** | `SECRET_KEY` in `app.py` |
| **Vulnerable code** | `vulnerable` branch |
| **Fixed code** | `main` branch |
| **Proof of fix** | `tests/test_secret_key.py` |

## The bug

On the `vulnerable` branch, the key that signs every session cookie is written in the source code, which is public on GitHub:

```python
app.config["SECRET_KEY"] = "dev-secret-key-123"
```

Flask's session cookie is **signed, not encrypted**. The signature is the only thing stopping a user from editing their own cookie. Anyone with the key can create a valid cookie for any user.

## The exploit (local lab only)

1. Log out, so the browser has no session.
2. Sign a session for alice with the leaked key:

```python
from flask import Flask
from flask.sessions import SecureCookieSessionInterface

app = Flask("x")
app.secret_key = "dev-secret-key-123"
s = SecureCookieSessionInterface().get_signing_serializer(app)
print(s.dumps({"user_id": 1, "username": "alice"}))
```

3. Set the result as the `session` cookie and reload: **logged in as alice, no password.**

## The fix

```python
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or os.urandom(32)
```

- The key comes from the `SECRET_KEY` environment variable (set from a secrets manager in production: AWS Secrets Manager, Azure Key Vault, Vault).
- If it's missing, a random key is generated for this run, never a fixed default.
- Create a strong key with: `python -c "import secrets; print(secrets.token_hex(32))"`

### If a secret was ever committed

Removing it from the code isn't enough, because it's still in the git history. **Rotate it**: generate a new key, deploy it, and treat the old one as public. (Rotating Flask's key logs everyone out, which is the point.) Secret scanners like Gitleaks, GitHub secret scanning and TruffleHog catch these before they ship. Gitleaks already runs in my `devsecops-pipeline` repo.

## Proof

`tests/test_secret_key.py` runs against `main`:

- `app.py` contains no hardcoded key and reads `SECRET_KEY` from the environment
- a cookie forged with the leaked key is rejected (redirected to login)

## Takeaways

- Secrets belong in environment variables or a secrets manager, never in code.
- A signed cookie is only as safe as its signing key.
- A leaked secret must be rotated, not just deleted.
