# Bug 1: SQL injection in the login form

| | |
|---|---|
| **OWASP Top 10 (2025)** | A05 Injection |
| **CWE** | CWE-89: Improper Neutralization of Special Elements used in an SQL Command |
| **Where** | `login()` in `app.py` |
| **Vulnerable code** | `vulnerable` branch |
| **Fixed code** | `main` branch |
| **Proof of fix** | `tests/test_sql_injection.py` |

## The bug

On the `vulnerable` branch, the login builds its SQL by pasting the username into the string:

```python
username = request.form["username"]
query = f"SELECT * FROM users WHERE username = '{username}'"
user = get_db().execute(query).fetchone()
```

Anything the user types becomes part of the SQL. A single quote (`'`) closes the string and lets the attacker add SQL of their own.

## The exploit (local lab only)

The classic `' OR 1=1 --` doesn't work here, because the app checks the password hash *after* the query. So the attack controls the row the hash comes from instead.

1. Make a Werkzeug-format hash of a password you choose, for example `hacked`:
   `pbkdf2:sha256:1000$lab$<hex digest>`
2. Log in with this username and the password `hacked`:

```
nobody' UNION SELECT id, username, '<your hash>' FROM users WHERE username='alice' --
```

The database runs:

```sql
SELECT * FROM users WHERE username = 'nobody'
UNION SELECT id, username, '<your hash>' FROM users WHERE username='alice' --'
```

- `nobody'` closes the app's string and matches no one.
- `UNION SELECT` adds a fake row: alice's real ID and username, with the attacker's hash.
- `--` comments out the app's leftover quote.

`check_password_hash("<your hash>", "hacked")` returns `True`, and the app logs the attacker in as **alice**. Result: full account takeover without knowing her password.

## The fix

Use a parameterized query. The `?` placeholder sends the username to SQLite separately from the SQL, so it can only ever be treated as data:

```python
user = get_db().execute(
    "SELECT * FROM users WHERE username = ?", (request.form["username"],)
).fetchone()
```

With the fix, the whole payload is just a strange username that doesn't exist, so the login fails.

## Proof

`tests/test_sql_injection.py` runs against `main`:

- a normal login still works
- the exact UNION payload above can't log in as alice
- classic payloads (`' OR 1=1 --`, `alice' --`, `' OR '1'='1`) fail

```bash
pip install -r requirements-dev.txt
pytest -v
```

## Takeaways

- A hashed password doesn't protect you if the attacker controls the row the hash comes from.
- Never build SQL with f-strings, `%` or `+`. Always use placeholders (or an ORM that uses them).
- Escaping by hand or blocklisting quotes is fragile. Parameterization fixes the root cause.
