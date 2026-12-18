# Bug 3: IDOR on notes (broken access control)

| | |
|---|---|
| **OWASP Top 10 (2025)** | A01 Broken Access Control |
| **CWE** | CWE-639: Authorization Bypass Through User-Controlled Key |
| **Where** | `view_note()` in `app.py` |
| **Vulnerable code** | `vulnerable` branch |
| **Fixed code** | `main` branch |
| **Proof of fix** | `tests/test_idor.py` |

## The bug

On the `vulnerable` branch, a note is looked up by its ID only:

```python
note = get_db().execute(
    "SELECT * FROM notes WHERE id = ?", (note_id,)
).fetchone()
```

The route requires login (**authentication**), but never checks that the note belongs to the logged-in user (**authorization**). The note ID comes straight from the URL, so any user can change it and read anyone's notes. This is an Insecure Direct Object Reference (IDOR).

Note that the query is parameterized. It is safe from SQL injection and still broken: secure queries don't mean secure access.

## The exploit (local lab only)

1. Register and log in as a second user, `mallory`. She has no notes.
2. Visit `/notes/1`: alice's private note is shown.
3. Visit `/notes/2`: alice's stored-XSS note (Bug 2) is shown, and the script runs **in mallory's browser** ("Page user: mallory").

Because IDs are sequential, an attacker can loop `/notes/1`, `/notes/2`, `/notes/3`… and download every note in the app.

### Bug chain: IDOR + stored XSS

On its own, the stored XSS was self-XSS: only alice could open her notes. The IDOR lets other users open them, so the attacker's script now runs in the victim's session. Broken access control turned a low-impact bug into an attack on any user who opens the note.

## The fix

Check ownership in the same query:

```python
note = get_db().execute(
    "SELECT * FROM notes WHERE id = ? AND user_id = ?",
    (note_id, session["user_id"]),
).fetchone()
if note is None:
    return "Note not found", 404
```

- The owner comes from the server-side **session**, never from the request, so the user can't change it.
- Someone else's note returns **404, not 403**, so an attacker can't even confirm which IDs exist.
- The notes list already filters by `user_id`, so it never shows other users' notes.

## Proof

`tests/test_idor.py` runs against `main`:

- the owner can read their own note
- another user gets 404 on someone else's note
- trying IDs 1–10 as another user leaks nothing
- the notes list only shows the user's own notes
- a logged-out user is sent to the login page

```bash
pip install -r requirements-dev.txt
pytest -v
```

## Takeaways

- Authentication ("who are you?") is not authorization ("are you allowed to see this?"). Every object lookup needs both.
- Take the owner from the session, never from a URL, form field or header.
- Return 404 for objects the user doesn't own, so IDs can't be enumerated.
- Random IDs (UUIDs) make guessing harder, but they're not access control. The ownership check is the fix.
