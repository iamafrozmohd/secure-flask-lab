# Bug 2: Stored XSS in notes

| | |
|---|---|
| **OWASP Top 10 (2025)** | A05 Injection |
| **CWE** | CWE-79: Improper Neutralization of Input During Web Page Generation (Cross-site Scripting) |
| **Where** | `templates/note.html` |
| **Vulnerable code** | `vulnerable` branch |
| **Fixed code** | `main` branch |
| **Proof of fix** | `tests/test_xss.py` |

## The bug

On the `vulnerable` branch, the note page turns off Jinja's auto-escaping:

```html
<p>{{ note.body | safe }}</p>
```

`| safe` tells Jinja the note body is trusted HTML, so whatever a user saves is inserted into the page as real markup and runs in the browser of anyone who views it. Because the payload is saved in the database and runs every time the note is opened, this is **stored** (persistent) XSS.

## The exploit (local lab only)

Save a note with this body:

```html
Hello! <img src=x onerror="document.body.insertAdjacentHTML('afterbegin','<h2>XSS ran. Page user: '+document.querySelector('nav strong').textContent+' | document.cookie: ['+document.cookie+']</h2>')">
```

Open the note. The image `x` fails to load, so `onerror` runs the JavaScript, and a banner the app never wrote appears at the top of the page, showing the logged-in user.

Notes:

- `<img onerror>` is used instead of `<script>` because event handlers run in more places (for example, `<script>` added through `innerHTML` never executes).
- `document.cookie` came back **empty**. Flask marks the session cookie `HttpOnly`, so JavaScript can't read it. The script still runs *as the victim*, though: it can read the page, submit forms, or swap the page for a fake login form. **HttpOnly limits the damage from XSS. It doesn't fix XSS.**
- On its own this is self-XSS (only alice can open her notes). Chained with the IDOR in Bug 3, another user who opens the note runs the attacker's script.

## The fix (two layers)

**1. Output escaping (root cause).** Remove `| safe` so Jinja escapes the body:

```html
<p>{{ note.body }}</p>
```

The payload is now displayed as text: `&lt;img src=x onerror=...&gt;`.

**2. Content-Security-Policy (defense in depth).** Every response now carries:

```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'
```

With no `'unsafe-inline'`, the browser refuses inline `<script>` blocks, `onerror=` handlers and `javascript:` URLs, even if escaping is missed somewhere in the future. To make this strict policy possible, the inline `<style>` block was moved into `static/style.css`.

Also added: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `SameSite=Lax` on the session cookie.

## Proof

`tests/test_xss.py` runs against `main`:

- the payload is escaped in the note page
- the CSP header is present, has `script-src 'self'` and no `unsafe-inline`
- `nosniff` and `Referrer-Policy` headers are set
- the session cookie is `HttpOnly` and `SameSite=Lax`

```bash
pip install -r requirements-dev.txt
pytest -v
```

## Takeaways

- Template engines escape by default. Every `| safe`, `Markup()` or `render_template_string` with user input deserves a hard look in code review.
- Escaping is the fix. CSP is the safety net. Use both.
- `HttpOnly` cookies reduce the impact of XSS but don't prevent it.
