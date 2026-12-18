# secure-flask-lab

[![CI](https://github.com/iamafrozmohd/secure-flask-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/iamafrozmohd/secure-flask-lab/actions/workflows/ci.yml)

A small Flask notes app built to practice application security. Each session adds one OWASP Top 10 bug on the `vulnerable` branch, exploits it **locally**, then fixes it on `main` with a test that proves the fix.

> ⚠️ **Local lab only.** The `vulnerable` branch contains intentionally insecure code. Run it only on your own machine (`127.0.0.1`). Never deploy it or expose it to a network.

## Features

- Register, log in and log out (passwords hashed with Werkzeug)
- Create and view private notes (SQLite)
- "Fetch a URL" page, hardened against SSRF

## Run it locally

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000/register

## Run it with Docker

```bash
docker build -t secure-flask-lab .
docker run --rm -p 127.0.0.1:5000:5000 secure-flask-lab
```

## Bug tracker

| # | Bug | OWASP 2025 category | CWE | Status |
|---|-----|---------------------|-----|--------|
| 1 | [SQL injection in login](docs/01-sql-injection.md) | A05 Injection | CWE-89 | ✅ Fixed + tested |
| 2 | [Stored XSS in notes](docs/02-stored-xss.md) | A05 Injection | CWE-79 | ✅ Fixed + tested |
| 3 | [IDOR on notes](docs/03-idor.md) | A01 Broken Access Control | CWE-639 | ✅ Fixed + tested |
| 4 | [SSRF in URL fetch](docs/04-ssrf.md) | A01 Broken Access Control | CWE-918 | ✅ Fixed + tested |
| 5 | [Hardcoded secret key](docs/05-hardcoded-secret.md) | A04 Cryptographic Failures | CWE-798 | ✅ Fixed + tested |

## Scanner results (CI)

Every push runs [CI](.github/workflows/ci.yml): the unit tests, **Semgrep** (SAST) on both branches, and an **OWASP ZAP** baseline scan (DAST) of the running app on both branches. Results from the first run:

### Semgrep: what SAST caught

| # | Bug | `vulnerable` | `main` |
|---|-----|--------------|--------|
| 1 | SQL injection | ✅ Caught (`tainted-sql-string`, `sql-injection-db-cursor-execute`) | Clean |
| 2 | Stored XSS (`| safe` in a template) | ❌ Missed | Clean |
| 3 | IDOR | ❌ Missed (needs business logic: whose note is it?) | Clean |
| 4 | SSRF | ✅ Caught (`ssrf-requests`, `ssrf-injection-requests`) | 1 false positive, triaged |
| 5 | Hardcoded secret key | ❌ Missed | Clean |

The off-the-shelf rules caught **2 of 5** bugs. Closing that gap with custom rules is my next project, `semgrep-rules`.

**Triage:** on `main`, Semgrep still flags `requests.get(url)` as SSRF because its taint tracking can't see the `check_url()` validation. It's a false positive, proven by `tests/test_ssrf.py`, so it's suppressed with a `# nosemgrep` comment that explains why. After that, any new Semgrep finding on `main` fails the build.

### ZAP baseline: what DAST caught

| Alert | Risk | `vulnerable` | `main` |
|-------|------|--------------|--------|
| Content Security Policy (CSP) header not set | Medium | ⚠️ Found | ✅ Fixed (Bug 2) |
| Missing anti-clickjacking header | Medium | ⚠️ Found | ✅ Fixed (`frame-ancestors 'none'`) |
| X-Content-Type-Options header missing | Low | ⚠️ Found | ✅ Fixed (`nosniff`) |
| Permissions-Policy / COOP / CORP headers missing | Low | ⚠️ Found | ✅ Fixed after this scan |
| Absence of anti-CSRF tokens | Medium | ⚠️ Found | ⚠️ **Open**: next bug to fix |
| Server leaks version (`Werkzeug`) | Low | ⚠️ Found | Accepted: dev server only; production would run behind gunicorn + a reverse proxy |

**Takeaway:** SAST and DAST find different things, and neither finds everything. IDOR was only caught by a manual test, and the missing CSRF protection was only caught by DAST.

## License

MIT
