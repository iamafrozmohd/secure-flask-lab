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

## License

MIT
