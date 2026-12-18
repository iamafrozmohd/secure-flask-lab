# Bug 4: Server-Side Request Forgery (SSRF) in "Fetch a URL"

| | |
|---|---|
| **OWASP Top 10 (2025)** | A01 Broken Access Control (SSRF was merged into A01 in 2025) |
| **CWE** | CWE-918: Server-Side Request Forgery |
| **Where** | `fetch()` and `check_url()` in `app.py` |
| **Vulnerable code** | `vulnerable` branch |
| **Fixed code** | `main` branch |
| **Proof of fix** | `tests/test_ssrf.py` |

## The bug

On the `vulnerable` branch, the server fetches any URL the user gives it and shows the response:

```python
resp = requests.get(request.form["url"], timeout=5)
result = resp.text[:2000]
```

The request comes **from the server**, so it can reach places the user can't: localhost, the internal network, and in the cloud, the metadata service at `169.254.169.254`, which hands out the server's cloud credentials. This is how the 2019 Capital One breach worked.

## The exploit (local lab only)

- `http://127.0.0.1:5000/register`: the server fetched a page from its own localhost and showed it to the attacker.
- `http://127.0.0.1:8080/login`: the error came back as "Connection refused". Detailed errors tell an attacker which ports are open, so the fetch page doubles as an **internal port scanner**.
- On a cloud VM, `http://169.254.169.254/latest/meta-data/iam/security-credentials/` would return temporary cloud keys.

## The fix

`check_url()` runs before any request is made:

1. **Scheme allowlist:** only `http` and `https`. This blocks `file:///etc/passwd`, `gopher://` (a classic way to talk to Redis) and others.
2. **Resolve, then check every address:** the hostname is resolved with `getaddrinfo`, and the URL is rejected if *any* address is not a public internet address (`ipaddress.ip_address(...).is_global`). That covers loopback, private ranges, link-local/metadata, carrier-grade NAT, reserved addresses, `0.0.0.0` and multicast. IPv4-mapped IPv6 like `::ffff:127.0.0.1` is unwrapped first.
3. **Checking the resolved IP, not the text,** also catches bypasses like `http://localhost`, `http://2130706433` (decimal for 127.0.0.1) and attacker domains whose DNS points at `127.0.0.1`.
4. **No redirects:** `allow_redirects=False`, so a public URL can't bounce the server to an internal address.
5. **Generic errors:** "Could not fetch that URL." no longer reveals whether a port is open.

### Remaining risk: DNS rebinding

The app resolves the name once to check it, and `requests` resolves it again to connect. A malicious DNS server could answer with a public IP the first time and `127.0.0.1` the second. Fully closing this needs one of:

- connecting to the exact IP that was checked (pinning), or
- sending all outbound requests through an egress proxy that enforces the same rules, or
- network controls: firewall rules that block the app server from internal ranges, and IMDSv2 on AWS (which requires a token that SSRF can't easily get).

In real systems, defense in depth means doing the app-level check **and** a network-level control.

## Proof

`tests/test_ssrf.py` runs against `main`:

- 11 internal addresses are blocked (loopback, localhost, 0.0.0.0, metadata, private ranges, CGNAT, IPv6 loopback, IPv4-mapped IPv6, decimal IP)
- `file://`, `gopher://`, `ftp://` and scheme-less input are blocked
- a domain that resolves to `127.0.0.1` is blocked
- a public address is allowed
- the fetch page never makes a request to a blocked URL
- redirects are not followed
- connection errors don't leak port status

## Takeaways

- Any feature where the server fetches a user-supplied URL (webhooks, link previews, image imports, PDF generators) is an SSRF risk.
- Validate the **resolved IP**, not the URL text. Blocklisting strings like "localhost" is easy to bypass.
- Turn off redirects, and keep error messages generic.
- Back the app check with network controls (egress rules, IMDSv2).
