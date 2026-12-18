"""Session 5: prove the URL fetcher blocks SSRF (CWE-918)."""
import socket

import pytest

import app as app_module
from conftest import login, register

BLOCKED_URLS = [
    "http://127.0.0.1:5000/",                    # loopback
    "http://localhost/",                         # name for loopback
    "http://0.0.0.0/",                           # "this host"
    "http://169.254.169.254/latest/meta-data/",  # cloud metadata (link-local)
    "http://10.0.0.5/",                          # private
    "http://172.16.0.1/",                        # private
    "http://192.168.1.1/",                       # private (home router)
    "http://100.64.0.1/",                        # carrier-grade NAT
    "http://[::1]/",                             # IPv6 loopback
    "http://[::ffff:127.0.0.1]/",                # IPv4-mapped IPv6 loopback
    "http://2130706433/",                        # 127.0.0.1 written as a number
]


@pytest.mark.parametrize("url", BLOCKED_URLS)
def test_internal_addresses_are_blocked(url):
    assert app_module.check_url(url) is not None


@pytest.mark.parametrize("url", ["file:///etc/passwd", "gopher://127.0.0.1:6379/", "ftp://example.com/", "example.com"])
def test_non_http_schemes_are_blocked(url):
    assert app_module.check_url(url) == "Only http:// and https:// URLs are allowed."


def fake_dns(ip):
    def _getaddrinfo(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]
    return _getaddrinfo


def test_dns_name_pointing_inside_is_blocked(monkeypatch):
    # An attacker-controlled domain that resolves to 127.0.0.1
    monkeypatch.setattr(socket, "getaddrinfo", fake_dns("127.0.0.1"))
    assert app_module.check_url("http://evil.example/") == "That address is not allowed."


def test_public_address_is_allowed(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", fake_dns("93.184.215.14"))
    assert app_module.check_url("https://example.com/") is None


def test_fetch_page_never_requests_internal_url(client, monkeypatch):
    calls = []
    monkeypatch.setattr(app_module.requests, "get", lambda *a, **k: calls.append(a))
    register(client, "alice", "correct-horse")
    login(client, "alice", "correct-horse")
    resp = client.post("/fetch", data={"url": "http://169.254.169.254/"})
    assert b"That address is not allowed." in resp.data
    assert calls == []  # the server never made the request


class FakeRedirect:
    is_redirect = True
    text = ""


def test_redirects_are_not_followed(client, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", fake_dns("93.184.215.14"))
    seen = {}

    def fake_get(url, **kwargs):
        seen.update(kwargs)
        return FakeRedirect()

    monkeypatch.setattr(app_module.requests, "get", fake_get)
    register(client, "alice", "correct-horse")
    login(client, "alice", "correct-horse")
    resp = client.post("/fetch", data={"url": "https://example.com/redirect-to-metadata"})
    assert seen["allow_redirects"] is False
    assert b"Redirects are not followed." in resp.data


def test_errors_do_not_leak_port_status(client, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", fake_dns("93.184.215.14"))

    def refused(*a, **k):
        raise app_module.requests.ConnectionError("Connection refused on port 8080")

    monkeypatch.setattr(app_module.requests, "get", refused)
    register(client, "alice", "correct-horse")
    login(client, "alice", "correct-horse")
    resp = client.post("/fetch", data={"url": "https://example.com:8080/"})
    assert b"Could not fetch that URL." in resp.data
    assert b"refused" not in resp.data
