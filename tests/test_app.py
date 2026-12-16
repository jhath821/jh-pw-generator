"""Tests for app.py. Run with:  uv run pytest

Password Pusher is never contacted: `requests.post` is replaced by a fake that
records what would have been sent and returns a canned reply.
"""

import base64
import hashlib
import re

import pytest
import requests

import app as app_module

SITE = "http://localhost"          # Flask's test client serves this origin
SAME_SITE = {"Origin": SITE}


class FakeReply:
    def __init__(self, status_code=201, data=None, raises_on_json=False):
        self.status_code = status_code
        self.ok = 200 <= status_code < 300
        self.is_redirect = status_code in (301, 302, 303, 307, 308)
        self._data = data if data is not None else {"html_url": "https://eu.pwpush.com/p/abc123/r"}
        self._raises = raises_on_json

    def json(self):
        if self._raises:
            raise ValueError("not JSON")
        return self._data


@pytest.fixture
def client():
    return app_module.app.test_client()


@pytest.fixture
def pwpush(monkeypatch):
    """Replaces the call to Password Pusher. Set `.reply` or `.error` to change what happens."""

    class Fake:
        reply = FakeReply()
        error = None
        calls = []

        def post(self, url, **kwargs):
            self.calls.append({"url": url, **kwargs})
            if self.error:
                raise self.error
            return self.reply

    fake = Fake()
    fake.calls = []
    monkeypatch.setattr(app_module.requests, "post", fake.post)
    return fake


def push(client, body, headers=SAME_SITE):
    return client.post("/api/pwpush", json=body, headers=headers)


VALID = {"payload": "lantern-Pinching-sorbet7!", "views": 3, "days": 14}


# --- Page and feature check -------------------------------------------------

def test_serves_the_page(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"<title>Good password generator</title>" in response.data


def test_page_has_a_strict_content_security_policy(client):
    response = client.get("/")
    policy = response.headers["Content-Security-Policy"]
    html = response.get_data(as_text=True)
    script = re.search(r'<script type="module">(.*?)</script>', html, re.DOTALL).group(1)
    script_hash = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    assert f"script-src 'sha256-{script_hash}'" in policy
    for directive in ["default-src 'none'", "connect-src 'self'", "frame-ancestors 'none'", "form-action 'none'"]:
        assert directive in policy


def test_feature_check_lists_the_options(client):
    data = client.get("/api/pwpush").get_json()
    assert data["available"] is True
    assert data["days"] == [1, 2, 3, 4, 5, 6, 7, 14, 21]
    assert data["defaults"] == {"views": 1, "days": 7}


# --- Creating a push ----------------------------------------------------------

def test_creates_a_push_and_returns_the_link(client, pwpush):
    response = push(client, VALID)
    assert response.status_code == 201
    assert response.get_json() == {"url": "https://eu.pwpush.com/p/abc123/r", "views": 3, "days": 14}


def test_sends_password_pusher_the_right_request(client, pwpush):
    push(client, VALID)
    call = pwpush.calls[0]
    assert call["url"] == f"{app_module.PWPUSH_URL}/api/v2/pushes"
    assert call["json"] == {"push": {
        "payload": "lantern-Pinching-sorbet7!",
        "expire_after_views": 3,
        "expire_after_duration": 13,   # Password Pusher's code for 2 weeks
    }}
    assert call["timeout"] == app_module.UPSTREAM_TIMEOUT_SECONDS
    assert call["allow_redirects"] is False   # never resend the password elsewhere


@pytest.mark.parametrize("days, code", list(app_module.DURATION_CODE_BY_DAYS.items()))
def test_maps_every_day_choice_to_its_code(client, pwpush, days, code):
    push(client, {**VALID, "days": days})
    assert pwpush.calls[0]["json"]["push"]["expire_after_duration"] == code


# --- Who may call it ------------------------------------------------------------

@pytest.mark.parametrize("headers", [{}, {"Origin": "https://evil.example"}])
def test_refuses_other_sites_and_scripts(client, pwpush, headers):
    assert push(client, VALID, headers=headers).status_code == 403
    assert pwpush.calls == []


def test_accepts_its_public_https_address_behind_a_proxy(client, pwpush):
    headers = {
        "Origin": "https://pw.example.com",
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Host": "pw.example.com",
    }
    assert push(client, VALID, headers=headers).status_code == 201


def test_requires_json(client, pwpush):
    response = client.post("/api/pwpush", data='{"payload":"x"}', content_type="text/plain", headers=SAME_SITE)
    assert response.status_code == 415


# --- Input checks ---------------------------------------------------------------

@pytest.mark.parametrize("change, message", [
    ({"payload": "   "}, "Enter a password"),
    ({"payload": 42}, "Enter a password"),
    ({"payload": "a" * 1001}, "too long"),
    ({"views": 0}, "Views must be"),
    ({"views": 101}, "Views must be"),
    ({"views": 2.5}, "Views must be"),
    ({"views": "3"}, "Views must be"),
    ({"views": True}, "Views must be"),
    ({"days": 10}, "Days must be one of"),
    ({"days": "7"}, "Days must be one of"),
])
def test_rejects_invalid_input(client, pwpush, change, message):
    response = push(client, {**VALID, **change})
    assert response.status_code == 400
    assert message in response.get_json()["error"]
    assert pwpush.calls == []


def test_rejects_a_body_that_is_not_an_object(client, pwpush):
    assert push(client, ["not", "an", "object"]).status_code == 400


def test_rejects_oversized_requests(client, pwpush):
    response = push(client, {**VALID, "padding": "x" * 20_000})
    assert response.status_code == 413


# --- Password Pusher problems ------------------------------------------------------

@pytest.mark.parametrize("reply, status, message", [
    (FakeReply(307), 502, "redirected"),
    (FakeReply(429), 429, "rate limiting"),
    (FakeReply(500), 502, "HTTP 500"),
    (FakeReply(201, {"url_token": "x"}), 502, "didn't include a link"),
    (FakeReply(201, {"html_url": "http://insecure.example/p/x"}), 502, "didn't include a link"),
    (FakeReply(201, raises_on_json=True), 502, "didn't include a link"),
])
def test_reports_password_pusher_errors(client, pwpush, reply, status, message):
    pwpush.reply = reply
    response = push(client, VALID)
    assert response.status_code == status
    assert message in response.get_json()["error"]


@pytest.mark.parametrize("exception, message", [
    (requests.Timeout(), "didn't answer in time"),
    (requests.ConnectionError(), "couldn't be reached"),
])
def test_reports_network_failures(client, pwpush, exception, message):
    pwpush.error = exception
    response = push(client, VALID)
    assert response.status_code == 502
    assert message in response.get_json()["error"]


# --- Other routes and headers -----------------------------------------------------------

def test_unknown_paths_and_methods(client):
    assert client.get("/nope").status_code == 404
    assert client.put("/api/pwpush").status_code == 405


def test_api_responses_are_not_cached(client):
    assert client.get("/api/pwpush").headers["Cache-Control"] == "no-store"


# --- Configuration ------------------------------------------------------------------

@pytest.mark.parametrize("url, expected", [
    ("https://eu.pwpush.com", "https://eu.pwpush.com"),
    ("https://pwpush.example.org/", "https://pwpush.example.org"),
    ("http://127.0.0.1:8790", "http://127.0.0.1:8790"),       # local testing only
])
def test_accepts_https_instance_urls(url, expected):
    assert app_module.validated_pwpush_url(url) == expected


@pytest.mark.parametrize("url", [
    "http://eu.pwpush.com",            # would send passwords unencrypted
    "eu.pwpush.com",
    "ftp://eu.pwpush.com",
    "https://eu.pwpush.com/api/v2",    # just the instance address, please
    "https://eu.pwpush.com?x=1",
])
def test_rejects_unsafe_or_malformed_instance_urls(url):
    with pytest.raises(ValueError):
        app_module.validated_pwpush_url(url)
