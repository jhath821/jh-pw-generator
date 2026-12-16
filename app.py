"""Good password generator: web app.

Serves the generator page (public/index.html) and an optional forwarder at
/api/pwpush that creates Password Pusher pushes on the page's behalf.

Why a forwarder: Password Pusher's API sends no CORS headers, so browsers won't
let a page on any other site read its responses. Server-to-server calls aren't
subject to CORS, so the page calls this app (same origin) and the app calls
Password Pusher. The password only passes through: this code stores and logs
nothing. Visitors can't verify that from their side, which is why the page marks
this feature "via server" and warns before each push.

    GET  /api/pwpush  -> feature check plus the expiry options the page should offer
    POST /api/pwpush  -> {payload, views, days} in, {url, views, days} out

The page works without this app too: opened as a standalone file, it simply
doesn't show the pwpush button.

Run it (see README.md for more):
    uv run app.py                          # production server (Waitress)
    uv run flask --app app run --debug     # development server with auto-reload
"""

import base64
import functools
import hashlib
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

import requests
from flask import Flask, jsonify, request, send_from_directory
from werkzeug.middleware.proxy_fix import ProxyFix

# ---------------------------------------------------------------------------
# Settings (environment variables)
# ---------------------------------------------------------------------------

def validated_pwpush_url(url):
    """Returns the instance URL without a trailing slash, or raises ValueError.

    Passwords are sent there, so it must use HTTPS. Plain HTTP is accepted only
    for an instance on this computer (local testing).
    """
    parts = urlsplit(url)
    is_local = parts.hostname in {"localhost", "127.0.0.1", "::1"}
    if parts.scheme != "https" and not (parts.scheme == "http" and is_local):
        raise ValueError(f"PWPUSH_URL must start with https:// (got {url!r}).")
    if parts.path not in {"", "/"} or parts.query or parts.fragment:
        raise ValueError(f"PWPUSH_URL must be just the instance address, like https://eu.pwpush.com (got {url!r}).")
    return url.rstrip("/")


# Password Pusher instance to forward to: https://eu.pwpush.com, https://us.pwpush.com, or your own.
PWPUSH_URL = validated_pwpush_url(os.environ.get("PWPUSH_URL", "https://eu.pwpush.com"))

# Address and port for `uv run app.py`. Keep 127.0.0.1 when a reverse proxy in front provides HTTPS.
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8000"))

# How many reverse proxies sit in front of the app (0 if none). Their X-Forwarded-* headers
# tell the app its public address (https://, host, path prefix), which the origin check needs.
TRUSTED_PROXIES = int(os.environ.get("TRUSTED_PROXIES", "1"))

# ---------------------------------------------------------------------------
# Password Pusher options
# ---------------------------------------------------------------------------

# Password Pusher's API v2 expresses lifetimes as codes, not days.
# Only whole-day lifetimes are offered (days -> expire_after_duration code).
# Source: https://us.pwpush.com/help/api/pushes
DURATION_CODE_BY_DAYS = {1: 6, 2: 7, 3: 8, 4: 9, 5: 10, 6: 11, 7: 12, 14: 13, 21: 14}

MIN_VIEWS = 1
MAX_VIEWS = 100                # Password Pusher's maximum
MAX_PAYLOAD_LENGTH = 1000      # a password, not a document
DEFAULTS = {"views": 1, "days": 7}
UPSTREAM_TIMEOUT_SECONDS = 10

PUBLIC_DIR = Path(__file__).parent / "public"
PAGE = PUBLIC_DIR / "index.html"

# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # requests are tiny; refuse anything big
if TRUSTED_PROXIES:
    app.wsgi_app = ProxyFix(
        app.wsgi_app, x_for=TRUSTED_PROXIES, x_proto=TRUSTED_PROXIES,
        x_host=TRUSTED_PROXIES, x_port=TRUSTED_PROXIES, x_prefix=TRUSTED_PROXIES,
    )


@app.get("/")
def page():
    """The generator page: the same file that works standalone."""
    response = send_from_directory(PUBLIC_DIR, PAGE.name)
    response.headers["Content-Security-Policy"] = content_security_policy()
    return response


def content_security_policy():
    """A strict policy for the page, rebuilt whenever index.html changes.

    Only the page's own inline <script type="module"> and <style> blocks may run,
    identified by their SHA-256 hashes, which are computed here so editing the
    page needs no extra step. The page can talk only to this server (connect-src),
    loads nothing else, and can't be framed. Note: style="..." attributes in the
    HTML would be blocked; styles set from script (element.style) still work.
    """
    return _policy_for(PAGE.stat().st_mtime_ns)


# Inline blocks the policy allows. The word list is <script type="text/plain">: data, never run.
INLINE_SCRIPT = re.compile(r'<script type="module">(.*?)</script>', re.DOTALL)
INLINE_STYLE = re.compile(r"<style>(.*?)</style>", re.DOTALL)


@functools.lru_cache(maxsize=1)
def _policy_for(_modified):
    html = PAGE.read_text(encoding="utf-8")
    return "; ".join([
        "default-src 'none'",
        f"script-src {_hash_sources(INLINE_SCRIPT, html)}",
        f"style-src {_hash_sources(INLINE_STYLE, html)}",
        "connect-src 'self'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
    ])


def _hash_sources(pattern, html):
    """CSP hash sources ('sha256-...') for every block the pattern finds."""
    blocks = pattern.findall(html)
    if not blocks:
        return "'none'"
    return " ".join(
        "'sha256-" + base64.b64encode(hashlib.sha256(block.encode("utf-8")).digest()).decode() + "'"
        for block in blocks
    )


@app.get("/api/pwpush")
def describe_service():
    """Tells the page the feature is available and which options to show."""
    return jsonify(
        available=True,
        instance=PWPUSH_URL,
        days=list(DURATION_CODE_BY_DAYS),
        minViews=MIN_VIEWS,
        maxViews=MAX_VIEWS,
        maxPayloadLength=MAX_PAYLOAD_LENGTH,
        defaults=DEFAULTS,
    )


@app.post("/api/pwpush")
def create_push():
    """Validates the request, creates the push and returns its link."""
    # Only this site's own page may use the forwarder. Browsers always send Origin
    # on POST, so a missing or different Origin means another site or a script.
    if request.headers.get("Origin") != request.host_url.rstrip("/"):
        return error(403, "Requests must come from this site.")
    if not request.is_json:
        return error(415, "Send JSON.")

    body = request.get_json(silent=True)
    problem = validation_problem(body)
    if problem:
        return error(400, problem)
    payload, views, days = body["payload"], body["views"], body["days"]

    try:
        upstream = requests.post(
            f"{PWPUSH_URL}/api/v2/pushes",
            json={"push": {
                "payload": payload,
                "expire_after_views": views,
                "expire_after_duration": DURATION_CODE_BY_DAYS[days],
            }},
            headers={"Accept": "application/json"},
            timeout=UPSTREAM_TIMEOUT_SECONDS,
            # Never follow redirects: one could send the password to another address.
            allow_redirects=False,
        )
    except requests.Timeout:
        return error(502, "Password Pusher didn't answer in time. Try again.")
    except requests.RequestException:
        return error(502, "Password Pusher couldn't be reached. Try again.")

    if upstream.is_redirect:
        return error(502, "Password Pusher redirected the request; check PWPUSH_URL on the server.")
    if upstream.status_code == 429:
        return error(429, "Password Pusher is rate limiting requests. Wait a minute and try again.")
    if not upstream.ok:
        return error(502, f"Password Pusher returned an error (HTTP {upstream.status_code}).")

    try:
        link = upstream.json().get("html_url")
    except (ValueError, AttributeError):
        link = None
    if not isinstance(link, str) or not link.startswith("https://"):
        return error(502, "Password Pusher's reply didn't include a link.")

    return jsonify(url=link, views=views, days=days), 201


def validation_problem(body):
    """Returns a message describing the first problem, or None when the request is valid."""
    if not isinstance(body, dict):
        return "Missing request details."
    payload, views, days = body.get("payload"), body.get("views"), body.get("days")

    if not isinstance(payload, str) or not payload.strip():
        return "Enter a password to push."
    if len(payload) > MAX_PAYLOAD_LENGTH:
        return f"The password is too long (maximum {MAX_PAYLOAD_LENGTH} characters)."
    # bool is a subclass of int in Python, so rule it out explicitly.
    if not isinstance(views, int) or isinstance(views, bool) or not MIN_VIEWS <= views <= MAX_VIEWS:
        return f"Views must be a whole number from {MIN_VIEWS} to {MAX_VIEWS}."
    if not isinstance(days, int) or isinstance(days, bool) or days not in DURATION_CODE_BY_DAYS:
        return f"Days must be one of: {', '.join(map(str, DURATION_CODE_BY_DAYS))}."
    return None


def error(status, message):
    return jsonify(error=message), status


@app.errorhandler(404)
def not_found(_):
    return error(404, "Not found.")


@app.errorhandler(405)
def method_not_allowed(_):
    return error(405, "Method not allowed.")


@app.errorhandler(413)
def too_large(_):
    return error(413, "Request too large.")


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


if __name__ == "__main__":
    from waitress import serve

    print(f"Serving on http://{HOST}:{PORT}  (Password Pusher: {PWPUSH_URL})")
    # Waitress strips X-Forwarded-* headers by default. Keep them: ProxyFix above decides
    # which to trust (TRUSTED_PROXIES), the same way under Waitress and Flask's dev server.
    serve(app, host=HOST, port=PORT, clear_untrusted_proxy_headers=False)
