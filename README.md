# Good password generator

Generates passwords from random dictionary words, like `lantern-Pinching-sorbet7!-split`, with a strength breakdown.
Optionally, it can share a password through [Password Pusher](https://pwpush.com) as a self-expiring link.

> [!NOTE]
> **100% vibecoded.** All the code in this repository was written by an AI coding assistant from plain-language
> instructions. Review it before relying on it, especially the security-related parts.

- **Standalone:** `public/index.html` is a single self-contained file. Download it and open it in any browser.
  It works offline, and sends nothing anywhere.
- **Served by the Flask app:** the same page gains a **pwpush** button. It creates a push and copies the link.
  This is the only feature that sends a password off the device, and it goes through your server. The page marks
  it **via server** and shows a short warning before each push.

## Using the standalone file

Download [`public/index.html`](public/index.html) and open it in a browser. Keep it anywhere, such as on a USB
stick or your desktop. The pwpush button doesn't appear in the standalone file. That's expected (see below).

## Why pwpush needs the app

Password Pusher's API doesn't send CORS headers, so browsers block any page that isn't on pwpush's own site
from reading its responses. That includes a file opened from disk. Calls from server to server aren't
affected, so the app acts as a small forwarder:

```
page ──POST api/pwpush──▶ app.py (same site, allowed) ──▶ Password Pusher API
page ◀──────── link ───── app.py ◀──────── push ──────────
```

The page checks for the app at start-up (`GET api/pwpush`) and shows the pwpush button only if it answers.

What the forwarder does:

- **Accepts only this site's page:** it checks the request's `Origin` header.
- **Checks every request:** the password must be 1–1,000 characters, views 1–100, and days one of the
  offered choices.
- **Stores and logs nothing:** the password passes through on its way to Password Pusher.
- **Returns only the link:** the response holds the link plus the chosen views and days.

## Project layout

| Path | What it is |
|---|---|
| `public/index.html` | The generator page. Also the standalone file. Contains the EFF word list at the end. |
| `app.py` | The Flask app. It serves the page and runs the `/api/pwpush` forwarder. |
| `tests/test_app.py` | Tests for the app. Password Pusher is never contacted. |
| `pyproject.toml`, `uv.lock`, `.python-version` | Python version and dependencies, managed by [uv](https://docs.astral.sh/uv/). |
| `AGENTS.md` | Design priorities and rules for anyone changing the code, people or AI coding tools ([agents.md](https://agents.md)). |

## Running it

Install [uv](https://docs.astral.sh/uv/getting-started/installation/). That's all: the first `uv run` downloads
the right Python if needed, and installs Flask, Requests and Waitress into a local `.venv`.

**Production** (Waitress, a production web server):

```sh
uv run app.py
```

It listens on `http://127.0.0.1:8000`. Put your HTTPS reverse proxy in front of it (see below).

**Development** (auto-reloads when you edit `app.py`):

```sh
uv run flask --app app run --debug
```

Never make debug mode reachable from other machines. Its debugger lets anyone who can open the page run code
on the server.

**Tests:**

```sh
uv run pytest
```

## Behind a reverse proxy (HTTPS)

Browsers only allow automatic clipboard copying on `https://` pages, or on `http://localhost`. Serve the app
through a reverse proxy that provides HTTPS, and keep the app listening on `127.0.0.1`.

The proxy must pass on the public address: `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-Prefix`
if the app is served under a path. The origin check compares the page's address with the one the app thinks
it has. Without these headers they won't match, and every push is refused with "Requests must come from this
site."

- **Caddy** sends these headers automatically: `reverse_proxy 127.0.0.1:8000`
- **nginx:**
  ```nginx
  location / {
      proxy_pass http://127.0.0.1:8000;
      proxy_set_header Host              $host;
      proxy_set_header X-Forwarded-Host  $host;
      proxy_set_header X-Forwarded-Proto $scheme;
      proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
  }
  ```

To serve it under a path such as `https://example.com/pw/`, forward that path to the app with the prefix
removed, and send `X-Forwarded-Prefix: /pw`. Link to the address with the trailing slash (`/pw/`): the page
finds the API relative to its own address.

## Configuration

Set these as environment variables, for example `PORT=9000 uv run app.py`.

| Variable | Default | What it does |
|---|---|---|
| `PWPUSH_URL` | `https://eu.pwpush.com` | Password Pusher instance: `https://us.pwpush.com`, or your own |
| `HOST` | `127.0.0.1` | Address to listen on |
| `PORT` | `8000` | Port to listen on |
| `TRUSTED_PROXIES` | `1` | Number of reverse proxies in front whose `X-Forwarded-*` headers are trusted. Use `0` with no proxy. |

Settings in `app.py`:

| What | Where |
|---|---|
| Expiry choices (days) | `DURATION_CODE_BY_DAYS`. The page builds its menu from this list. |
| Default views and days | `DEFAULTS`. The page then remembers each person's last choice. |
| Limits | `MAX_VIEWS`, `MAX_PAYLOAD_LENGTH` |

Password Pusher's API takes lifetimes as codes, not days. `DURATION_CODE_BY_DAYS` maps each offered number of
days to its code ([reference](https://us.pwpush.com/help/api/pushes)).

## Security notes

**What visitors trust.** Generating a password runs entirely in the browser. When the page is served by this
app, though, visitors are trusting the server in two ways, and the page says so:

- **pwpush:** the password goes through the server, which can read it. The page can't verify what the server
  does with it, so the feature is marked **via server** and warns before every push.
- **The page itself:** the server delivers the page's code. The standalone file avoids both.

**What the app does to protect them:**

- **Content Security Policy:** only the page's own script and styles may run, identified by hashes that the
  app recomputes whenever `index.html` changes. The page may talk only to this server and can't be framed.
  Inline `style="..."` attributes would be blocked; use the `<style>` block.
- **Requests from other sites are refused:** the forwarder checks the `Origin` header. This stops other
  websites from using it through visitors' browsers. Anyone can still call it with a script, as with any
  public form, so for an internet-facing site, add rate limiting at your reverse proxy (nginx `limit_req`,
  Caddy rate-limit plugins).
- **Safe forwarding:** passwords are sent only over HTTPS. The app refuses to start with an `http://`
  `PWPUSH_URL`, except for an instance on the same computer (local testing). Redirects are never followed,
  so a password can't be resent to another address.
- **No storage or logging:** nothing is stored or logged by the app.
- **HTTPS headers at the proxy:** set HSTS (`Strict-Transport-Security`) at your reverse proxy along with
  HTTPS.

## Limits

Password Pusher rate-limits anonymous use. Every push comes from your server's address, so all users share
that limit. If it's hit, the page says so; wait a minute and try again.

## Credits

The word list is the [EFF Long Wordlist](https://www.eff.org/dice) from the Electronic Frontier Foundation,
minus its four hyphenated entries.
