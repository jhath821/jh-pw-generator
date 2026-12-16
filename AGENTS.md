# AGENTS.md

Guidance for anyone, human or AI agent, changing this project. `README.md` covers using and deploying it;
this file covers what must stay true while changing it.

## What this is

A word-based password generator (`lantern-Pinching-sorbet7!-split`) with a strength breakdown, in two modes:

1. **Standalone:** `public/index.html` is one self-contained file, opened directly in a browser, offline,
   with no server. This mode must always work.
2. **Served by `app.py`:** a small Flask app serves the same file and adds one optional feature, sharing a
   password through Password Pusher (pwpush). Browsers can't call pwpush directly because it sends no CORS
   headers, so `app.py` forwards the request.

## Design priorities, in order

When priorities conflict, the higher one wins.

1. **Security and honesty.** Passwords are generated in the browser with `crypto.getRandomValues`. Nothing
   leaves the device unless the user explicitly shares with pwpush. The UI never claims more than the page
   can verify. Anything that relies on trusting the server is marked as such.
2. **The standalone file keeps working.** No build step, no external resources (CDNs, fonts, images), no
   network use. Server features are detected at run time and stay hidden when absent.
3. **Correct math.** The strength figures are exact or clearly bounded, never rough guesses.
4. **Accessibility.** WCAG AA contrast in light and dark themes, 44px touch targets, keyboard operation, and
   labels and live regions for screen readers.
5. **Readability over cleverness.** Plain functions, descriptive names, and comments that explain *why*.
6. **Lightweight.** Few dependencies, and one file each for the page and the app.

## Layout

| Path | Notes |
|---|---|
| `public/index.html` | The whole page: CSS, HTML, then the script in numbered sections (1. Constants … 10. Startup), then the word list in `<script type="text/plain" id="wordlist">`. Edit it directly. |
| `app.py` | The Flask app: serves the page, runs `/api/pwpush`, sets security headers. |
| `tests/test_app.py` | pytest suite for `app.py`. Fakes `requests.post`, so pwpush is never contacted. |
| `pyproject.toml`, `uv.lock`, `.python-version` | Managed by uv. Python 3.11+ is supported; 3.13 is the default. |

## Commands

```sh
uv run pytest                          # server tests (must pass)
uv run --python 3.11 --isolated pytest # oldest supported Python
uv run app.py                          # production server (Waitress) on 127.0.0.1:8000
uv run flask --app app run --debug     # development only; never expose debug mode
uv add <package>                       # dependencies go through uv, never pip
```

For local testing without contacting pwpush, point `PWPUSH_URL` at a mock on `http://127.0.0.1:<port>`.
Plain HTTP is allowed only for localhost.

## Rules that must hold

### Randomness and math (page)

- **Randomness:** all randomness goes through `randomInt()`, which uses `crypto.getRandomValues` with
  rejection sampling. Never use `Math.random()` or a bare `% n`.
- **Exact entropy:** `entropyBits()` is exact only because the word list is unique, lowercase a–z only, and
  prefix-free (no word is the start of another), and because separators and symbols are never letters.
  `checkWordList()` checks the list at start-up. Keep any new option injective: every choice must produce a
  distinct password, and its bits must be added to `entropyBits()`.
- **Fixed rules add no bits:** a deterministic rule, such as "Capitalize every word", adds no entropy.
- **Log domain:** strength math stays in log2 (`bruteForceLog2`, `formatDuration`). Never compute
  `2 ** bits` for large values; it overflows above about 1,024 bits.
- **Attack model:** the speed is `GUESSES_PER_SECOND`. Keep `GUESSES_PER_SECOND_LABEL`, the text shown,
  in step with it.
- **Cross-checks:** check any math change against an independent calculation, such as Python big integers.

### Server trust (page and app)

- **The one off-device feature:** pwpush is the only feature that sends a password off the device. Anything
  sending data through the server must carry the **via server** badge, and the user must see the notice
  `#pwpush-notice` before data is sent. Keep the notice short.
- **Accurate privacy note:** `#data-note` must stay accurate in both modes.
- **No unverifiable claims:** never state server behaviour the page can't verify, such as "the server
  doesn't store it".

### Page security

- **Server data is untrusted:** never put server-provided values into `innerHTML`. Use `textContent`,
  `new Option()`, or `escapeHTML()` for generated text. Check the shape of server responses
  (`isServiceDescription`) before using them.
- **No inline `style="..."` attributes:** the Content Security Policy blocks them. Use the `<style>` block,
  or `element.style` from script.
- **No external requests:** no new external requests, analytics or tracking. The CSP allows only `'self'`.
- **API path:** keep the API path relative (`"api/pwpush"`), so the app works under a path prefix.
- **Hidden elements:** use the `hidden` attribute. The global `[hidden] { display: none !important; }` rule
  must stay, because components set their own `display`.
- **Clipboard writes:** writes that follow a network request must start inside the click or submit handler.
  `copyWhenReady()` does this for Safari.
- **Saved settings:** settings live in `localStorage` under `jh-pw-generator`, with short field names. Stay backwards
  compatible, and validate everything on load.

### App security

- **No payload storage or logging:** never store or log passwords or request bodies.
- **Validate everything:** keep the `Origin` check, the JSON-only rule, the input limits and
  `MAX_CONTENT_LENGTH`.
- **pwpush calls:** use HTTPS only (`validated_pwpush_url`), always pass `allow_redirects=False`, and always
  set a timeout.
- **CSP hashes:** the CSP hashes are computed from `index.html` automatically. Keep it that way; don't
  hard-code hashes.
- **Proxy headers:** ProxyFix decides which `X-Forwarded-*` headers to trust, and Waitress runs with
  `clear_untrusted_proxy_headers=False`. Both are needed behind a reverse proxy. Without either, every push
  fails the origin check.
- **API contract:** the API contract is defined in `app.py` (GET description, POST request and response) and
  relied on by the page (`isServiceDescription`, `requestPush`). Change both sides and the tests together.
- **Expiry codes:** `DURATION_CODE_BY_DAYS` follows pwpush's API v2 codes
  (https://us.pwpush.com/help/api/pushes). Check them there before changing anything.

## Checking a change

- **Server changes:** `uv run pytest` passes on 3.13 and 3.11. New behaviour gets a test.
- **Page changes:** check in a browser.
  - Open `public/index.html` from disk: the generator works, and there's no pwpush button.
  - Run `app.py` against a mock pwpush: the full push flow works, and the console shows no CSP violations.
  - Check light and dark themes at desktop width and at about 390px.
  - Check keyboard-only use.
- **Contrast:** colour changes still meet 4.5:1 for text and 3:1 for field outlines.
- **Docs:** `README.md` and this file still describe the project accurately. Update them in the same change.

## Style

- **Python:** constants and settings at the top, small functions with docstrings, error messages written for
  end users.
- **JavaScript:** a native ES module, `const` by default, named functions, and comments that explain *why*.
  Keep the numbered section layout.
- **User-facing text:** short and plain, in sentence case.
