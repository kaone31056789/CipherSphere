# CipherSphere

**[ciphersphere.kaone.in](https://ciphersphere.kaone.in)**

Lock text and files, and keep the only key. CipherSphere is a Flask demo of authenticated encryption: one click starts a 30-minute session, with no account, no database, and nothing a visitor submits kept on the server.

![Home page](docs/screenshots/home.png)

## A look around

**Lock.** Write, paste, or drop a file. It tears into two halves while the real encryption runs.

| Before | Locking |
|---|---|
| ![Lock page](docs/screenshots/lock.png) | ![Text tearing into two patterns](docs/screenshots/locking.png) |

**Save the key, then bring the halves back together.**

| Key saved | Unlock |
|---|---|
| ![Result page with the key saved](docs/screenshots/result.png) | ![Unlock page](docs/screenshots/unlock.png) |

**How it works**, told by scrolling, and the dark theme.

| Two halves | Dark theme |
|---|---|
| ![Two sheets of noise side by side](docs/screenshots/how.png) | ![Home page in the dark theme](docs/screenshots/home-dark.png) |

**On a phone.**

<img src="docs/screenshots/phone-home.png" width="240" alt="Home page on a phone"> <img src="docs/screenshots/phone-lock.png" width="240" alt="Lock page on a phone"> <img src="docs/screenshots/phone-result.png" width="240" alt="Result page on a phone">

## What it does

- **Lock and unlock** text, or files up to 2 MB, with AES-256-GCM, Fernet, or hybrid RSA-OAEP/AES-256-GCM.
- **Shows the key once.** The result page won't let you leave quietly without saving it.
- **Knows which lock was used**, because the encrypted envelope records it.
- **Vault in the browser.** Locked files can be kept in the visitor's own IndexedDB, never with their keys.
- **Try it on the home page.** That demo encrypts entirely in the browser, in the same CSPH v1 format the server uses.

Locking and unlocking in the demo tools happen on the server, so a file and its key pass through memory while the request runs. Larger uploads may be spooled to an automatically deleted temporary file by the web framework. Neither is saved or logged.

## The perimeter

| Risk | What stops it |
|---|---|
| Using the site to host files | The server stores nothing, so there is nothing to host |
| Flooding the expensive key-stretching step | Limits per session, per address, and in total, plus four operations at a time |
| Making new sessions to dodge limits | The address limit counts across sessions |
| Oversized or hostile input | 4 MB requests, 2 MB files, 20,000 characters, RSA keys up to 4096 bits |
| Forged or stretched sessions | Signed, HTTP-only cookies; the server checks the end time itself |
| Forged requests from other sites | CSRF tokens and a check of where the browser says the request came from |
| Injected scripts | A strict content security policy with no inline code |
| Something going wrong | `DEMO_ENABLED=false` closes sign-in and every tool |

Rate limits are counted in memory. The container runs a single process, so they cover the whole site and reset when it restarts.

## Run it

Python 3.12.

```sh
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.lock
flask --app app run -p 5050
```

Open <http://localhost:5050>. No configuration is needed locally. To run the tests: `pip install pytest && pytest`.

## Deploy

The repository has a `Dockerfile` that runs on any container host. The live site runs on [Coolify](https://coolify.io) behind a Cloudflare Tunnel.

| Setting | Value |
|---|---|
| Port | `8000` |
| Health check | `/healthz` |
| `SECRET_KEY` | Optional in the container, which makes its own at each start. To keep sessions across deploys, set at least 32 random characters: `python -c "import secrets; print(secrets.token_urlsafe(48))"` |
| `TRUSTED_HOSTS` | Your hostname |
| `CLIENT_IP_HEADER` | `CF-Connecting-IP` behind Cloudflare |

Every setting is described in [.env.example](.env.example). Set `DEMO_ACCESS_CODE` to require a shared code.

## Layout

```text
app.py, wsgi.py              entry points
ciphersphere/
  __init__.py                application factory
  settings.py                environment settings and limits
  security.py                sessions, limits, request checks, headers
  encryption.py              CSPH v1 cryptography
  forms.py, routes.py        validation and pages
  templates/                 pages; every form works without JavaScript
  static/js/sheet.js         the two-sheet pattern shader
  static/js/csph.js          CSPH v1 in the browser, for the home page demo
tests/                       round trips, limits, and perimeter checks
```

See [DESIGN.md](DESIGN.md) for the visual system and [PRODUCT.md](PRODUCT.md) for product rules. GSAP and Lenis are bundled in `static/vendor`; GSAP is free under its [standard licence](https://gsap.com/standard-license).
