# CipherSphere project instructions

Read [PRODUCT.md](../PRODUCT.md) for product rules and [DESIGN.md](../DESIGN.md) for the visual system before changing either.

- Use the `create_app` factory; keep `app.py` and `wsgi.py` thin.
- The server stores nothing. Do not add a database, file storage, or accounts without being asked.
- Keep every abuse control in `security.py`. New work that encrypts or decrypts must run inside `crypto_slot()`.
- Keep the content security policy free of `unsafe-inline`: no inline scripts, styles, or handlers.
- Preserve the CSPH v1 envelope. `static/js/csph.js` must stay compatible with `encryption.py`.
- Never log submitted content or keys.
- Forms must work without JavaScript.
- Run `pytest` before finishing. Never commit `.env`, keys, or `instance/`.
