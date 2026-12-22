"""The demo's promises: it locks and unlocks, stores nothing, and resists misuse."""

import base64
import html
import io
import re
import time

import pytest

from ciphersphere import create_app
from ciphersphere.security import validate_runtime_security


def make(**config):
    return create_app({"SECRET_KEY": "t" * 40, "PRODUCTION": False, "SESSION_COOKIE_SECURE": False,
                       "WTF_CSRF_ENABLED": False, "DEMO_ENABLED": True, "DEMO_ACCESS_CODE": "", **config})


@pytest.fixture
def client():
    client = make().test_client()
    client.post("/login")
    return client


def value(page, name):
    if name == "payload":
        return re.search(r"base64,([^\"]+)\"", page.get_data(as_text=True)).group(1)
    return html.unescape(re.search(rf'data-{name}="([^"]*)"', page.get_data(as_text=True)).group(1))


def error(page):
    return html.unescape(re.search(r"data-error[^>]*>([^<]+)<", page.get_data(as_text=True)).group(1))


@pytest.mark.parametrize("algorithm", ["AES", "Fernet", "RSA"])
def test_text_round_trip(client, algorithm):
    locked = client.post("/encrypt", data={"text": "Café at <nine>", "algorithm": algorithm})
    assert locked.status_code == 200
    opened = client.post("/decrypt", data={"text": value(locked, "payload"), "key": value(locked, "key")})
    assert "Café at &lt;nine&gt;" in opened.get_data(as_text=True)


@pytest.mark.parametrize("algorithm", ["AES", "Fernet", "RSA"])
def test_file_round_trip(client, algorithm):
    original = bytes(range(256)) * 40
    locked = client.post("/encrypt", data={"file": (io.BytesIO(original), "../../photo.png"), "algorithm": algorithm})
    envelope = base64.b64decode(value(locked, "payload"))
    opened = client.post("/decrypt", data={"file": (io.BytesIO(envelope), "x.encrypted"), "key": value(locked, "key")})
    assert base64.b64decode(value(opened, "payload")) == original
    assert "photo.png" in opened.get_data(as_text=True) and ".." not in value(opened, "name")


def test_wrong_key_and_altered_data_release_nothing(client):
    locked = client.post("/encrypt", data={"text": "secret words", "algorithm": "AES"})
    payload, key = value(locked, "payload"), value(locked, "key")
    altered = bytearray(base64.b64decode(payload)); altered[-1] ^= 1
    first = client.post("/decrypt", data={"text": payload, "key": "not the right key"})
    second = client.post("/decrypt", data={"text": base64.b64encode(altered).decode(), "key": key})
    assert first.status_code == second.status_code == 422
    assert error(first) == error(second)
    assert b"secret words" not in first.data + second.data


@pytest.mark.parametrize("data", [
    {}, {"text": "  "}, {"text": "hi", "key": "short"}, {"text": "hi", "algorithm": "ROT13"},
    {"text": "x" * 20_001}, {"text": "hi", "algorithm": "RSA", "key": "not an rsa key at all"},
])
def test_bad_encrypt_input_is_explained(client, data):
    page = client.post("/encrypt", data={"algorithm": "AES", **data})
    assert page.status_code == 422 and error(page)


@pytest.mark.parametrize("text", ["hello", "é", "Q1NQSA==", "Q1NQSAEB"])
def test_not_our_ciphertext(client, text):
    page = client.post("/decrypt", data={"text": text, "key": "k"})
    assert page.status_code == 422


def test_oversized_rsa_key_refused(client):
    from cryptography.hazmat.primitives.asymmetric import rsa
    from ciphersphere.encryption import EncryptionManager
    key = EncryptionManager._serialize_private_key(rsa.generate_private_key(65537, 5120))
    assert client.post("/encrypt", data={"text": "hi", "algorithm": "RSA", "key": key}).status_code == 422


def test_size_limits(client):
    assert client.post("/encrypt", data={"file": (io.BytesIO(b"x" * (2 * 1048576 + 1)), "a"), "algorithm": "AES"}).status_code == 422
    assert client.post("/encrypt", data={"file": (io.BytesIO(b"x" * (5 * 1048576)), "a"), "algorithm": "AES"}).status_code == 413


def test_tools_need_a_session():
    client = make().test_client()
    for path in ("/encrypt", "/decrypt", "/vault"):
        assert client.get(path).location == "/login"
    assert client.post("/encrypt", data={"text": "hi"}).status_code == 401


def test_session_expires_on_the_servers_clock(client, monkeypatch):
    assert client.get("/encrypt").status_code == 200
    later = time.time() + 31 * 60
    monkeypatch.setattr("ciphersphere.security.time", lambda: later)
    assert client.get("/encrypt").location == "/login"


def test_forged_session_refused(client):
    from flask.sessions import SecureCookieSessionInterface
    other = make(SECRET_KEY="z" * 40)
    forged = SecureCookieSessionInterface().get_signing_serializer(other).dumps({"demo": {"id": "x", "until": 9999999999}})
    fresh = make().test_client(); fresh.set_cookie("ciphersphere", forged)
    assert fresh.get("/encrypt").location == "/login"


def test_access_code():
    client = make(DEMO_ACCESS_CODE="open sesame").test_client()
    assert client.post("/login", data={"code": "nope"}).status_code == 422
    assert client.post("/login", data={}).status_code == 422
    assert client.post("/login", data={"code": "open sesame"}).status_code == 302


def test_off_switch():
    app = make(); client = app.test_client(); client.post("/login")
    app.config["DEMO_ENABLED"] = False
    assert client.get("/").status_code == 200
    assert client.get("/login").status_code == client.get("/encrypt").status_code == 503
    assert client.post("/encrypt", data={"text": "hi"}).status_code == 503


def test_csrf_and_cross_site_posts_blocked():
    client = make(WTF_CSRF_ENABLED=True).test_client()
    assert client.post("/login").status_code == 400
    client = make().test_client()
    assert client.post("/login", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403


def test_login_limit_and_retry_after():
    client = make().test_client()
    codes = []
    for _ in range(11):
        codes.append(client.post("/login").status_code); client.post("/logout")
    assert codes == [302] * 10 + [429]
    assert int(client.post("/login").headers["Retry-After"]) > 0


def test_new_sessions_do_not_reset_the_address_limit():
    app = make(LIMIT_LOGIN_PER_ADDRESS=(999, 60), LIMIT_CRYPTO_PER_SESSION=(2, 60), LIMIT_CRYPTO_PER_ADDRESS=(3, 60))
    codes = []
    for _ in range(2):
        client = app.test_client(); client.post("/login")
        codes += [client.post("/decrypt", data={"text": "Q1NQSAECAAAAAAA=", "key": "k"}).status_code for _ in range(3)]
    assert codes == [422, 422, 429, 422, 429, 429]


def test_proxy_header_only_trusted_when_configured():
    for header, expected in (("", 429), ("CF-Connecting-IP", 302)):
        client = make(CLIENT_IP_HEADER=header, LIMIT_LOGIN_PER_ADDRESS=(1, 60)).test_client()
        client.post("/login", headers={"CF-Connecting-IP": "203.0.113.1"}); client.post("/logout")
        assert client.post("/login", headers={"CF-Connecting-IP": "203.0.113.2"}).status_code == expected


def test_unknown_host_refused():
    client = make(TRUSTED_HOSTS=["example.com"]).test_client()
    assert client.get("/", headers={"Host": "evil.test"}).status_code == 400
    assert client.get("/", headers={"Host": "example.com"}).status_code == 200


def test_headers_and_no_inline_code(client):
    for path in ("/", "/encrypt", "/decrypt", "/vault", "/nowhere"):
        page = client.get(path); text = page.get_data(as_text=True)
        assert "default-src 'none'" in page.headers["Content-Security-Policy"]
        assert "unsafe" not in page.headers["Content-Security-Policy"]
        assert page.headers["Cache-Control"] == "private, no-store"
        assert not re.search(r"<script(?![^>]*\bsrc=)|<style|\sstyle=|\son\w+=", text)
        assert "supabase" not in text.lower()


def test_nothing_sensitive_is_logged(client, caplog):
    locked = client.post("/encrypt", data={"text": "my private words", "algorithm": "AES"})
    client.post("/decrypt", data={"text": value(locked, "payload"), "key": "a wrong key here"})
    assert "my private words" not in caplog.text and value(locked, "key") not in caplog.text


def test_removed_account_routes_are_gone(client):
    for path in ("/register", "/admin", "/admin/users", "/profile", "/auth/google", "/forgot_password", "/shared_files"):
        assert client.get(path).status_code == 404


def test_production_refuses_weak_config():
    app = make()
    app.config.update(PRODUCTION=True, SECRET_KEY="short", SESSION_COOKIE_SECURE=True)
    with pytest.raises(RuntimeError):
        validate_runtime_security(app)
