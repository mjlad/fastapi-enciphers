import asyncio
import base64
import json
from pathlib import Path
from unittest.mock import Mock, patch

import orjson
import pytest
from enciphers import Backend, Encipher
from fastapi import FastAPI, Request, WebSocket
from starlette.testclient import TestClient

from fastapi_enciphers import EnciphersMiddleware


BACKENDS = (Backend.AES256_GCM, Backend.XCHACHA20_POLY1305)
KEY = 0x00112233445566778899AABBCCDDEEFF  # Test key only.
PAYLOAD = {"user_id": 1, "name": "مرحبا"}
V2_FIXTURE = json.loads(
    (Path(__file__).parent / "fixtures" / "v2_tokens.json").read_text(encoding="utf-8")
)


@pytest.fixture(params=BACKENDS, ids=("aes", "xchacha"))
def backend(request):
    return request.param


def make_app(backend, **options):
    app = FastAPI()
    if "key" not in options and "key_env" not in options:
        options["key"] = KEY
    app.add_middleware(EnciphersMiddleware, backend=backend, **options)

    @app.post("/session")
    async def write_session(request: Request):
        request.session.update(PAYLOAD)
        return {"ok": True}

    @app.get("/session")
    async def read_session(request: Request):
        return dict(request.session)

    @app.delete("/session")
    async def clear_session(request: Request):
        request.session.clear()
        return {"ok": True}

    @app.get("/untouched")
    async def untouched():
        return {"ok": True}

    @app.websocket("/ws")
    async def websocket_session(websocket: WebSocket):
        await websocket.accept()
        await websocket.send_json(dict(websocket.session))
        await websocket.close()

    return app


def test_http_session_round_trip_and_clear(backend):
    with TestClient(make_app(backend)) as client:
        empty = client.get("/session")
        assert empty.json() == {}
        assert "set-cookie" not in empty.headers

        written = client.post("/session")
        assert written.status_code == 200
        assert "Cookie" in written.headers["vary"]
        cookie = written.headers["set-cookie"].lower()
        assert "max-age=1209600" in cookie
        assert "httponly" in cookie
        assert "samesite=lax" in cookie
        token = client.cookies["session"]
        assert orjson.loads(Encipher(backend, key=KEY).decrypt(token)) == PAYLOAD

        restored = client.get("/session")
        assert restored.json() == PAYLOAD
        assert "set-cookie" not in restored.headers
        assert "set-cookie" not in client.get("/untouched").headers

        cleared = client.delete("/session")
        assert "expires=Thu, 01 Jan 1970 00:00:00 GMT" in cleared.headers["set-cookie"]
        assert client.get("/session").json() == {}
        assert "set-cookie" not in client.delete("/session").headers


@pytest.mark.parametrize("max_age", [None, 0])
def test_non_expiring_sessions_use_none(backend, max_age):
    with TestClient(make_app(backend, max_age=max_age)) as client:
        with patch("fastapi_enciphers.middleware.time.time", return_value=1):
            response = client.post("/session")
        assert response.status_code == 200
        assert "max-age=" not in response.headers["set-cookie"].lower()
        assert "expires=" not in response.headers["set-cookie"].lower()
        token = response.cookies["session"]
        assert orjson.loads(Encipher(backend, key=KEY).decrypt(token)) == PAYLOAD
        assert client.get("/session").json() == PAYLOAD


def test_max_age_is_enforced_even_if_client_replays_expired_cookie(backend):
    with TestClient(make_app(backend, max_age=60)) as client:
        with patch("fastapi_enciphers.middleware.time.time", return_value=1):
            response = client.post("/session")
        assert "Max-Age=60" in response.headers["set-cookie"]
        token = response.cookies["session"]
        with pytest.raises(ValueError):
            Encipher(backend, key=KEY).decrypt(token)
        replay = client.get("/session", headers={"Cookie": f"session={token}"})
        assert replay.json() == {}


@pytest.mark.parametrize(
    "kind", ["malformed", "tampered", "expired", "purpose", "key", "backend", "json", "scalar"]
)
def test_invalid_cookie_starts_an_empty_session(backend, kind):
    cipher = Encipher(backend, key=KEY)
    token = cipher.encrypt(orjson.dumps(PAYLOAD))
    if kind == "malformed":
        token = "not-a-token"
    elif kind == "tampered":
        parts = token.split(".")
        ciphertext = bytearray(base64.urlsafe_b64decode(parts[2]))
        ciphertext[0] ^= 1
        parts[2] = base64.urlsafe_b64encode(ciphertext).decode()
        token = ".".join(parts)
    elif kind == "expired":
        token = cipher.encrypt(orjson.dumps(PAYLOAD), expires_at=1)
    elif kind == "purpose":
        token = cipher.encrypt(orjson.dumps(PAYLOAD), purpose="password-reset")
    elif kind == "key":
        token = Encipher(backend, key=KEY + 1).encrypt(orjson.dumps(PAYLOAD))
    elif kind == "backend":
        other = next(item for item in BACKENDS if item != backend)
        token = Encipher(other, key=KEY).encrypt(orjson.dumps(PAYLOAD))
    elif kind == "json":
        token = cipher.encrypt(b"invalid json")
    elif kind == "scalar":
        token = cipher.encrypt(b"42")

    with TestClient(make_app(backend)) as client:
        client.cookies.set("session", token)
        assert client.get("/session").json() == {}
        assert client.post("/session").status_code == 200
        assert client.get("/session").json() == PAYLOAD


@pytest.mark.parametrize("case", V2_FIXTURE["cases"])
def test_v2_cookie_compatibility(case):
    backend = getattr(Backend, case["backend"])
    with TestClient(make_app(backend, key=V2_FIXTURE["key"])) as client:
        client.cookies.set("session", case["token"])
        response = client.get("/session")
        expected = (
            json.loads(V2_FIXTURE["payload"])
            if case["purpose"] is None and case["expires_at"] != 1
            else {}
        )
        assert response.json() == expected
        assert "set-cookie" not in response.headers


@pytest.mark.parametrize("key", [0, KEY, 2**128 - 1])
def test_direct_and_environment_keys_share_sessions_across_instances(backend, key, monkeypatch):
    monkeypatch.setenv("ENCIPHERS_TEST_KEY", str(key))
    with TestClient(make_app(backend, key=key)) as writer:
        token = writer.post("/session").cookies["session"]
    with TestClient(make_app(backend, key_env="ENCIPHERS_TEST_KEY")) as reader:
        reader.cookies.set("session", token)
        assert reader.get("/session").json() == PAYLOAD


def test_default_key_is_random_only_when_both_sources_are_none(backend):
    with patch("fastapi_enciphers.middleware.secrets.randbits", return_value=KEY) as random_key:
        middleware = EnciphersMiddleware(FastAPI(), backend=backend)
    random_key.assert_called_once_with(128)
    token = middleware.cipher.encrypt(orjson.dumps(PAYLOAD))
    assert orjson.loads(Encipher(backend, key=KEY).decrypt(token)) == PAYLOAD


@pytest.mark.parametrize(
    "options",
    [
        {"key": KEY, "key_env": "ENCIPHERS_TEST_KEY"},
        {"key": 0, "key_env": "ENCIPHERS_TEST_KEY"},
        {"key_env": "ENCIPHERS_MISSING_KEY"},
        {"key_env": ""},
    ],
)
def test_invalid_key_configuration_raises(backend, options, monkeypatch):
    monkeypatch.setenv("ENCIPHERS_TEST_KEY", str(KEY))
    monkeypatch.delenv("ENCIPHERS_MISSING_KEY", raising=False)
    with pytest.raises(ValueError):
        EnciphersMiddleware(FastAPI(), backend=backend, **options)


@pytest.mark.parametrize("value", ["not-an-integer", "-1", str(2**128)])
def test_invalid_environment_key_raises(backend, value, monkeypatch):
    monkeypatch.setenv("ENCIPHERS_TEST_KEY", value)
    with pytest.raises(ValueError):
        EnciphersMiddleware(FastAPI(), backend=backend, key_env="ENCIPHERS_TEST_KEY")


def test_custom_cookie_attributes_apply_to_writes_and_deletion(backend):
    app = make_app(
        backend, session_cookie="auth", path="/", domain="testserver.local",
        same_site="strict", https_only=True, max_age=300,
    )
    with TestClient(app, base_url="https://testserver.local") as client:
        written = client.post("/session")
        assert "auth" in client.cookies
        assert client.get("/session").json() == PAYLOAD
        deleted = client.delete("/session")
        for response in (written, deleted):
            cookie = response.headers["set-cookie"].lower()
            assert cookie.startswith("auth=")
            for attribute in ("path=/", "domain=testserver.local", "samesite=strict", "httponly", "secure"):
                assert attribute in cookie


@pytest.mark.parametrize("authenticated", [False, True])
def test_websocket_reads_session_cookie(backend, authenticated):
    with TestClient(make_app(backend)) as client:
        if authenticated:
            client.post("/session")
        with client.websocket_connect("/ws") as websocket:
            assert websocket.receive_json() == (PAYLOAD if authenticated else {})


def test_lifespan_passes_through_without_session(backend):
    scope = {"type": "lifespan"}
    seen = []

    async def app(scope, receive, send):
        seen.append(scope)

    asyncio.run(EnciphersMiddleware(app, backend=backend, key=KEY)(scope, None, None))
    assert seen == [scope]
    assert "session" not in scope


def test_encryption_failure_is_not_silently_ignored(backend):
    async def app(scope, receive, send):
        scope["session"]["user_id"] = 1
        await send({"type": "http.response.start", "status": 200, "headers": []})

    middleware = EnciphersMiddleware(app, backend=backend, key=KEY)
    middleware.cipher = Mock(wraps=middleware.cipher)
    middleware.cipher.encrypt.side_effect = ValueError("randomness unavailable")
    client = TestClient(middleware)
    try:
        with pytest.raises(ValueError, match="randomness unavailable"):
            client.get("/")
    finally:
        client.close()
