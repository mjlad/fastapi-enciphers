# fastapi-enciphers

Encrypted session middleware for FastAPI using [enciphers](https://pypi.org/project/enciphers/).

Replaces Starlette's default signed cookie session with a fully encrypted one.

> **Version 2.0 note**: updated to match `enciphers` 2.0's AEAD rewrite.
> The `step` parameter no longer exists — see
> [CHANGELOG.md](CHANGELOG.md) for exactly what changed and why.

## Installation

```bash
pip install fastapi-enciphers
```

## Usage

```python
from fastapi import FastAPI, Request
from fastapi_enciphers import EnciphersMiddleware
from enciphers import Backend

app = FastAPI()
app.add_middleware(EnciphersMiddleware, backend=Backend.AES256_GCM, key=42)

@app.get("/login")
async def login(request: Request):
    request.session["user_id"] = 1
    return {"status": "logged in"}

@app.get("/profile")
async def profile(request: Request):
    return {"user_id": request.session.get("user_id")}
```

## Configuration

| Parameter | Type | Default | Description |
|---|---|---|---|
| `backend` | `Backend` | `Backend.AES256_GCM` | `Backend.AES256_GCM` or `Backend.XCHACHA20_POLY1305` |
| `key` | `int` | random | Secret key, a 128-bit value |
| `key_env` | `str` | None | Environment variable for key |
| `session_cookie` | `str` | `"session"` | Cookie name |
| `max_age` | `int` | 1209600 | Cookie lifetime in seconds |
| `path` | `str` | `"/"` | Cookie path |
| `same_site` | `str` | `"lax"` | SameSite flag |
| `https_only` | `bool` | `False` | Secure flag |
| `domain` | `str` | None | Cookie domain |

> If `key` is not provided, a random 128-bit value is generated at
> startup — fine for local development, but every process in a real
> deployment needs to share the same key, or sessions won't be
> portable between them.

> **Warning:** Do not use `EnciphersMiddleware` together with Starlette's `SessionMiddleware`.

## Session expiry

Whenever `max_age` is set (the default), every session token also
carries that same expiry bound inside the encrypted data itself, not
just in the cookie's own `Max-Age` attribute — a copy of the cookie
can't be replayed past that point even if a client ignores its
expiration. Setting `max_age=None` removes both.

## License

Apache-2.0 — Copyright 2026 Mejlad Alsubaie
