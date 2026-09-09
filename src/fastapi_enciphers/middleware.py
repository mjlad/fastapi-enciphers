from __future__ import annotations

import secrets
import time
import orjson
from typing import Literal
from starlette.datastructures import MutableHeaders
from starlette.middleware.sessions import Session
from starlette.requests import HTTPConnection
from starlette.types import ASGIApp, Message, Receive, Scope, Send
from enciphers import Encipher, Backend


class EnciphersMiddleware:
    """A session middleware for FastAPI/Starlette that uses enciphers for encryption.

    Replaces the default signed cookie with a fully encrypted one using enciphers.
    All other session behavior is identical to Starlette's SessionMiddleware.

    Usage::

        from enciphers import Backend
        from fastapi import FastAPI, Request
        from fastapi_enciphers import EnciphersMiddleware

        app = FastAPI()
        app.add_middleware(EnciphersMiddleware, key_env="CIPHER_KEY")

        @app.get("/login")
        async def login(request: Request):
            request.session["user_id"] = 1
            return {"status": "logged in"}

    Configuration::

        app.add_middleware(
            EnciphersMiddleware,
            backend = Backend.AES256_GCM,  # optional — this is already the default
            key_env = "CIPHER_KEY",  # stored random 128-bit key, as a decimal string
        )

    Warning::

        Do not use EnciphersMiddleware together with Starlette's SessionMiddleware.
    """

    def __init__(
        self,
        app: ASGIApp,
        backend: Backend = Backend.AES256_GCM,
        key: int | None = None,
        key_env: str | None = None,
        session_cookie: str = "session",
        max_age: int | None = 14 * 24 * 60 * 60,
        path: str = "/",
        same_site: Literal["lax", "strict", "none"] = "lax",
        https_only: bool = False,
        domain: str | None = None,
    ) -> None:
        self.app = app
        self.cipher = self._setup(backend, key, key_env)
        self.session_cookie = session_cookie
        self.max_age = max_age
        self.path = path
        self.security_flags = "httponly; samesite=" + same_site
        if https_only:
            self.security_flags += "; secure"
        if domain is not None:
            self.security_flags += f"; domain={domain}"

    @staticmethod
    def _setup(backend: Backend, key: int | None, key_env: str | None) -> Encipher:
        if key is None and key_env is None:
            key = secrets.randbits(128)
        return Encipher(backend, key=key, key_env=key_env)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        connection = HTTPConnection(scope)
        initial_session_was_empty = True

        if self.session_cookie in connection.cookies:
            token = connection.cookies[self.session_cookie]
            try:
                data = self.cipher.decrypt(token)
                scope["session"] = Session(orjson.loads(data))
                initial_session_was_empty = False
            except Exception:
                scope["session"] = Session()
        else:
            scope["session"] = Session()

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                session : Session = scope["session"]
                headers : MutableHeaders = MutableHeaders(scope=message)

                if session.accessed:
                    headers.add_vary_header("Cookie")

                if session.modified and session:
                    # Preserve zero max_age as no expiry. enciphers 3 rejects
                    # expires_at=0; non-expiring tokens must receive None.
                    expires_at = (
                        None if self.max_age in (None, 0)
                        else int(time.time()) + self.max_age
                    )
                    data = self.cipher.encrypt(orjson.dumps(dict(session)), expires_at=expires_at)
                    header_value = "{session_cookie}={data}; path={path}; {max_age}{security_flags}".format(
                        session_cookie = self.session_cookie,
                        data = data,
                        path = self.path,
                        max_age = f"Max-Age={self.max_age}; " if self.max_age else "",
                        security_flags = self.security_flags,
                    )
                    headers.append("Set-Cookie", header_value)

                elif session.modified and not initial_session_was_empty:
                    header_value = "{session_cookie}={data}; path={path}; {expires}{security_flags}".format(
                        session_cookie = self.session_cookie,
                        data = "null",
                        path = self.path,
                        expires = "expires=Thu, 01 Jan 1970 00:00:00 GMT; ",
                        security_flags = self.security_flags,
                    )
                    headers.append("Set-Cookie", header_value)

            await send(message)

        await self.app(scope, receive, send_wrapper)
