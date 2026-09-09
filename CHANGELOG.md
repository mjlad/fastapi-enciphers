# Changelog

All notable changes to this package are documented here. Format
loosely follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [3.0.0] - 2026-09-09

Updated for `enciphers` 3.0.0. The middleware constructor and 2.x
session cookie format remain compatible.

### Changed
- Require `enciphers>=3,<4`, including the upstream fix for nonce
  generation across forked workers.
- Require `starlette>=1.0,<2`: the `Session` class used by this
  middleware was introduced in Starlette 1.0.
- Declare `itsdangerous>=2.1`, required to import Starlette's session
  module even when encryption is handled by `enciphers`.
- Document migration, shared environment keys, and Python 3.14 support.

### Fixed
- Preserve an explicitly supplied `key=0` instead of replacing it
  with a random key. Generate a random key only when both `key` and
  `key_env` are `None`; invalid explicit environment names now reach
  upstream validation.

### Added
- Regression tests for both backends, 2.x cookies, expiry, invalid
  tokens, key configuration, HTTP sessions, and WebSockets.
- Automated tests across Python 3.11–3.14 and the minimum Starlette
  version, required before publishing.

### Upgrading from 2.x
- Keep the same key and backend to retain existing sessions. Cookies
  minted by 2.x remain readable, including non-expiring cookies.
- `max_age=None` and `max_age=0` continue to disable expiry. The
  middleware passes `expires_at=None`, as required by `enciphers` 3;
  any direct calls to `encrypt(..., expires_at=0)` must be updated.
- Use a FastAPI version compatible with Starlette 1.x and upgrade all
  workers to receive the upstream nonce-generation fix.

## [2.0.0]

Updated to match the `enciphers` 2.0 rewrite (standard AEAD ciphers
instead of the previous custom substitution design). See that
package's own [CHANGELOG.md](https://github.com/mjlad/enciphers/blob/main/CHANGELOG.md)
for the underlying rationale.

### Added
- Every session token now binds `expires_at` inside the encrypted data
  itself whenever `max_age` is set (the default) — a captured cookie
  can't be replayed past that point even if a client ignores the
  cookie's own `Max-Age`. Setting `max_age=None` removes both, as
  before.

### Changed
- `EnciphersMiddleware`'s `step: int | None` parameter replaced with
  `backend: Backend = Backend.AES256_GCM` — pass a `Backend` enum
  member, e.g. `Backend.AES256_GCM` or `Backend.XCHACHA20_POLY1305`.
- The randomly-generated default key (when neither `key` nor `key_env`
  is passed) grew from 64 to 128 bits, matching `enciphers`' own key
  size increase.
- `enciphers` dependency pinned to `>= 2, < 3` (previously unpinned,
  which is what let this package silently break against the 2.0
  release in the first place).

### Removed
- The `step` parameter and the substitution-cipher concept it
  configured.

### Upgrading from 0.1.x
Existing session cookies minted by 0.1.x cannot be read after
upgrading — they'll simply fail to decrypt and the request gets a
fresh, empty session (the existing `except Exception` fallback in
`__call__` already handles this gracefully; no code change needed on
your end).

## [0.1.0]

Initial release, built on `enciphers` 0.x (custom substitution cipher
with HMAC-SHA256).
