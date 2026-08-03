# Changelog

All notable changes to this package are documented here. Format
loosely follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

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
