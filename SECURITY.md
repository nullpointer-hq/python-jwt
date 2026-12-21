# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 4.1.x (latest) | Security and compatibility fixes only |
| < 4.1 | No |

`python_jwt` is deprecated. For new projects, use `PyJWT` or `jwcrypto` directly.

## Fixed Vulnerabilities

- **4.1.1**: `verify_jwt()` signature bypass when `pub_key` is falsy and `'none'` is in `allowed_algs`. It now checks `token.is_valid` after `JWS.deserialize()` and rejects `alg: 'none'` tokens with a non-empty signature (RFC 7518 section 3.6).
- **3.3.4**: CVE-2022-39227 (GHSA-5p8v-58qm-c7fp), JWS JSON/compact polyglot claim forgery.

## Hardening

These are input validation changes, not fixes for known exploitable vulnerabilities.

- **4.1.2**:
  - `generate_jwt()` raises `ValueError` for a falsy non-`None` key (e.g. empty `JWK()`) instead of signing with `alg: 'none'`.
  - `verify_jwt()` rejects `bool`, non-numeric and non-finite (`NaN`, `Infinity`, `-Infinity`) values for `iat`, `nbf` and `exp`.
  - `verify_jwt()` rejects non-string `alg` headers and non-string entries in `allowed_algs`.
  - `verify_jwt()` and `process_jwt()` reject non-object JSON headers/claims, non-`str` input and trailing newlines.

## Reporting a Vulnerability

Report security issues privately via GitHub Private Vulnerability Reporting on `nullpointer-hq/python-jwt` or by email at `hire.nullpointer@proton.me`.

Include a minimal local reproducer and the affected version. Please do not open public issues for unpatched bugs.
