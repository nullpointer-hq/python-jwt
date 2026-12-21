# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| >= 4.1.2 | Yes (security and compatibility fixes) |
| <= 4.1.1 | No, upgrade to 4.1.2 or use `PyJWT` / `jwcrypto` directly |

## Fixed Vulnerabilities

- **4.1.2**:
  - `generate_jwt()` rejects falsy non-`None` keys (e.g. empty `JWK()`) instead of falling back to `alg: 'none'`.
  - `verify_jwt()` rejects `bool`, non-numeric, and non-finite (`NaN`, `Infinity`, `-Infinity`) values for `iat`, `nbf`, and `exp`.
  - `verify_jwt()` rejects non-string `alg` headers and non-string entries in `allowed_algs`.
  - `verify_jwt()` and `process_jwt()` reject non-object JSON headers/claims, non-`str` inputs, and trailing newlines (`\A...\Z`).
- **4.1.1**: Fixed `verify_jwt()` signature bypass when `pub_key` is falsy and `'none'` is in `allowed_algs`. Checks `token.is_valid` after `JWS.deserialize()` and rejects `alg: 'none'` tokens with a non-empty signature (RFC 7518 section 3.6).
- **3.3.4**: Fixed CVE-2022-39227 (GHSA-5p8v-58qm-c7fp), JWS JSON/compact polyglot claim forgery.

## Reporting a Vulnerability

Report security issues privately via GitHub Private Vulnerability Reporting on `nullpointer-hq/python-jwt` or by email at `hire.nullpointer@proton.me`.

Include a minimal local reproducer and the affected version. Please do not open public issues for unpatched bugs.
