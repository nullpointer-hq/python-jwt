# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| >= 4.1.2 | Yes (security and compatibility fixes) |
| <= 4.1.1 | No — upgrade to 4.1.2 or migrate to an actively developed library (e.g. `PyJWT` or `jwcrypto` directly) |

## Fixed Vulnerabilities

- **4.1.2**: Hardened input and claim validation:
  - `generate_jwt()` now rejects falsy non-`None` signing keys (e.g., empty `JWK()`) instead of silently downgrading to `alg: 'none'`.
  - `verify_jwt()` rejects `bool`, non-numeric, and non-finite (`NaN`, `Infinity`, `-Infinity`) values for `iat`, `nbf`, and `exp`.
  - `verify_jwt()` rejects non-string `alg` headers and non-string entries in `allowed_algs`.
  - Both `verify_jwt()` and `process_jwt()` reject non-object JSON headers/claims and non-`str` inputs, and anchor the compact JWT regex with `\A...\Z` (rejecting trailing newlines).
- **4.1.1**: Fixed signature verification bypass in `verify_jwt()` when `pub_key` is falsy (`None` or an empty `JWK()`) and `'none'` is present in `allowed_algs`. Also ensures `token.is_valid` is checked after `JWS.deserialize()` and rejects `alg: 'none'` tokens carrying a non-empty signature (RFC 7518 §3.6).
- **3.3.4**: Fixed CVE-2022-39227 (GHSA-5p8v-58qm-c7fp), JWS JSON/compact polyglot claim forgery.

## Reporting a Vulnerability

Please report security issues privately via:

- GitHub Private Vulnerability Reporting on `nullpointer-hq/python-jwt`, or
- Email: `hire.nullpointer@proton.me`

Please include a minimal local reproducer and affected version. Do not disclose unpatched vulnerabilities in public issues.
