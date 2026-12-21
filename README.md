# python-jwt&nbsp;&nbsp;&nbsp;[![Build Status](https://github.com/nullpointer-hq/python-jwt/actions/workflows/ci.yml/badge.svg)](https://github.com/nullpointer-hq/python-jwt/actions/workflows/ci.yml) [![PyPI version](https://badge.fury.io/py/python-jwt.svg)](https://badge.fury.io/py/python-jwt)

Module for generating and verifying [JSON Web Tokens](https://datatracker.ietf.org/doc/html/rfc7519).

***Deprecated:** this module is in security/compatibility maintenance only, and importing it raises a `DeprecationWarning`. Originally written by David Halls (`davedoesdev`), now maintained by [`nullpointer-hq`](https://github.com/nullpointer-hq/python-jwt). For new projects, use [`PyJWT`](https://github.com/jpadilla/pyjwt) or [`jwcrypto`](https://jwcrypto.readthedocs.io).*

- **Note:** 4.1.1 fixes a signature bypass in `verify_jwt()` when `pub_key` is falsy. 4.1.2 adds input validation hardening. Neither is on PyPI yet. See [SECURITY.md](SECURITY.md).
- **Note:** Versions 3.3.4 and later fix a [vulnerability](https://github.com/davedoesdev/python-jwt/security/advisories/GHSA-5p8v-58qm-c7fp) (CVE-2022-39227) in JSON Web Token verification which lets an attacker with a valid token re-use its signature with modified claims. Please upgrade!
- **Note:** From version 2.0.1 the namespace has changed from `jwt` to `python_jwt`, in order to avoid conflict with [PyJWT](https://github.com/jpadilla/pyjwt).
- **Note:** Versions 1.0.0 and later fix a [vulnerability](https://www.timmclean.net/2015/02/25/jwt-alg-none.html) in JSON Web Token verification so please upgrade if you're using this functionality. `verify_jwt` requires you to specify which signature algorithms are allowed.
- Uses [jwcrypto](https://jwcrypto.readthedocs.io) to do the heavy lifting.
- Supports [__RS256__, __RS384__, __RS512__](https://tools.ietf.org/html/rfc7518#section-3.3), [__PS256__, __PS384__, __PS512__](https://tools.ietf.org/html/rfc7518#section-3.5), [__HS256__, __HS384__, __HS512__](https://tools.ietf.org/html/rfc7518#section-3.2), [__ES256__, __ES384__, __ES512__](https://tools.ietf.org/html/rfc7518#section-3.4), [__ES256K__](https://tools.ietf.org/html/draft-ietf-cose-webauthn-algorithms-05#section-3.2), [__EdDSA__](https://tools.ietf.org/html/rfc8037#section-3.1) and [__none__](https://tools.ietf.org/html/rfc7518#section-3.6) signature algorithms.
- Tests use `pytest` and live in `tests/`.
- CI runs on Python 3.10 to 3.14 and against the minimum supported `jwcrypto` (1.4.2).

Example:

```python
import python_jwt as jwt, jwcrypto.jwk as jwk, datetime
key = jwk.JWK.generate(kty='RSA', size=2048)
payload = { 'foo': 'bar', 'wup': 90 }
token = jwt.generate_jwt(payload, key, 'PS256', datetime.timedelta(minutes=5))
header, claims = jwt.verify_jwt(token, key, ['PS256'])
for k in payload: assert claims[k] == payload[k]
```


## Installation

```shell
pip install python_jwt
```

This installs the latest release on PyPI, which does not yet include 4.1.1 or 4.1.2. Until it does, install from this repository:

```shell
pip install git+https://github.com/nullpointer-hq/python-jwt.git
```

## Another Example

You can read and write keys from and to PEM-format strings:

```python
import python_jwt as jwt, jwcrypto.jwk as jwk, datetime
key = jwk.JWK.generate(kty='RSA', size=2048)
priv_pem = key.export_to_pem(private_key=True, password=None)
pub_pem = key.export_to_pem()
payload = { 'foo': 'bar', 'wup': 90 }
priv_key = jwk.JWK.from_pem(priv_pem)
pub_key = jwk.JWK.from_pem(pub_pem)
token = jwt.generate_jwt(payload, priv_key, 'RS256', datetime.timedelta(minutes=5))
header, claims = jwt.verify_jwt(token, pub_key, ['RS256'])
for k in payload: assert claims[k] == payload[k]
```

## Licence

[MIT](LICENCE)

## Tests

```shell
pytest -v tests/
```

With branch coverage:

```shell
pytest -v --cov=python_jwt --cov-branch --cov-report=term-missing tests/
```

See [coverage.py](https://coverage.readthedocs.io/) for coverage options.

## Benchmarks

```shell
make bench
```

Here are historical results on a laptop with an Intel Core i5-4300M 2.6Ghz CPU and 8Gb RAM running Ubuntu 17.04.

Generate Key|user (ns)|sys (ns)|real (ns)
:--|--:|--:|--:
RSA|103,100,000|200,000|103,341,537

Generate Token|user (ns)|sys (ns)|real (ns)
:--|--:|--:|--:
HS256|220,000|0|226,478
HS384|220,000|0|218,233
HS512|230,000|0|225,823
PS256|1,530,000|10,000|1,536,235
PS384|1,550,000|0|1,549,844
PS512|1,520,000|10,000|1,524,844
RS256|1,520,000|10,000|1,524,565
RS384|1,530,000|0|1,528,074
RS512|1,510,000|0|1,526,089

Load Key|user (ns)|sys (ns)|real (ns)
:--|--:|--:|--:
RSA|210,000|3,000|210,791

Verify Token|user (ns)|sys (ns)|real (ns)
:--|--:|--:|--:
HS256|100,000|0|101,478
HS384|100,000|10,000|103,014
HS512|110,000|0|104,323
PS256|230,000|0|231,058
PS384|240,000|0|237,551
PS512|240,000|0|232,450
RS256|230,000|0|227,737
RS384|230,000|0|230,698
RS512|230,000|0|228,624
