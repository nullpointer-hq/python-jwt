"""Security and core regression tests for python_jwt (pytest)."""

import json
from calendar import timegm
from datetime import datetime, timedelta

import pytest
from jwcrypto.common import base64url_decode, base64url_encode
from jwcrypto.jwk import JWK

import python_jwt as jwt


@pytest.fixture(scope="module")
def rsa_key():
    return JWK.generate(kty="RSA", size=2048)


@pytest.fixture(scope="module")
def hs_key():
    return JWK.generate(kty="oct", size=256)


@pytest.fixture(scope="module")
def ec_key():
    return JWK.generate(kty="EC", crv="P-256")


@pytest.fixture(scope="module")
def ed_key():
    return JWK.generate(kty="OKP", crv="Ed25519")


def _forge_token(alg, claims, sig="forged_signature", extra_header=None):
    header = {"typ": "JWT", "alg": alg}
    if extra_header:
        header.update(extra_header)
    now = timegm(datetime.utcnow().utctimetuple())
    full_claims = {
        "iat": now,
        "nbf": now,
        "exp": now + 300,
    }
    full_claims.update(claims)
    h = base64url_encode(json.dumps(header, separators=(",", ":")))
    c = base64url_encode(json.dumps(full_claims, separators=(",", ":")))
    return f"{h}.{c}.{sig}"


# ---------------------------------------------------------------------------
# 1. No-key / falsy-key signature bypass regressions
# ---------------------------------------------------------------------------

def test_no_key_rejects_rs256_even_when_none_allowed():
    forged = _forge_token("RS256", {"sub": "admin", "role": "superuser"})
    with pytest.raises(jwt._JWTError, match="no key but alg is not none"):
        jwt.verify_jwt(forged, pub_key=None, allowed_algs=["RS256", "none"])


def test_no_key_rejects_hs256_even_when_none_allowed():
    forged = _forge_token("HS256", {"sub": "admin"})
    with pytest.raises(jwt._JWTError, match="no key but alg is not none"):
        jwt.verify_jwt(forged, pub_key=None, allowed_algs=["HS256", "none"])


def test_empty_jwk_rejected_even_when_none_allowed():
    forged = _forge_token("RS256", {"sub": "admin"})
    with pytest.raises(jwt._JWTError, match="empty key cannot verify signature"):
        jwt.verify_jwt(forged, pub_key=JWK(), allowed_algs=["RS256", "none"])


def test_alg_none_with_non_empty_signature_rejected():
    forged = _forge_token("none", {"sub": "anon"}, sig="junk")
    with pytest.raises(jwt._JWTError, match="alg none but signature is not empty"):
        jwt.verify_jwt(forged, pub_key=None, allowed_algs=["none"])


def test_alg_none_with_real_pub_key_rejected(rsa_key):
    tok = jwt.generate_jwt({"sub": "anon"}, None, "none", timedelta(minutes=5))
    with pytest.raises(Exception):
        jwt.verify_jwt(tok, pub_key=rsa_key, allowed_algs=["RS256", "none"])


def test_alg_none_rejected_when_not_allowed():
    tok = jwt.generate_jwt({"sub": "anon"}, None, "none", timedelta(minutes=5))
    with pytest.raises(jwt._JWTError, match="algorithm not allowed"):
        jwt.verify_jwt(tok, pub_key=None, allowed_algs=["RS256"])


def test_alg_none_accepted_when_no_key_and_explicitly_allowed():
    tok = jwt.generate_jwt({"sub": "anon"}, None, "none", timedelta(minutes=5))
    header, claims = jwt.verify_jwt(tok, pub_key=None, allowed_algs=["none"])
    assert header["alg"] == "none"
    assert claims["sub"] == "anon"


# ---------------------------------------------------------------------------
# 2. CVE-2022-39227 polyglot token regression
# ---------------------------------------------------------------------------

def test_cve_2022_39227_polyglot_rejected(rsa_key):
    tok = jwt.generate_jwt({"sub": "alice"}, rsa_key, "PS256", timedelta(minutes=60))
    header, payload, signature = tok.split(".")
    parsed_payload = json.loads(base64url_decode(payload))
    parsed_payload["sub"] = "bob"
    parsed_payload["exp"] = 2000000000
    fake_payload = base64url_encode(json.dumps(parsed_payload, separators=(",", ":")))
    polyglot = (
        '{"  ' + header + "." + fake_payload + '.":"",'
        '"protected":"' + header + '", "payload":"' + payload + '",'
        '"signature":"' + signature + '"}'
    )
    with pytest.raises(jwt._JWTError, match="invalid JWT format"):
        jwt.verify_jwt(polyglot, rsa_key, ["PS256"])
    with pytest.raises(jwt._JWTError, match="invalid JWT format"):
        jwt.process_jwt(polyglot)


# ---------------------------------------------------------------------------
# 3. Core round-trips and claim/header validation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "alg,fixture_name",
    [
        ("RS256", "rsa_key"),
        ("PS256", "rsa_key"),
        ("PS512", "rsa_key"),
        ("HS256", "hs_key"),
        ("ES256", "ec_key"),
        ("EdDSA", "ed_key"),
    ],
)
def test_sign_verify_round_trip(request, alg, fixture_name):
    key = request.getfixturevalue(fixture_name)
    tok = jwt.generate_jwt({"sub": "alice", "alg_test": alg}, key, alg, timedelta(minutes=5))
    header, claims = jwt.verify_jwt(tok, key, [alg])
    assert header["alg"] == alg
    assert header["typ"] == "JWT"
    assert claims["sub"] == "alice"
    assert claims["alg_test"] == alg


def test_tampered_payload_rejected(rsa_key):
    tok = jwt.generate_jwt({"sub": "alice"}, rsa_key, "PS256", timedelta(minutes=5))
    h, p, s = tok.split(".")
    data = json.loads(base64url_decode(p))
    data["sub"] = "mallory"
    bad = f"{h}.{base64url_encode(json.dumps(data))}.{s}"
    with pytest.raises(Exception):
        jwt.verify_jwt(bad, rsa_key, ["PS256"])


def test_wrong_key_rejected(rsa_key):
    other = JWK.generate(kty="RSA", size=2048)
    tok = jwt.generate_jwt({"sub": "alice"}, rsa_key, "RS256", timedelta(minutes=5))
    with pytest.raises(Exception):
        jwt.verify_jwt(tok, other, ["RS256"])


def test_disallowed_algorithm_rejected(rsa_key):
    tok = jwt.generate_jwt({"sub": "alice"}, rsa_key, "PS256", timedelta(minutes=5))
    with pytest.raises(jwt._JWTError, match="algorithm not allowed"):
        jwt.verify_jwt(tok, rsa_key, ["RS256"])


def test_expired_token_rejected(rsa_key):
    tok = jwt.generate_jwt({"sub": "alice"}, rsa_key, "PS256", timedelta(seconds=-10))
    with pytest.raises(jwt._JWTError, match="expired"):
        jwt.verify_jwt(tok, rsa_key, ["PS256"])


def test_future_nbf_rejected(rsa_key):
    tok = jwt.generate_jwt(
        {"sub": "alice"},
        rsa_key,
        "PS256",
        lifetime=timedelta(minutes=10),
        not_before=datetime.utcnow() + timedelta(minutes=5),
    )
    with pytest.raises(jwt._JWTError, match="not yet valid"):
        jwt.verify_jwt(tok, rsa_key, ["PS256"])


def test_future_iat_and_iat_skew():
    now = timegm(datetime.utcnow().utctimetuple())
    future_tok = _forge_token("none", {"sub": "alice", "iat": now + 60, "nbf": now, "exp": now + 300}, sig="")
    with pytest.raises(jwt._JWTError, match="issued in the future"):
        jwt.verify_jwt(future_tok, None, ["none"])
    _, claims = jwt.verify_jwt(future_tok, None, ["none"], iat_skew=timedelta(seconds=120))
    assert claims["sub"] == "alice"


def test_checks_optional_allows_missing_typ_and_time_claims():
    h = base64url_encode(json.dumps({"alg": "none"}, separators=(",", ":")))
    c = base64url_encode(json.dumps({"sub": "minimal"}, separators=(",", ":")))
    tok = f"{h}.{c}."
    with pytest.raises(jwt._JWTError, match="typ header not present"):
        jwt.verify_jwt(tok, None, ["none"], checks_optional=False)
    header, claims = jwt.verify_jwt(tok, None, ["none"], checks_optional=True)
    assert header == {"alg": "none"}
    assert claims == {"sub": "minimal"}


def test_other_headers_and_redefinition_guard(rsa_key):
    tok = jwt.generate_jwt(
        {"sub": "alice"},
        rsa_key,
        "RS256",
        timedelta(minutes=5),
        other_headers={"kid": "key-1"},
    )
    header, _ = jwt.verify_jwt(tok, rsa_key, ["RS256"])
    assert header["kid"] == "key-1"
    with pytest.raises(ValueError, match="re-specified"):
        jwt.generate_jwt(
            {"sub": "alice"},
            rsa_key,
            "RS256",
            timedelta(minutes=5),
            other_headers={"alg": "none"},
        )
    with pytest.raises(ValueError, match="re-specified"):
        jwt.generate_jwt(
            {"sub": "alice"},
            rsa_key,
            "RS256",
            timedelta(minutes=5),
            other_headers={"typ": "JWS"},
        )


def test_not_implemented_headers_rejected(rsa_key):
    tok_jku = jwt.generate_jwt(
        {"sub": "alice"},
        rsa_key,
        "RS256",
        timedelta(minutes=5),
        other_headers={"jku": "https://example.com/jwks.json"},
    )
    with pytest.raises(jwt._JWTError, match="header not implemented: jku"):
        jwt.verify_jwt(tok_jku, rsa_key, ["RS256"], ignore_not_implemented=False)
    tok_jwk = jwt.generate_jwt(
        {"sub": "alice"},
        rsa_key,
        "RS256",
        timedelta(minutes=5),
        other_headers={"jwk": {"kty": "RSA"}},
    )
    with pytest.raises(jwt._JWTError, match="header not implemented: jwk"):
        jwt.verify_jwt(tok_jwk, rsa_key, ["RS256"], ignore_not_implemented=False)


def test_process_jwt(rsa_key):
    tok = jwt.generate_jwt({"sub": "proc"}, rsa_key, "PS256", timedelta(minutes=5))
    header, claims = jwt.process_jwt(tok)
    assert header["alg"] == "PS256"
    assert claims["sub"] == "proc"
