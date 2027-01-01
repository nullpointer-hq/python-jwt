"""Security and core regression tests for python_jwt (pytest)."""

import hashlib
import hmac
import importlib
import json
import warnings
from calendar import timegm
from datetime import datetime, timedelta, timezone

import pytest
from jwcrypto import jwa
from jwcrypto.common import JWKeyNotFound, base64url_decode, base64url_encode
from jwcrypto.jws import InvalidJWSSignature
from jwcrypto.jwk import JWK, JWKSet

import python_jwt as jwt


@pytest.fixture(scope="module")
def rsa_key():
    return JWK.generate(kty="RSA", size=2048)


@pytest.fixture(scope="module")
def hs_key():
    return JWK.generate(kty="oct", size=256)


@pytest.fixture(scope="module")
def hs384_key():
    return JWK.generate(kty="oct", size=384)


@pytest.fixture(scope="module")
def hs512_key():
    return JWK.generate(kty="oct", size=512)


@pytest.fixture(scope="module")
def ec_key():
    return JWK.generate(kty="EC", crv="P-256")


@pytest.fixture(scope="module")
def ec_k_key():
    return JWK.generate(kty="EC", crv="secp256k1")


@pytest.fixture(scope="module")
def ec384_key():
    return JWK.generate(kty="EC", crv="P-384")


@pytest.fixture(scope="module")
def ec521_key():
    return JWK.generate(kty="EC", crv="P-521")


@pytest.fixture(scope="module")
def ed_key():
    return JWK.generate(kty="OKP", crv="Ed25519")


def _utcnow():
    return datetime.now(timezone.utc)


def _now_ts():
    return timegm(_utcnow().utctimetuple())


def _b64_json(obj):
    return base64url_encode(json.dumps(obj, separators=(",", ":")))


def _forge_token(alg, claims, sig="forged_signature", extra_header=None):
    header = {"typ": "JWT", "alg": alg}
    if extra_header:
        header.update(extra_header)
    now = _now_ts()
    full_claims = {
        "iat": now,
        "nbf": now,
        "exp": now + 300,
    }
    full_claims.update(claims)
    return f"{_b64_json(header)}.{_b64_json(full_claims)}.{sig}"


def _raw_token(raw_header_json, raw_claims_json, sig=""):
    return f"{base64url_encode(raw_header_json)}.{base64url_encode(raw_claims_json)}.{sig}"


# No-key / falsy-key signature bypass regressions (4.1.1 & 4.1.2)

def test_no_key_rs256_with_none_allowed():
    forged = _forge_token("RS256", {"sub": "admin", "role": "superuser"})
    with pytest.raises(jwt._JWTError, match="no key but alg is not none"):
        jwt.verify_jwt(forged, pub_key=None, allowed_algs=["RS256", "none"])


def test_no_key_hs256_with_none_allowed():
    forged = _forge_token("HS256", {"sub": "admin"})
    with pytest.raises(jwt._JWTError, match="no key but alg is not none"):
        jwt.verify_jwt(forged, pub_key=None, allowed_algs=["HS256", "none"])


def test_no_key_rs256():
    forged = _forge_token("RS256", {"sub": "admin"})
    with pytest.raises(jwt._JWTError, match="no key but alg is not none"):
        jwt.verify_jwt(forged, pub_key=None, allowed_algs=["RS256"])


def test_empty_jwk_verify():
    forged = _forge_token("RS256", {"sub": "admin"})
    with pytest.raises(jwt._JWTError, match="empty key cannot verify signature"):
        jwt.verify_jwt(forged, pub_key=JWK(), allowed_algs=["RS256", "none"])


def test_jwkset(rsa_key):
    tok = jwt.generate_jwt({"sub": "alice"}, rsa_key, "RS256", timedelta(minutes=5))
    full_ks = JWKSet()
    full_ks.add(rsa_key)
    header, claims = jwt.verify_jwt(tok, full_ks, ["RS256"])
    assert header["alg"] == "RS256" and claims["sub"] == "alice"

    empty_ks = JWKSet()
    with pytest.raises(JWKeyNotFound):
        jwt.verify_jwt(tok, empty_ks, ["RS256", "none"])


def test_empty_jwk_sign():
    with pytest.raises(ValueError, match="empty key cannot sign token"):
        jwt.generate_jwt({"sub": "alice"}, priv_key=JWK(), algorithm="RS256")


# Symmetric key with a zero-length secret: anyone can compute its HMAC

HMAC_HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


@pytest.fixture
def no_key_length_check(monkeypatch):
    # jwcrypto < 1.5.7 has no minimum HMAC key length, later versions can turn it off
    monkeypatch.setattr(jwa, "default_enforce_hmac_key_length", False, raising=False)


def _hmac_token(alg, secret):
    signing_input = _forge_token(alg, {"sub": "admin"}, sig="")[:-1]
    sig = hmac.new(secret, signing_input.encode("ascii"), HMAC_HASHES[alg]).digest()
    return f"{signing_input}.{base64url_encode(sig)}"


def _oct_key_without_k():
    # JWK(kty="oct") is refused by jwcrypto, but setting the type afterwards is not
    key = JWK()
    key["kty"] = "oct"
    return key


EMPTY_SECRET_KEYS = [
    lambda: JWK(kty="oct", k=""),
    lambda: JWK.from_password(""),
    _oct_key_without_k,
]


@pytest.mark.parametrize("alg", sorted(HMAC_HASHES))
@pytest.mark.parametrize("make_key", EMPTY_SECRET_KEYS)
def test_empty_secret_verify(no_key_length_check, alg, make_key):
    with pytest.raises(jwt._JWTError, match="empty key cannot verify signature"):
        jwt.verify_jwt(_hmac_token(alg, b""), make_key(), [alg])


@pytest.mark.parametrize("make_key", EMPTY_SECRET_KEYS)
def test_empty_secret_sign(no_key_length_check, make_key):
    with pytest.raises(ValueError, match="empty key cannot sign token"):
        jwt.generate_jwt({"sub": "alice"}, make_key(), "HS256", timedelta(minutes=5))


def test_empty_secret_in_jwkset(no_key_length_check, hs_key, rsa_key):
    keys = JWKSet()
    keys.add(JWK(kty="oct", k=""))
    with pytest.raises(JWKeyNotFound):
        jwt.verify_jwt(_hmac_token("HS256", b""), keys, ["HS256"])

    # The other keys in the set keep working
    keys.add(hs_key)
    keys.add(rsa_key)
    with pytest.raises(JWKeyNotFound):
        jwt.verify_jwt(_hmac_token("HS256", b""), keys, ["HS256"])
    for key, alg in ((hs_key, "HS256"), (rsa_key, "RS256")):
        tok = jwt.generate_jwt({"sub": "alice"}, key, alg, timedelta(minutes=5))
        _, claims = jwt.verify_jwt(tok, keys, [alg])
        assert claims["sub"] == "alice"


def test_jwkset_without_empty_secret_is_not_rebuilt(hs_key, rsa_key):
    keys = JWKSet()
    keys.add(hs_key)
    keys.add(rsa_key)
    assert jwt._drop_empty_secrets(keys) is keys


def test_short_secret_still_accepted(no_key_length_check):
    key = JWK.from_password("0")
    tok = jwt.generate_jwt({"sub": "alice"}, key, "HS256", timedelta(minutes=5))
    _, claims = jwt.verify_jwt(tok, key, ["HS256"])
    assert claims["sub"] == "alice"


def test_alg_none_with_signature():
    forged = _forge_token("none", {"sub": "anon"}, sig="junk")
    with pytest.raises(jwt._JWTError, match="alg none but signature is not empty"):
        jwt.verify_jwt(forged, pub_key=None, allowed_algs=["none"])


def test_alg_none_with_rsa_key(rsa_key):
    tok = jwt.generate_jwt({"sub": "anon"}, None, "none", timedelta(minutes=5))
    with pytest.raises(InvalidJWSSignature):
        jwt.verify_jwt(tok, pub_key=rsa_key, allowed_algs=["RS256", "none"])


def test_alg_none_with_oct_key(hs_key):
    tok = jwt.generate_jwt({"sub": "anon"}, None, "none", timedelta(minutes=5))
    with pytest.raises(InvalidJWSSignature):
        jwt.verify_jwt(tok, pub_key=hs_key, allowed_algs=["none"])


def test_alg_none_not_allowed():
    tok = jwt.generate_jwt({"sub": "anon"}, None, "none", timedelta(minutes=5))
    with pytest.raises(jwt._JWTError, match="algorithm not allowed"):
        jwt.verify_jwt(tok, pub_key=None, allowed_algs=["RS256"])


def test_alg_none_allowed_without_key():
    tok = jwt.generate_jwt({"sub": "anon"}, None, "none", timedelta(minutes=5))
    header, claims = jwt.verify_jwt(tok, pub_key=None, allowed_algs=["none"])
    assert header["alg"] == "none"
    assert claims["sub"] == "anon"


def test_google_oauth_token(rsa_key):
    now = _now_ts()
    oauth_claims = {
        "iss": "https://accounts.google.com",
        "aud": "client-id.apps.googleusercontent.com",
        "scope": "email profile",
        "iat": now,
        "exp": now + 300,
    }
    rs_tok = _forge_token("RS256", oauth_claims)
    # Remove nbf to match Google OAuth2 shape
    h, c, s = rs_tok.split(".")
    d = json.loads(base64url_decode(c))
    d.pop("nbf", None)
    rs_tok = f"{h}.{_b64_json(d)}.{s}"
    with pytest.raises(jwt._JWTError, match="no key but alg is not none"):
        jwt.verify_jwt(rs_tok, pub_key=None, allowed_algs=["RS256", "none"])

    # Same shape with alg='none' checks nbf behavior
    none_tok = _raw_token(json.dumps({"typ": "JWT", "alg": "none"}), json.dumps(oauth_claims))
    with pytest.raises(jwt._JWTError, match="nbf claim not present"):
        jwt.verify_jwt(none_tok, None, ["none"], checks_optional=False)
    _, verified = jwt.verify_jwt(none_tok, None, ["none"], checks_optional=True)
    assert verified["iss"] == "https://accounts.google.com"


# Input / claim / header hardening (4.1.2)

@pytest.mark.parametrize("claim", ["iat", "nbf", "exp"])
@pytest.mark.parametrize("bad_literal", ["NaN", "Infinity", "-Infinity", "true", "false", '"12345"', "[]", "{}"])
def test_invalid_time_claims(claim, bad_literal):
    now = _now_ts()
    fields = {"iat": str(now), "nbf": str(now), "exp": str(now + 300)}
    fields[claim] = bad_literal
    raw_claims = "{" + ",".join(f'"{k}":{v}' for k, v in fields.items()) + "}"
    tok = _raw_token('{"typ":"JWT","alg":"none"}', raw_claims)
    with pytest.raises(jwt._JWTError, match=f"{claim} claim must be a finite number"):
        jwt.verify_jwt(tok, None, ["none"])


def test_float_exp():
    now = _now_ts()
    raw_claims = f'{{"iat":{now},"nbf":{now},"exp":1e20,"sub":"alice"}}'
    tok = _raw_token('{"typ":"JWT","alg":"none"}', raw_claims)
    _, claims = jwt.verify_jwt(tok, None, ["none"])
    assert claims["exp"] == 1e20


def test_huge_iat():
    now = _now_ts()
    raw_claims = f'{{"iat":{10**400},"nbf":{now},"exp":{now + 60},"sub":"alice"}}'
    tok = _raw_token('{"typ":"JWT","alg":"none"}', raw_claims)
    with pytest.raises(jwt._JWTError, match="issued in the future"):
        jwt.verify_jwt(tok, None, ["none"])


@pytest.mark.parametrize("bad_alg", [123, ["RS256"], {"a": 1}, True])
def test_non_string_alg(bad_alg):
    tok = _raw_token(json.dumps({"typ": "JWT", "alg": bad_alg}), '{"sub":"a"}')
    with pytest.raises(jwt._JWTError, match="alg header must be a string"):
        jwt.verify_jwt(tok, None, ["none"])


@pytest.mark.parametrize("non_dict", ["[]", '"hello"', "123", "null", "true"])
def test_non_object_header_or_claims(non_dict):
    bad_hdr_tok = _raw_token(non_dict, '{"sub":"a"}')
    with pytest.raises(jwt._JWTError, match="header must be a JSON object"):
        jwt.verify_jwt(bad_hdr_tok, None, ["none"])
    with pytest.raises(jwt._JWTError, match="header must be a JSON object"):
        jwt.process_jwt(bad_hdr_tok)

    bad_clm_tok = _raw_token('{"typ":"JWT","alg":"none"}', non_dict)
    with pytest.raises(jwt._JWTError, match="claims must be a JSON object"):
        jwt.verify_jwt(bad_clm_tok, None, ["none"])
    with pytest.raises(jwt._JWTError, match="claims must be a JSON object"):
        jwt.process_jwt(bad_clm_tok)


@pytest.mark.parametrize("bad_jwt", [
    "a.b",
    "a.b.c.d",
    "a.b.c\n",
    " a.b.c",
    "a.b.c ",
    "a.b$.c",
    "",
    b"a.b.c",
    None,
    123,
])
def test_malformed_token(bad_jwt):
    with pytest.raises(jwt._JWTError, match="invalid JWT format"):
        jwt.verify_jwt(bad_jwt, None, ["none"])
    with pytest.raises(jwt._JWTError, match="invalid JWT format"):
        jwt.process_jwt(bad_jwt)


@pytest.mark.parametrize("bad_algs", [("none",), {"none"}, "none", {"none": True}])
def test_allowed_algs_not_list(bad_algs):
    tok = jwt.generate_jwt({"sub": "a"}, None, "none", timedelta(minutes=5))
    with pytest.raises(jwt._JWTError, match="allowed_algs must be a list"):
        jwt.verify_jwt(tok, None, bad_algs)


@pytest.mark.parametrize("bad_algs", [[123], [None], ["none", 1]])
def test_allowed_algs_non_strings(bad_algs):
    tok = jwt.generate_jwt({"sub": "a"}, None, "none", timedelta(minutes=5))
    with pytest.raises(jwt._JWTError, match="allowed_algs must contain only strings"):
        jwt.verify_jwt(tok, None, bad_algs)


def test_empty_allowed_algs(rsa_key):
    tok_none = jwt.generate_jwt({"sub": "a"}, None, "none", timedelta(minutes=5))
    tok_rsa = jwt.generate_jwt({"sub": "a"}, rsa_key, "RS256", timedelta(minutes=5))
    for algs in (None, []):
        with pytest.raises(jwt._JWTError, match="algorithm not allowed"):
            jwt.verify_jwt(tok_none, None, algs)
        with pytest.raises(jwt._JWTError, match="algorithm not allowed"):
            jwt.verify_jwt(tok_rsa, rsa_key, algs)


# CVE-2022-39227 polyglot & PEM-as-HMAC key confusion

def test_cve_2022_39227_polyglot(rsa_key):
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


def test_pem_as_hmac_key(rsa_key):
    pub_pem = rsa_key.export_to_pem()
    rsa_pub_key = JWK.from_pem(pub_pem)
    hmac_with_pub_pem = JWK(kty="oct", k=base64url_encode(pub_pem))

    forged = jwt.generate_jwt({"sub": "admin"}, hmac_with_pub_pem, "HS256", timedelta(minutes=5))
    with pytest.raises(jwt._JWTError, match="algorithm not allowed: HS256"):
        jwt.verify_jwt(forged, rsa_pub_key, None)
    with pytest.raises(jwt._JWTError, match="algorithm not allowed: HS256"):
        jwt.verify_jwt(forged, rsa_pub_key, ["RS256"])
    with pytest.raises(InvalidJWSSignature):
        jwt.verify_jwt(forged, rsa_pub_key, ["HS256"])

    # Works only when the symmetric key and HS256 are both explicitly provided
    header, claims = jwt.verify_jwt(forged, hmac_with_pub_pem, ["HS256"])
    assert header["alg"] == "HS256" and claims["sub"] == "admin"


# Algorithm matrix, PEM split, and token variance

ALL_ALGS = [
    ("HS256", "hs_key"),
    ("HS384", "hs384_key"),
    ("HS512", "hs512_key"),
    ("RS256", "rsa_key"),
    ("RS384", "rsa_key"),
    ("RS512", "rsa_key"),
    ("PS256", "rsa_key"),
    ("PS384", "rsa_key"),
    ("PS512", "rsa_key"),
    ("ES256", "ec_key"),
    ("ES256K", "ec_k_key"),
    ("ES384", "ec384_key"),
    ("ES512", "ec521_key"),
    ("EdDSA", "ed_key"),
]


@pytest.mark.parametrize("alg,fixture_name", ALL_ALGS)
def test_sign_verify_round_trip(request, alg, fixture_name):
    key = request.getfixturevalue(fixture_name)
    tok = jwt.generate_jwt({"sub": "alice", "alg_test": alg}, key, alg, timedelta(minutes=5))
    header, claims = jwt.verify_jwt(tok, key, [alg])
    assert header["alg"] == alg
    assert header["typ"] == "JWT"
    assert claims["sub"] == "alice"
    assert claims["alg_test"] == alg


def test_multi_alg_allowlist(rsa_key):
    tok = jwt.generate_jwt({"sub": "alice"}, rsa_key, "PS384", timedelta(minutes=5))
    header, claims = jwt.verify_jwt(tok, rsa_key, [a for a, _ in ALL_ALGS])
    assert header["alg"] == "PS384" and claims["sub"] == "alice"


@pytest.mark.parametrize(
    "fixture_name,alg",
    [("rsa_key", "RS256"), ("ec_key", "ES256"), ("ec384_key", "ES384"), ("ed_key", "EdDSA")],
)
def test_pem_round_trip(request, fixture_name, alg):
    key = request.getfixturevalue(fixture_name)
    priv_key = JWK.from_pem(key.export_to_pem(private_key=True, password=None))
    pub_key = JWK.from_pem(key.export_to_pem(private_key=False))
    tok = jwt.generate_jwt({"sub": "pem-user"}, priv_key, alg, timedelta(minutes=5))
    header, claims = jwt.verify_jwt(tok, pub_key, [alg])
    assert header["alg"] == alg and claims["sub"] == "pem-user"


def test_token_variance(rsa_key):
    tokens = {
        jwt.generate_jwt({"sub": "alice"}, rsa_key, "PS256", timedelta(minutes=5))
        for _ in range(10)
    }
    assert len(tokens) == 10


# Claim, header, and parameter edge cases

def test_tampered_payload(rsa_key):
    tok = jwt.generate_jwt({"sub": "alice"}, rsa_key, "PS256", timedelta(minutes=5))
    h, p, s = tok.split(".")
    data = json.loads(base64url_decode(p))
    data["sub"] = "mallory"
    bad = f"{h}.{base64url_encode(json.dumps(data))}.{s}"
    with pytest.raises(InvalidJWSSignature):
        jwt.verify_jwt(bad, rsa_key, ["PS256"])


def test_wrong_key(rsa_key):
    other = JWK.generate(kty="RSA", size=2048)
    tok = jwt.generate_jwt({"sub": "alice"}, rsa_key, "RS256", timedelta(minutes=5))
    with pytest.raises(InvalidJWSSignature):
        jwt.verify_jwt(tok, other, ["RS256"])


def test_disallowed_algorithm(rsa_key):
    tok = jwt.generate_jwt({"sub": "alice"}, rsa_key, "PS256", timedelta(minutes=5))
    with pytest.raises(jwt._JWTError, match="algorithm not allowed"):
        jwt.verify_jwt(tok, rsa_key, ["RS256"])


def test_expired_token(rsa_key):
    tok = jwt.generate_jwt({"sub": "alice"}, rsa_key, "PS256", timedelta(seconds=-10))
    with pytest.raises(jwt._JWTError, match="expired"):
        jwt.verify_jwt(tok, rsa_key, ["PS256"])


def test_expires_naive_and_aware(rsa_key):
    naive_future = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=5)
    aware_future = _utcnow() + timedelta(minutes=5)
    for exp_dt in (naive_future, aware_future):
        tok = jwt.generate_jwt({"sub": "exp-test"}, rsa_key, "RS256", expires=exp_dt)
        _, claims = jwt.verify_jwt(tok, rsa_key, ["RS256"])
        assert claims["exp"] == timegm(exp_dt.utctimetuple())


def test_not_before(rsa_key):
    past = _utcnow() - timedelta(minutes=1)
    tok_ok = jwt.generate_jwt({"sub": "a"}, rsa_key, "PS256", lifetime=timedelta(minutes=5), not_before=past)
    _, claims = jwt.verify_jwt(tok_ok, rsa_key, ["PS256"])
    assert claims["sub"] == "a"

    future = _utcnow() + timedelta(minutes=5)
    tok_bad = jwt.generate_jwt({"sub": "a"}, rsa_key, "PS256", lifetime=timedelta(minutes=10), not_before=future)
    with pytest.raises(jwt._JWTError, match="not yet valid"):
        jwt.verify_jwt(tok_bad, rsa_key, ["PS256"])


def test_iat_skew(rsa_key):
    now = _now_ts()
    future_tok = _forge_token("none", {"sub": "alice", "iat": now + 60, "nbf": now, "exp": now + 300}, sig="")
    with pytest.raises(jwt._JWTError, match="issued in the future"):
        jwt.verify_jwt(future_tok, None, ["none"])
    _, claims = jwt.verify_jwt(future_tok, None, ["none"], iat_skew=timedelta(seconds=120))
    assert claims["sub"] == "alice"

    fresh_signed = jwt.generate_jwt({"sub": "alice"}, rsa_key, "RS256", timedelta(minutes=5))
    with pytest.raises(jwt._JWTError, match="issued in the future"):
        jwt.verify_jwt(fresh_signed, rsa_key, ["RS256"], iat_skew=timedelta(seconds=-10))


def test_missing_or_invalid_headers_and_claims():
    now = _now_ts()

    # Missing alg fails even when checks_optional=True
    no_alg = _raw_token('{"typ":"JWT"}', json.dumps({"iat": now, "nbf": now, "exp": now + 60}))
    with pytest.raises(jwt._JWTError, match="alg header not present"):
        jwt.verify_jwt(no_alg, None, ["none"], checks_optional=True)

    # Wrong typ fails even when checks_optional=True
    bad_typ = _raw_token('{"typ":"foo","alg":"none"}', json.dumps({"iat": now, "nbf": now, "exp": now + 60}))
    for opt in (False, True):
        with pytest.raises(jwt._JWTError, match="typ header is not JWT"):
            jwt.verify_jwt(bad_typ, None, ["none"], checks_optional=opt)

    # Individual missing claims
    full = {"iat": now, "nbf": now, "exp": now + 60}
    for claim, msg in [
        ("iat", "iat claim not present"),
        ("nbf", "nbf claim not present"),
        ("exp", "exp claim not present"),
    ]:
        data = dict(full)
        data.pop(claim)
        tok = _raw_token('{"typ":"JWT","alg":"none"}', json.dumps(data))
        with pytest.raises(jwt._JWTError, match=msg):
            jwt.verify_jwt(tok, None, ["none"], checks_optional=False)
        jwt.verify_jwt(tok, None, ["none"], checks_optional=True)

    # Missing typ
    no_typ = _raw_token('{"alg":"none"}', json.dumps(full))
    with pytest.raises(jwt._JWTError, match="typ header not present"):
        jwt.verify_jwt(no_typ, None, ["none"], checks_optional=False)
    header, _ = jwt.verify_jwt(no_typ, None, ["none"], checks_optional=True)
    assert "typ" not in header


def test_jti_size_options(rsa_key):
    t_def = jwt.generate_jwt({"sub": "a"}, rsa_key, "RS256", timedelta(minutes=5))
    _, c_def = jwt.verify_jwt(t_def, rsa_key, ["RS256"])
    assert isinstance(c_def["jti"], str) and len(base64url_decode(c_def["jti"])) == 16

    t_128 = jwt.generate_jwt({"sub": "a"}, rsa_key, "RS256", timedelta(minutes=5), jti_size=128)
    _, c_128 = jwt.verify_jwt(t_128, rsa_key, ["RS256"])
    assert len(base64url_decode(c_128["jti"])) == 128

    for sz in (0, None):
        t_no = jwt.generate_jwt({"sub": "a"}, rsa_key, "RS256", timedelta(minutes=5), jti_size=sz)
        _, c_no = jwt.verify_jwt(t_no, rsa_key, ["RS256"])
        assert "jti" not in c_no


def test_keyless_and_default_alg(rsa_key):
    t_none = jwt.generate_jwt({"sub": "a"}, priv_key=None, algorithm="RS256", lifetime=timedelta(minutes=5))
    assert t_none.endswith(".")
    h, _ = jwt.process_jwt(t_none)
    assert h["alg"] == "none"

    t_def = jwt.generate_jwt({"sub": "a"}, priv_key=rsa_key, lifetime=timedelta(minutes=5))
    h_def, _ = jwt.verify_jwt(t_def, rsa_key, ["PS512"])
    assert h_def["alg"] == "PS512"


def test_unicode_claims_not_mutated(rsa_key):
    orig = {"hell\u25c9": "th\u0113re", "pi": 3.14, "flag": True, "https://example.com/k": "v"}
    snapshot = dict(orig)
    tok = jwt.generate_jwt(orig, rsa_key, "RS256", timedelta(minutes=5))
    assert orig == snapshot
    _, claims = jwt.verify_jwt(tok, rsa_key, ["RS256"])
    for k, v in snapshot.items():
        assert claims[k] == v


def test_other_headers(rsa_key):
    tok = jwt.generate_jwt(
        {"sub": "alice"},
        rsa_key,
        "RS256",
        timedelta(minutes=5),
        other_headers={"kid": "key-1"},
    )
    header, _ = jwt.verify_jwt(tok, rsa_key, ["RS256"])
    assert header["kid"] == "key-1"
    with pytest.raises(ValueError, match="alg, typ"):
        jwt.generate_jwt(
            {"sub": "alice"},
            rsa_key,
            "RS256",
            timedelta(minutes=5),
            other_headers={"alg": "none", "typ": "JWS"},
        )


@pytest.mark.parametrize(
    "hdr_name,hdr_val,msg",
    [
        ("jku", "https://example.com/jwks.json", "header not implemented: jku"),
        ("jwk", {"kty": "RSA"}, "header not implemented: jwk"),
        ("x5u", "https://example.com/cert.pem", "header not implemented: x5u"),
        ("x5c", ["AQID"], "header not implemented: x5c"),
        ("x5t", "abcd", "header not implemented: x5t"),
        ("foo", "bar", "unknown header: foo"),
    ],
)
def test_unknown_and_unimplemented_headers(rsa_key, hdr_name, hdr_val, msg):
    tok = jwt.generate_jwt(
        {"sub": "alice"},
        rsa_key,
        "RS256",
        timedelta(minutes=5),
        other_headers={hdr_name: hdr_val},
    )
    with pytest.raises(jwt._JWTError, match=msg):
        jwt.verify_jwt(tok, rsa_key, ["RS256"], ignore_not_implemented=False)
    header, claims = jwt.verify_jwt(tok, rsa_key, ["RS256"], ignore_not_implemented=True)
    assert header[hdr_name] == hdr_val
    assert claims["sub"] == "alice"


def test_process_jwt(rsa_key):
    tok = jwt.generate_jwt({"sub": "proc"}, rsa_key, "PS256", timedelta(minutes=5))
    header, claims = jwt.process_jwt(tok)
    assert header["alg"] == "PS256"
    assert claims["sub"] == "proc"


def test_no_deprecation_warning_on_import():
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", DeprecationWarning)
        importlib.reload(jwt)
    assert [w for w in caught if issubclass(w.category, DeprecationWarning)] == []
