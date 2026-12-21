"""Security and core regression tests for python_jwt (pytest)."""

import json
from calendar import timegm
from datetime import datetime, timedelta, timezone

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


# ---------------------------------------------------------------------------
# 1. No-key / falsy-key signature bypass regressions (4.1.1 & 4.1.2)
# ---------------------------------------------------------------------------

def test_no_key_rejects_rs256_even_when_none_allowed():
    forged = _forge_token("RS256", {"sub": "admin", "role": "superuser"})
    with pytest.raises(jwt._JWTError, match="no key but alg is not none"):
        jwt.verify_jwt(forged, pub_key=None, allowed_algs=["RS256", "none"])


def test_no_key_rejects_hs256_even_when_none_allowed():
    forged = _forge_token("HS256", {"sub": "admin"})
    with pytest.raises(jwt._JWTError, match="no key but alg is not none"):
        jwt.verify_jwt(forged, pub_key=None, allowed_algs=["HS256", "none"])


def test_no_key_rejects_rs256_when_none_not_allowed():
    forged = _forge_token("RS256", {"sub": "admin"})
    with pytest.raises(jwt._JWTError, match="no key but alg is not none"):
        jwt.verify_jwt(forged, pub_key=None, allowed_algs=["RS256"])


def test_empty_jwk_rejected_even_when_none_allowed():
    forged = _forge_token("RS256", {"sub": "admin"})
    with pytest.raises(jwt._JWTError, match="empty key cannot verify signature"):
        jwt.verify_jwt(forged, pub_key=JWK(), allowed_algs=["RS256", "none"])


def test_generate_jwt_rejects_empty_jwk():
    with pytest.raises(jwt._JWTError, match="empty key cannot sign token"):
        jwt.generate_jwt({"sub": "alice"}, priv_key=JWK(), algorithm="RS256")


def test_alg_none_with_non_empty_signature_rejected():
    forged = _forge_token("none", {"sub": "anon"}, sig="junk")
    with pytest.raises(jwt._JWTError, match="alg none but signature is not empty"):
        jwt.verify_jwt(forged, pub_key=None, allowed_algs=["none"])


def test_alg_none_with_real_pub_key_rejected(rsa_key):
    tok = jwt.generate_jwt({"sub": "anon"}, None, "none", timedelta(minutes=5))
    with pytest.raises(Exception):
        jwt.verify_jwt(tok, pub_key=rsa_key, allowed_algs=["RS256", "none"])


def test_alg_none_with_oct_key_rejected(hs_key):
    tok = jwt.generate_jwt({"sub": "anon"}, None, "none", timedelta(minutes=5))
    with pytest.raises(Exception):
        jwt.verify_jwt(tok, pub_key=hs_key, allowed_algs=["none"])


def test_alg_none_rejected_when_not_allowed():
    tok = jwt.generate_jwt({"sub": "anon"}, None, "none", timedelta(minutes=5))
    with pytest.raises(jwt._JWTError, match="algorithm not allowed"):
        jwt.verify_jwt(tok, pub_key=None, allowed_algs=["RS256"])


def test_alg_none_accepted_when_no_key_and_explicitly_allowed():
    tok = jwt.generate_jwt({"sub": "anon"}, None, "none", timedelta(minutes=5))
    header, claims = jwt.verify_jwt(tok, pub_key=None, allowed_algs=["none"])
    assert header["alg"] == "none"
    assert claims["sub"] == "anon"


def test_google_oauth_shape_no_key_rs256_rejected_and_missing_nbf(rsa_key):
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


# ---------------------------------------------------------------------------
# 2. Input / claim / header hardening (4.1.2)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("claim", ["iat", "nbf", "exp"])
@pytest.mark.parametrize("bad_literal", ["NaN", "Infinity", "-Infinity", "true", "false", '"12345"', "[]", "{}"])
def test_invalid_temporal_claims_rejected(claim, bad_literal):
    now = _now_ts()
    fields = {"iat": str(now), "nbf": str(now), "exp": str(now + 300)}
    fields[claim] = bad_literal
    raw_claims = "{" + ",".join(f'"{k}":{v}' for k, v in fields.items()) + "}"
    tok = _raw_token('{"typ":"JWT","alg":"none"}', raw_claims)
    with pytest.raises(jwt._JWTError, match=f"{claim} claim must be a finite number"):
        jwt.verify_jwt(tok, None, ["none"])


def test_finite_float_exp_still_accepted():
    now = _now_ts()
    raw_claims = f'{{"iat":{now},"nbf":{now},"exp":1e20,"sub":"alice"}}'
    tok = _raw_token('{"typ":"JWT","alg":"none"}', raw_claims)
    _, claims = jwt.verify_jwt(tok, None, ["none"])
    assert claims["exp"] == 1e20


@pytest.mark.parametrize("bad_alg", [123, ["RS256"], {"a": 1}, True])
def test_non_string_alg_rejected(bad_alg):
    tok = _raw_token(json.dumps({"typ": "JWT", "alg": bad_alg}), '{"sub":"a"}')
    with pytest.raises(jwt._JWTError, match="alg header must be a string"):
        jwt.verify_jwt(tok, None, ["none"])


@pytest.mark.parametrize("non_dict", ["[]", '"hello"', "123", "null", "true"])
def test_non_dict_header_or_claims_rejected(non_dict):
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
def test_malformed_jwt_format_rejected(bad_jwt):
    with pytest.raises(jwt._JWTError, match="invalid JWT format"):
        jwt.verify_jwt(bad_jwt, None, ["none"])
    with pytest.raises(jwt._JWTError, match="invalid JWT format"):
        jwt.process_jwt(bad_jwt)


@pytest.mark.parametrize("bad_algs", [("none",), {"none"}, "none", {"none": True}])
def test_non_list_allowed_algs_rejected(bad_algs):
    tok = jwt.generate_jwt({"sub": "a"}, None, "none", timedelta(minutes=5))
    with pytest.raises(jwt._JWTError, match="allowed_algs must be a list"):
        jwt.verify_jwt(tok, None, bad_algs)


@pytest.mark.parametrize("bad_algs", [[123], [None], ["none", 1]])
def test_non_string_entries_in_allowed_algs_rejected(bad_algs):
    tok = jwt.generate_jwt({"sub": "a"}, None, "none", timedelta(minutes=5))
    with pytest.raises(jwt._JWTError, match="allowed_algs must contain only strings"):
        jwt.verify_jwt(tok, None, bad_algs)


def test_default_and_empty_allowed_algs_reject_all(rsa_key):
    tok_none = jwt.generate_jwt({"sub": "a"}, None, "none", timedelta(minutes=5))
    tok_rsa = jwt.generate_jwt({"sub": "a"}, rsa_key, "RS256", timedelta(minutes=5))
    for algs in (None, []):
        with pytest.raises(jwt._JWTError, match="algorithm not allowed"):
            jwt.verify_jwt(tok_none, None, algs)
        with pytest.raises(jwt._JWTError, match="algorithm not allowed"):
            jwt.verify_jwt(tok_rsa, rsa_key, algs)


# ---------------------------------------------------------------------------
# 3. CVE-2022-39227 polyglot & PEM-as-HMAC key confusion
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


def test_pem_as_hmac_key_confusion_rejected(rsa_key):
    pub_pem = rsa_key.export_to_pem()
    rsa_pub_key = JWK.from_pem(pub_pem)
    hmac_with_pub_pem = JWK(kty="oct", k=base64url_encode(pub_pem))

    forged = jwt.generate_jwt({"sub": "admin"}, hmac_with_pub_pem, "HS256", timedelta(minutes=5))
    with pytest.raises(jwt._JWTError, match="algorithm not allowed: HS256"):
        jwt.verify_jwt(forged, rsa_pub_key, None)
    with pytest.raises(jwt._JWTError, match="algorithm not allowed: HS256"):
        jwt.verify_jwt(forged, rsa_pub_key, ["RS256"])
    with pytest.raises(Exception):
        jwt.verify_jwt(forged, rsa_pub_key, ["HS256"])

    # Works only when the symmetric key and HS256 are both explicitly provided
    header, claims = jwt.verify_jwt(forged, hmac_with_pub_pem, ["HS256"])
    assert header["alg"] == "HS256" and claims["sub"] == "admin"


# ---------------------------------------------------------------------------
# 4. Full 14-algorithm matrix, PEM split, and token variance
# ---------------------------------------------------------------------------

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
def test_asymmetric_private_pem_sign_public_pem_verify(request, fixture_name, alg):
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


# ---------------------------------------------------------------------------
# 5. Claim, header, and parameter edge cases
# ---------------------------------------------------------------------------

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


def test_expires_parameter_naive_and_aware(rsa_key):
    naive_future = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=5)
    aware_future = _utcnow() + timedelta(minutes=5)
    for exp_dt in (naive_future, aware_future):
        tok = jwt.generate_jwt({"sub": "exp-test"}, rsa_key, "RS256", expires=exp_dt)
        _, claims = jwt.verify_jwt(tok, rsa_key, ["RS256"])
        assert claims["exp"] == timegm(exp_dt.utctimetuple())


def test_not_before_past_and_future(rsa_key):
    past = _utcnow() - timedelta(minutes=1)
    tok_ok = jwt.generate_jwt({"sub": "a"}, rsa_key, "PS256", lifetime=timedelta(minutes=5), not_before=past)
    _, claims = jwt.verify_jwt(tok_ok, rsa_key, ["PS256"])
    assert claims["sub"] == "a"

    future = _utcnow() + timedelta(minutes=5)
    tok_bad = jwt.generate_jwt({"sub": "a"}, rsa_key, "PS256", lifetime=timedelta(minutes=10), not_before=future)
    with pytest.raises(jwt._JWTError, match="not yet valid"):
        jwt.verify_jwt(tok_bad, rsa_key, ["PS256"])


def test_iat_skew_positive_and_negative(rsa_key):
    now = _now_ts()
    future_tok = _forge_token("none", {"sub": "alice", "iat": now + 60, "nbf": now, "exp": now + 300}, sig="")
    with pytest.raises(jwt._JWTError, match="issued in the future"):
        jwt.verify_jwt(future_tok, None, ["none"])
    _, claims = jwt.verify_jwt(future_tok, None, ["none"], iat_skew=timedelta(seconds=120))
    assert claims["sub"] == "alice"

    fresh_signed = jwt.generate_jwt({"sub": "alice"}, rsa_key, "RS256", timedelta(minutes=5))
    with pytest.raises(jwt._JWTError, match="issued in the future"):
        jwt.verify_jwt(fresh_signed, rsa_key, ["RS256"], iat_skew=timedelta(seconds=-10))


def test_missing_and_invalid_headers_and_claims_individually():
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


def test_keyless_forces_none_and_default_alg_is_ps512(rsa_key):
    t_none = jwt.generate_jwt({"sub": "a"}, priv_key=None, algorithm="RS256", lifetime=timedelta(minutes=5))
    assert t_none.endswith(".")
    h, _ = jwt.process_jwt(t_none)
    assert h["alg"] == "none"

    t_def = jwt.generate_jwt({"sub": "a"}, priv_key=rsa_key, lifetime=timedelta(minutes=5))
    h_def, _ = jwt.verify_jwt(t_def, rsa_key, ["PS512"])
    assert h_def["alg"] == "PS512"


def test_unicode_mixed_claims_and_non_mutation(rsa_key):
    orig = {"hell\u25c9": "th\u0113re", "pi": 3.14, "flag": True, "https://example.com/k": "v"}
    snapshot = dict(orig)
    tok = jwt.generate_jwt(orig, rsa_key, "RS256", timedelta(minutes=5))
    assert orig == snapshot
    _, claims = jwt.verify_jwt(tok, rsa_key, ["RS256"])
    for k, v in snapshot.items():
        assert claims[k] == v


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
def test_not_implemented_and_unknown_headers_toggle(rsa_key, hdr_name, hdr_val, msg):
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
