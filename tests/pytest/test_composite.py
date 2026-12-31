"""Tests for adns.composite (composite ML-DSA-44 keys, algorithms 238/239)."""
import base64
import json
import os
import subprocess
import sys

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import dns.dnssec    # noqa: E402
import dns.rrset     # noqa: E402

from adns.composite import (    # noqa: E402
    CompositePrivateKey, composite_verify)

SUBPROCESS_ENV = {**os.environ,
                  "PYTHONPATH": REPO_ROOT + os.pathsep +
                  os.environ.get("PYTHONPATH", "")}

VECTOR_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "vectors", "composite-mldsa-vectors.json")
with open(VECTOR_FILE, encoding="utf-8") as _f:
    VECTORS = json.load(_f)["vectors"]
POSITIVE = {238: next(v for v in VECTORS if v["name"] == "238-example"),
            239: next(v for v in VECTORS if v["name"] == "239-example")}


def _rr_args(line):
    owner, ttl, rdclass, rdtype, rest = line.split(None, 4)
    return owner, int(ttl), rdclass, rdtype, rest


def _dnskey(v):
    return dns.rrset.from_text(*_rr_args(v["dnskey"]))


def _rrsig(v):
    return dns.rrset.from_text(*_rr_args(v["rrsig"]))


def _key(alg):
    v = POSITIVE[alg]
    return CompositePrivateKey(alg, bytes.fromhex(v["mldsa_seed_hex"]),
                               bytes.fromhex(v["classical_private_hex"]))


@pytest.mark.parametrize("alg", [238, 239])
def test_vector_key_reproduces_dnskey_keytag_ds(alg):
    v = POSITIVE[alg]
    key = _key(alg)
    assert key.public_bytes_raw() == _dnskey(v)[0].key
    assert len(key.public_bytes_raw()) == {238: 1408, 239: 1369}[alg]
    rdata = _dnskey(v)[0]
    assert dns.dnssec.key_id(rdata) == {238: 37260, 239: 49573}[alg]
    ds = dns.dnssec.make_ds(_dnskey(v).name, rdata, "SHA256")
    assert ds.to_text() == v["ds"].split(None, 4)[4]


@pytest.mark.parametrize("alg", [238, 239])
def test_vector_private_key_file_byte_exact(alg):
    v = POSITIVE[alg]
    key = _key(alg)
    assert key.private_key_text() == v["private_key_file"]
    loaded = CompositePrivateKey.from_private_key_text(v["private_key_file"])
    assert loaded.algorithm == alg
    assert loaded.private_key_text() == v["private_key_file"]
    assert loaded.public_bytes_raw() == key.public_bytes_raw()
    assert loaded.public_key().public_bytes_raw() == key.public_bytes_raw()


def test_private_key_text_tolerates_crlf_and_blank_lines():
    v = POSITIVE[238]
    text = v["private_key_file"].replace("\n", "\r\n") + "\r\n\r\n"
    loaded = CompositePrivateKey.from_private_key_text(text)
    assert loaded.private_key_text() == v["private_key_file"]


def _replace(old, new):
    return lambda t: t.replace(old, new)


def _drop_line(prefix):
    return lambda t: "".join(
        ln for ln in t.splitlines(True) if not ln.startswith(prefix))


def _short_key(t):
    return t.rstrip("\n")[:-4] + "\n"


MUTATIONS = {
    "format-v1.2": _replace("v1.3", "v1.2"),
    "algorithm-13": _replace("238 (MLDSA44-ECDSAP384SHA384)", "13 (ECDSAP256SHA256)"),
    "algorithm-240": _replace("238 (MLDSA44-ECDSAP384SHA384)", "240 (X)"),
    "algorithm-missing": _drop_line("Algorithm:"),
    "privatekey-missing": _drop_line("PrivateKey:"),
    "privatekey-short": _short_key,
    "privatekey-garbage": lambda t: t.split("PrivateKey:")[0] + "PrivateKey: !!!!\n",
    "privatekey-wrong-alg-length": _replace(
        "238 (MLDSA44-ECDSAP384SHA384)", "239 (MLDSA44-ED448)"),
}


@pytest.mark.parametrize("name", list(MUTATIONS))
def test_private_key_text_rejects_malformed(name):
    text = MUTATIONS[name](POSITIVE[238]["private_key_file"])
    with pytest.raises(ValueError):
        CompositePrivateKey.from_private_key_text(text)


def test_constructor_rejects_bad_components():
    seed = bytes.fromhex(POSITIVE[238]["mldsa_seed_hex"])
    cls = bytes.fromhex(POSITIVE[238]["classical_private_hex"])
    with pytest.raises(ValueError):
        CompositePrivateKey(238, seed[:-1], cls)
    with pytest.raises(ValueError):
        CompositePrivateKey(238, seed, cls[:-1])
    with pytest.raises(ValueError):
        CompositePrivateKey(18, seed, cls)
    with pytest.raises(ValueError):
        CompositePrivateKey(238, seed, bytes(48))


@pytest.mark.parametrize("v", VECTORS, ids=[v["name"] for v in VECTORS])
def test_composite_verify_vector(v):
    m = bytes.fromhex(v["signed_data_hex"])
    ok = composite_verify(v["algorithm"], _dnskey(v)[0].key, m,
                          _rrsig(v)[0].signature)
    assert ok == (v["expect"] == "valid"), v["reason"]


@pytest.mark.parametrize("alg,tail", [(238, 96), (239, 114)])
def test_classical_half_matches_vector(alg, tail):
    v = POSITIVE[alg]
    m = bytes.fromhex(v["signed_data_hex"])
    key = _key(alg)
    sig = key.sign(m)
    assert sig[-tail:] == _rrsig(v)[0].signature[-tail:]
    assert len(sig) == {238: 2516, 239: 2534}[alg]
    assert composite_verify(alg, key.public_bytes_raw(), m, sig)


def _flip(data, idx):
    return data[:idx] + bytes([data[idx] ^ 1]) + data[idx + 1:]


@pytest.mark.parametrize("alg", [238, 239])
def test_generate_sign_verify_roundtrip(alg):
    key = CompositePrivateKey.generate(alg)
    other = CompositePrivateKey.generate(alg)
    assert key.private_key_text() != other.private_key_text()
    raw = base64.b64decode(key.private_key_text().split("PrivateKey:")[1])
    assert len(raw) == {238: 80, 239: 89}[alg]
    pub = key.public_bytes_raw()
    sig = key.sign(b"data")
    assert composite_verify(alg, pub, b"data", sig)
    assert not composite_verify(alg, pub, b"datb", sig)
    assert not composite_verify(alg, pub, b"data", _flip(sig, 10))
    assert not composite_verify(alg, pub, b"data", _flip(sig, len(sig) - 5))
    if alg == 238:
        assert not composite_verify(239, pub, b"data", sig)


@pytest.mark.parametrize("which", ["_sign_classical", "_sign_mldsa"])
def test_sign_never_returns_partial_signature(monkeypatch, which):
    key = CompositePrivateKey.generate(238)

    def boom(self, data):
        raise RuntimeError("boom")

    monkeypatch.setattr(CompositePrivateKey, which, boom)
    with pytest.raises(RuntimeError):
        key.sign(b"data")


def test_repr_has_no_key_material():
    key = CompositePrivateKey.generate(238)
    text = repr(key) + str(key)
    assert "238" in text
    raw = base64.b64decode(key.private_key_text().split("PrivateKey:")[1])
    assert raw.hex() not in text
    assert base64.b64encode(raw).decode() not in text


def test_composite_import_is_lazy():
    code = ("import adns.composite, adns.crypto, adns.keygen, adns.signer, sys;"
            "print('cryptography.hazmat.primitives.asymmetric.mldsa' "
            "in sys.modules)")
    out = subprocess.run([sys.executable, "-c", code], env=SUBPROCESS_ENV,
                         capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "False"


@pytest.mark.parametrize("name", ["no-colon", "wrapped-continuation"])
def test_parse_errors_do_not_echo_key_material(name):
    secret = "AAAASECRETBASE64"
    head = "Private-key-format: v1.3\nAlgorithm: 238 (MLDSA44-ECDSAP384SHA384)\n"
    if name == "no-colon":
        text = head + "PrivateKey " + secret + "\n"
    else:
        text = head + "PrivateKey: AAAA\n" + secret + "\n"
    with pytest.raises(ValueError) as exc:
        CompositePrivateKey.from_private_key_text(text)
    assert secret not in str(exc.value)
    assert "AAAA" not in str(exc.value)
