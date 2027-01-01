"""Tests for adns.composite (composite ML-DSA-44 keys, algorithms 238/239)."""
import base64
import json
import os
import subprocess
import sys
import time

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import dns.dnssec    # noqa: E402
import dns.name      # noqa: E402
import dns.rdata     # noqa: E402
import dns.rrset     # noqa: E402

import adns.crypto   # noqa: E402
import adns.signer   # noqa: E402
import signutil      # noqa: E402
from adns.zone import HashableRRset    # noqa: E402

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


def _rrset(v):
    lines = [_rr_args(line) for line in v["rrset"]]
    owner, ttl, rdclass, rdtype, _ = lines[0]
    return dns.rrset.from_text_list(owner, ttl, rdclass, rdtype,
                                    [rest for *_, rest in lines])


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


def _dnskey_for(key, alg):
    b64 = base64.b64encode(key.public_bytes_raw()).decode()
    return dns.rrset.from_text("c.test.", 3600, "IN", "DNSKEY",
                               f"257 3 {alg} {b64}")[0]


@pytest.mark.parametrize("v", VECTORS, ids=[v["name"] for v in VECTORS])
def test_signed_data_matches_vector(v):
    template = _rrsig(v)[0].replace(signature=b"")
    m = adns.crypto.rrsig_signing_data(_rrset(v), template)
    assert m.hex() == v["signed_data_hex"]


@pytest.mark.parametrize("alg", [238, 239])
def test_rrsig_offline_and_online_verify(alg):
    key = CompositePrivateKey.generate(alg)
    dnskey = _dnskey_for(key, alg)
    origin = dns.name.from_text("c.test.")
    rrset = dns.rrset.from_text("www.c.test.", 3600, "IN", "A", "192.0.2.1")
    now = int(time.time())
    off = adns.signer.rrsig_rdata(rrset, key, origin, dnskey,
                                  now - 3600, now + 172800)

    class _Zone:
        pass
    z = _Zone()
    z.privatekey = key
    z.origin = origin
    z.signing_dnskey = dnskey
    on = adns.crypto.sign_rrset(z, HashableRRset(rrset))[0]
    for sig in (off, on):
        assert sig.algorithm == alg
        assert sig.key_tag == dns.dnssec.key_id(dnskey)
        assert len(sig.signature) == {238: 2516, 239: 2534}[alg]
        data = adns.crypto.rrsig_signing_data(
            rrset, sig.replace(signature=b""))
        assert composite_verify(alg, key.public_bytes_raw(), data,
                                sig.signature)


def test_load_private_key_dispatches_on_content(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    text = POSITIVE[238]["private_key_file"]
    for name in ("k.private", "k.pem"):
        path = tmp_path / name
        path.write_text(text)
        loaded = adns.crypto.load_private_key(str(path))
        assert isinstance(loaded, CompositePrivateKey)
        assert loaded.algorithm == 238
    pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
    path = tmp_path / "x.private"
    path.write_bytes(pem)
    assert isinstance(adns.crypto.load_private_key(str(path)),
                      ec.EllipticCurvePrivateKey)
    bad = tmp_path / "bad.private"
    bad.write_bytes(b"Private-key-format: v1.3\nAlgorithm: \xff\xfe\n")
    with pytest.raises(ValueError) as exc:
        adns.crypto.load_private_key(str(bad))
    assert "\\xff" not in str(exc.value)


def test_load_private_key_old_cryptography(tmp_path, monkeypatch):
    def _boom(_text):
        raise ImportError("no mldsa")
    monkeypatch.setattr(CompositePrivateKey, "from_private_key_text",
                        staticmethod(_boom))
    path = tmp_path / "k.private"
    path.write_text(POSITIVE[238]["private_key_file"])
    with pytest.raises(ValueError, match="cryptography >= 50"):
        adns.crypto.load_private_key(str(path))


def test_check_key_matches_dnskey_accepts_matching_pair():
    key = CompositePrivateKey.generate(238)
    adns.crypto.check_key_matches_dnskey(key, _dnskey_for(key, 238))


def test_check_key_matches_dnskey_rejects_other_public_key():
    key = CompositePrivateKey.generate(238)
    other = CompositePrivateKey.generate(238)
    with pytest.raises(ValueError):
        adns.crypto.check_key_matches_dnskey(key, _dnskey_for(other, 238))


def test_check_key_matches_dnskey_rejects_algorithm_mismatch():
    key = CompositePrivateKey.generate(238)
    other = CompositePrivateKey.generate(239)
    with pytest.raises(ValueError):
        adns.crypto.check_key_matches_dnskey(key, _dnskey_for(other, 239))


def test_check_key_matches_dnskey_rejects_pem_key_for_composite_dnskey():
    from cryptography.hazmat.primitives.asymmetric import ec
    key = CompositePrivateKey.generate(238)
    with pytest.raises(ValueError):
        adns.crypto.check_key_matches_dnskey(
            ec.generate_private_key(ec.SECP384R1()), _dnskey_for(key, 238))


# ---------------------------------------------------------------------------
# adnskeygen -a 238/239 and .private output
# ---------------------------------------------------------------------------

GENKEY = [sys.executable, "-m", "adns.keygen"]


@pytest.mark.parametrize("alg", [238, 239])
def test_adnskeygen_composite_writes_private(tmp_path, alg):
    keydir = tmp_path / "keys"
    keydir.mkdir()
    result = subprocess.run(
        GENKEY + ["comp.test", "-a", str(alg), "-f", "257",
                  "-K", str(keydir)],
        capture_output=True, text=True, check=True, env=SUBPROCESS_ENV)
    privs = list(keydir.glob(f"comp.test+{alg}+*.private"))
    assert len(privs) == 1, result.stdout
    assert not list(keydir.glob("*.pem"))
    base = privs[0].name[:-len(".private")]
    dnskey_path = keydir / (base + ".dnskey")
    assert dnskey_path.exists()
    assert (keydir / (base + ".ds")).exists()
    assert (privs[0].stat().st_mode & 0o777) == 0o600
    assert privs[0].read_text().startswith(
        f"Private-key-format: v1.3\nAlgorithm: {alg} (")
    key = adns.crypto.load_private_key(str(privs[0]))
    assert isinstance(key, CompositePrivateKey)
    rdata = dnskey_path.read_text().split("DNSKEY", 1)[1].split(None, 3)[3]
    assert base64.b64decode("".join(rdata.split())) == \
        key.public_key().public_bytes_raw()
    assert int(base.rsplit("+", 1)[1]) == dns.dnssec.key_id(
        dns.rdata.from_text("IN", "DNSKEY", f"257 3 {alg} {rdata}"))
    assert "PrivateKey:" not in result.stdout


def test_adnskeygen_composite_prepublish_writes_prepublish_private(tmp_path):
    keydir = tmp_path / "keys"
    keydir.mkdir()
    subprocess.run(
        GENKEY + ["comp.test", "-a", "239", "-f", "256", "-K", str(keydir),
                  "--prepublish"],
        capture_output=True, text=True, check=True, env=SUBPROCESS_ENV)
    assert len(list(keydir.glob("*.prepublish.private"))) == 1
    assert [p.name for p in keydir.glob("*.private")
            if not p.name.endswith(".prepublish.private")] == []


def test_adnskeygen_composite_without_keydir_prints_private_key():
    result = subprocess.run(
        GENKEY + ["comp.test", "-a", "238"],
        capture_output=True, text=True, check=True, env=SUBPROCESS_ENV)
    assert ("### Private Key file contents:\n"
            "Private-key-format: v1.3\n") in result.stdout
    assert "Algorithm: 238 (MLDSA44-ECDSAP384SHA384)" in result.stdout


def test_write_key_triple_composite_refuses_existing_pem(tmp_path):
    import adns.keygen    # pylint: disable=import-outside-toplevel
    zone = dns.name.from_text("comp.test")
    priv, pub = adns.keygen.generate_key(238)
    rdata = adns.keygen.dnskey_rdata_for(pub, 238, 257)
    keytag = dns.dnssec.key_id(rdata)
    rrset = adns.keygen.build_dnskey_rrset(zone, rdata)
    basename = adns.crypto.key_basename("comp.test", 238, keytag)
    existing = tmp_path / (basename + ".pem")
    existing.write_text("existing\n")
    with pytest.raises(FileExistsError):
        adns.keygen.write_key_triple(str(tmp_path), zone, 238, keytag, priv,
                                     rrset, None)
    assert [p.name for p in tmp_path.iterdir()] == [existing.name]


# ---------------------------------------------------------------------------
# signzone key discovery and key/DNSKEY consistency checks
# ---------------------------------------------------------------------------

def _gen_key(keydir, zone_name, alg, extra=()):
    subprocess.run(
        GENKEY + [zone_name, "-a", str(alg), "-f", "257", "-K", str(keydir)]
        + list(extra),
        capture_output=True, text=True, check=True, env=SUBPROCESS_ENV)


def _load_zone_with_dnskey(keydir, zone_name, alg):
    """Load a fixture zone and add the apex DNSKEY generated in keydir."""
    import dns.rdataclass
    import dns.rdatatype
    import adns.zone
    dnskey_file = list(keydir.glob(f"{zone_name}+{alg:03d}+*.dnskey"))[0]
    cwd = os.getcwd()
    os.chdir(ZONE_DIR)
    try:
        zone = adns.zone.zone_from_file(
            dns.name.from_text(zone_name), f"{zone_name}/zonefile")
    finally:
        os.chdir(cwd)
    line = dnskey_file.read_text().split("DNSKEY", 1)[1].strip()
    rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DNSKEY, line)
    zone.find_rdataset(zone.origin, dns.rdatatype.DNSKEY, create=True).add(
        rdata, 7200)
    return zone, rdata


ZONE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "test_zones")


@pytest.mark.parametrize("alg", [238, 239])
def test_composite_signzone_end_to_end(tmp_path, alg):
    zone, keys, dnskey = signutil.sign_fixture_with_new_key(
        tmp_path, "signer-mldsa.test", alg)
    n = 0
    for rrset, rrsig in signutil.iter_rrsigs(zone):
        assert rrsig.algorithm == alg and rrsig.key_tag == keys[0].keytag
        assert len(rrsig.signature) == {238: 2516, 239: 2534}[alg]
        data = adns.crypto.rrsig_signing_data(
            rrset, rrsig.replace(signature=b""))
        assert composite_verify(alg, dnskey.key, data, rrsig.signature)
        n += 1
    assert n >= 9


def test_discover_keys_both_pem_and_private_is_error(tmp_path):
    keydir = tmp_path / "keys"
    keydir.mkdir()
    _gen_key(keydir, "signer-mldsa.test", 238)
    zone, _ = _load_zone_with_dnskey(keydir, "signer-mldsa.test", 238)
    private = list(keydir.glob("*.private"))[0]
    pem = private.with_suffix(".pem")
    pem.write_text(private.read_text())
    with pytest.raises(adns.signer.SignerError) as info:
        adns.signer.discover_keys(zone, str(keydir))
    assert private.name in str(info.value) and pem.name in str(info.value)


def test_discover_keys_mismatched_private_is_error(tmp_path):
    keydir = tmp_path / "keys"
    keydir.mkdir()
    _gen_key(keydir, "signer-mldsa.test", 238)
    zone, _ = _load_zone_with_dnskey(keydir, "signer-mldsa.test", 238)
    private = list(keydir.glob("*.private"))[0]
    private.write_text(CompositePrivateKey.generate(238).private_key_text())
    with pytest.raises(adns.signer.SignerError, match="cannot load private"):
        adns.signer.discover_keys(zone, str(keydir))


def test_discover_keys_ignores_prepublish_private(tmp_path):
    keydir = tmp_path / "keys"
    keydir.mkdir()
    _gen_key(keydir, "signer-mldsa.test", 238, ["--prepublish"])
    zone, _ = _load_zone_with_dnskey(keydir, "signer-mldsa.test", 238)
    assert list(keydir.glob("*.prepublish.private"))
    with pytest.raises(adns.signer.SignerError,
                       match=r"or \.private\)"):
        adns.signer.discover_keys(zone, str(keydir))


def _zone_with_online_dnskey(tmp_path):
    keydir = tmp_path / "keys"
    keydir.mkdir()
    _gen_key(keydir, "mldsa-online.test", 238)
    zone, _ = _load_zone_with_dnskey(keydir, "mldsa-online.test", 238)
    return zone


def test_init_key_rejects_mismatched_composite_key(tmp_path):
    zone = _zone_with_online_dnskey(tmp_path)
    with pytest.raises(ValueError):
        zone.init_key(CompositePrivateKey.generate(238))


def test_init_key_accepts_matching_composite_key(tmp_path):
    keydir = tmp_path / "keys"
    keydir.mkdir()
    _gen_key(keydir, "mldsa-online.test", 238)
    zone, _ = _load_zone_with_dnskey(keydir, "mldsa-online.test", 238)
    zone.init_key(adns.crypto.load_private_key(
        str(list(keydir.glob("*.private"))[0])))


def test_server_refuses_mismatched_composite_key(tmp_path):
    import shutil
    import socket
    keydir = tmp_path / "keys"
    keydir.mkdir()
    _gen_key(keydir, "mldsa-online.test", 238)
    dnskey_file = list(keydir.glob("*.dnskey"))[0]
    zonefile = tmp_path / "zonefile"
    shutil.copy(os.path.join(ZONE_DIR, "mldsa-online.test", "zonefile"),
                zonefile)
    with open(zonefile, "a", encoding="utf-8") as fobj:
        fobj.write(dnskey_file.read_text())
    other = tmp_path / "other.private"
    other.write_text(CompositePrivateKey.generate(238).private_key_text())
    config = tmp_path / "bad.yaml"
    config.write_text(
        "config:\n"
        "  edns: 4096\n"
        "zones:\n"
        '  - name: "mldsa-online.test"\n'
        f'    file: "{zonefile}"\n'
        "    dnssec: true\n"
        "    dynamic_signing: true\n"
        f'    private_key: "{other}"\n')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    proc = subprocess.run(
        [sys.executable, "-m", "adns", "-c", str(config), "-s", "127.0.0.1",
         "-p", str(port), "-f"],
        cwd=ZONE_DIR, env=SUBPROCESS_ENV, timeout=30, capture_output=True,
        text=True, check=False)
    assert proc.returncode == 1
    assert ("error: load zone mldsa-online.test. failed: private key"
            in proc.stdout + proc.stderr)


def test_load_private_key_tolerates_bom_and_leading_blank_line(tmp_path):
    v = POSITIVE[238]
    path = tmp_path / "k+238+37260.private"
    path.write_bytes(b"\xef\xbb\xbf\r\n" + v["private_key_file"].encode())
    loaded = adns.crypto.load_private_key(str(path))
    assert loaded.private_key_text() == v["private_key_file"]


def test_duplicate_field_rejected_without_echoing_value():
    secret = "AAAASECRETBASE64"
    text = ("Private-key-format: v1.3\n"
            "Algorithm: 238 (MLDSA44-ECDSAP384SHA384)\n"
            "PrivateKey: AAAA\n"
            f"PrivateKey: {secret}\n")
    with pytest.raises(ValueError) as exc:
        CompositePrivateKey.from_private_key_text(text)
    msg = str(exc.value)
    assert "PrivateKey" in msg and "line 4" in msg
    assert secret not in msg
    assert "AAAA" not in msg


@pytest.mark.parametrize("alg", [18, 238, 239])
def test_keygen_without_mldsa_exits_cleanly(alg, monkeypatch, capsys):
    import adns.composite   # pylint: disable=import-outside-toplevel
    import adns.keygen      # pylint: disable=import-outside-toplevel

    def _missing():
        raise ModuleNotFoundError("no mldsa")

    monkeypatch.setattr(adns.composite, "_mldsa", _missing)
    # Hide an already-imported module from `from ... import mldsa`.
    import cryptography.hazmat.primitives.asymmetric as asym  # noqa: E402  pylint: disable=import-outside-toplevel
    monkeypatch.delattr(asym, "mldsa", raising=False)
    monkeypatch.setitem(
        sys.modules, "cryptography.hazmat.primitives.asymmetric.mldsa", None)
    monkeypatch.setattr(sys, "argv", ["adnskeygen", "x.test", "-a", str(alg)])
    with pytest.raises(SystemExit) as exc:
        adns.keygen.main()
    assert exc.value.code not in (0, None)
    assert ("algorithms 18, 238 and 239 need cryptography >= 50.0.0"
            in str(exc.value.code))
    assert "Traceback" not in capsys.readouterr().err
