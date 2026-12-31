"""
Composite ML-DSA-44 + classical DNSSEC keys (algorithms 238 and 239).

Implements draft-huque-dnsop-composite-mldsa-01:

    238 MLDSA44-ECDSAP384SHA384    239 MLDSA44-ED448

Wire formats (both halves sign the same data; verification is AND):

    public key  = ML-DSA-44 public key (1312) || classical public key
                  (P-384 x||y, 96, no 0x04 prefix; Ed448, 57)
    signature   = ML-DSA-44 signature (2420) || classical signature
                  (P-384 r||s, 48+48; Ed448, 114)
    private key = ML-DSA-44 seed (32) || classical private key
                  (P-384 scalar, 48 big-endian; Ed448 seed, 57)

The ML-DSA half is signed with a per-algorithm context string; ECDSA uses
SHA-384 with RFC 6979 deterministic nonces; Ed448 uses an empty context.

The private key file uses the BIND-style "v1.3" text format.  The ML-DSA
module of the cryptography package is imported lazily, so importing this
module works on cryptography versions without ML-DSA.
"""
import base64
import collections
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)

COMPOSITE_ALGS = frozenset({238, 239})

CompositeParams = collections.namedtuple(
    "CompositeParams",
    "number mnemonic context classical pub_len sig_len priv_len")

PARAMS = {
    238: CompositeParams(238, "MLDSA44-ECDSAP384SHA384",
                         b"DNSSEC-MLDSA44-ECDSAP384SHA384", "p384",
                         1408, 2516, 80),
    239: CompositeParams(239, "MLDSA44-ED448",
                         b"DNSSEC-MLDSA44-ED448", "ed448",
                         1369, 2534, 89),
}

MLDSA_SEED_LEN = 32
MLDSA_PUB_LEN = 1312
MLDSA_SIG_LEN = 2420
P384_LEN = 48
ED448_PRIV_LEN = 57
ED448_PUB_LEN = 57
PRIVATE_FORMAT = "v1.3"


def _mldsa():
    """Return the cryptography mldsa module, imported lazily."""
    from cryptography.hazmat.primitives.asymmetric import \
        mldsa  # pylint: disable=import-outside-toplevel
    return mldsa


def _params(algorithm):
    """Return the CompositeParams for algorithm, or raise ValueError."""
    try:
        return PARAMS[algorithm]
    except (KeyError, TypeError):
        raise ValueError(f"not a composite algorithm: {algorithm!r}") from None


def _classical_private(params, raw):
    """Build the classical private key object from its raw bytes."""
    if params.classical == "p384":
        return ec.derive_private_key(int.from_bytes(raw, "big"), ec.SECP384R1())
    return ed448.Ed448PrivateKey.from_private_bytes(raw)


def _classical_public_raw(params, classical_key):
    """Return the raw classical public key bytes for a classical private key."""
    if params.classical == "p384":
        nums = classical_key.public_key().public_numbers()
        return (nums.x.to_bytes(P384_LEN, "big") +
                nums.y.to_bytes(P384_LEN, "big"))
    return classical_key.public_key().public_bytes_raw()


class CompositePublicKey:
    """A composite public key (raw DNSKEY public key field)."""

    def __init__(self, algorithm, raw):
        params = _params(algorithm)
        if len(raw) != params.pub_len:
            raise ValueError(f"composite public key must be {params.pub_len} octets, "
                             f"got {len(raw)}")
        self.algorithm = algorithm
        self._raw = bytes(raw)

    def public_bytes_raw(self):
        """Return the DNSKEY public key field."""
        return self._raw

    def __repr__(self):
        return f"CompositePublicKey(algorithm={self.algorithm})"


class CompositePrivateKey:
    """A composite private key: ML-DSA-44 seed plus a classical private key."""

    def __init__(self, algorithm, mldsa_seed, classical):
        params = _params(algorithm)
        if len(mldsa_seed) != MLDSA_SEED_LEN:
            raise ValueError(f"ML-DSA seed must be {MLDSA_SEED_LEN} octets, "
                             f"got {len(mldsa_seed)}")
        want = params.priv_len - MLDSA_SEED_LEN
        if len(classical) != want:
            raise ValueError(f"classical private key must be {want} octets for "
                             f"algorithm {algorithm}, got {len(classical)}")
        try:
            self._classical = _classical_private(params, bytes(classical))
            self._mldsa = _mldsa().MLDSA44PrivateKey.from_seed_bytes(
                bytes(mldsa_seed))
        except ValueError:
            raise ValueError("invalid composite key components") from None
        self.algorithm = algorithm
        self._params = params
        self._seed = bytes(mldsa_seed)
        self._classical_raw = bytes(classical)

    @classmethod
    def generate(cls, algorithm):
        """Generate a fresh composite key for algorithm (238 or 239)."""
        params = _params(algorithm)
        seed = os.urandom(MLDSA_SEED_LEN)
        if params.classical == "p384":
            value = ec.generate_private_key(
                ec.SECP384R1()).private_numbers().private_value
            classical = value.to_bytes(P384_LEN, "big")
        else:
            classical = ed448.Ed448PrivateKey.generate().private_bytes_raw()
        return cls(algorithm, seed, classical)

    @classmethod
    def from_private_key_text(cls, text):
        """Parse the v1.3 private key file text; raise ValueError on error."""
        fields = {}
        for lineno, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            name, sep, value = line.partition(":")
            if not sep:
                raise ValueError(
                    f"malformed private key file: no ':' on line {lineno}")
            name = name.strip()
            if name in fields:
                raise ValueError(
                    f"duplicate field {name!r} on line {lineno}")
            fields[name] = value.strip()
        if fields.get("Private-key-format") != PRIVATE_FORMAT:
            raise ValueError(f"Private-key-format must be {PRIVATE_FORMAT}")
        alg_field = fields.get("Algorithm", "").split()
        if not alg_field:
            raise ValueError("missing Algorithm field")
        try:
            algorithm = int(alg_field[0])
        except ValueError:
            raise ValueError("Algorithm field does not start with a number") from None
        if algorithm not in PARAMS:
            raise ValueError(f"not a composite algorithm: {algorithm}")
        params = PARAMS[algorithm]
        if "PrivateKey" not in fields:
            raise ValueError("missing PrivateKey field")
        try:
            raw = base64.b64decode(fields["PrivateKey"], validate=True)
        except ValueError:
            raise ValueError("PrivateKey is not valid base64") from None
        if len(raw) != params.priv_len:
            raise ValueError(f"PrivateKey must be {params.priv_len} octets for "
                             f"algorithm {algorithm}, got {len(raw)}")
        return cls(algorithm, raw[:MLDSA_SEED_LEN], raw[MLDSA_SEED_LEN:])

    def private_key_text(self):
        """Return the v1.3 private key file text (includes secret material)."""
        raw = base64.b64encode(self._seed + self._classical_raw).decode("ascii")
        return (f"Private-key-format: {PRIVATE_FORMAT}\n"
                f"Algorithm: {self.algorithm} ({self._params.mnemonic})\n"
                f"PrivateKey: {raw}\n")

    def public_bytes_raw(self):
        """Return the DNSKEY public key field."""
        return (self._mldsa.public_key().public_bytes_raw() +
                _classical_public_raw(self._params, self._classical))

    def public_key(self):
        """Return the matching CompositePublicKey."""
        return CompositePublicKey(self.algorithm, self.public_bytes_raw())

    def _sign_mldsa(self, data):
        """Return the ML-DSA-44 half of the signature."""
        return self._mldsa.sign(data, context=self._params.context)

    def _sign_classical(self, data):
        """Return the classical half of the signature."""
        if self._params.classical == "p384":
            der = self._classical.sign(
                data, ec.ECDSA(hashes.SHA384(), deterministic_signing=True))
            r, s = decode_dss_signature(der)
            return r.to_bytes(P384_LEN, "big") + s.to_bytes(P384_LEN, "big")
        return self._classical.sign(data)

    def sign(self, data):
        """Return the composite signature; raises if either half fails."""
        return self._sign_mldsa(data) + self._sign_classical(data)

    def __repr__(self):
        return f"CompositePrivateKey(algorithm={self.algorithm})"


def _verify_classical(params, public, data, signature):
    """Verify the classical half; raise on failure."""
    if params.classical == "p384":
        key = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP384R1(), b"\x04" + public)
        der = encode_dss_signature(int.from_bytes(signature[:P384_LEN], "big"),
                                   int.from_bytes(signature[P384_LEN:], "big"))
        key.verify(der, data, ec.ECDSA(hashes.SHA384()))
    else:
        ed448.Ed448PublicKey.from_public_bytes(public).verify(signature, data)


def composite_verify(algorithm, public_key, data, signature):
    """Return True only if both halves verify; never raises."""
    params = PARAMS.get(algorithm)
    if (params is None or len(public_key) != params.pub_len or
            len(signature) != params.sig_len):
        return False
    try:
        mldsa = _mldsa()
        mldsa.MLDSA44PublicKey.from_public_bytes(
            bytes(public_key[:MLDSA_PUB_LEN])).verify(
                bytes(signature[:MLDSA_SIG_LEN]), data,
                context=params.context)
        _verify_classical(params, bytes(public_key[MLDSA_PUB_LEN:]), data,
                          bytes(signature[MLDSA_SIG_LEN:]))
    except Exception:  # pylint: disable=broad-exception-caught
        return False
    return True
