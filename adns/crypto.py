"""
Online-signing machinery for adns_server and the offline signer.

Holds the one process-wide signature cache (sign_rrset), private-key loading
(load_private_key: PEM, or the v1.3 .private text of composite keys), the
hand-built RRSIG path for algorithms dnspython cannot sign (18, 238, 239),
and the shared key-file naming helper (key_basename) used by both the signer
and the key generator.
"""

import threading
import time

import cachetools
from cryptography.hazmat.primitives.serialization import load_pem_private_key

import dns.dnssec
import dns.rrset
import dns.rdataclass
import dns.rdatatype
import dns.rdataset
import dns.rdtypes.ANY.RRSIG

from adns.composite import COMPOSITE_ALGS, CompositePrivateKey

# Algorithms dns.dnssec.sign() cannot sign: ML-DSA-44 and the composites
HAND_SIGNED_ALGS = frozenset({18}) | COMPOSITE_ALGS

# Parameters for online signing
RRSIG_INCEPTION_OFFSET = 3600
RRSIG_LIFETIME = 172800

# Online Signature Cache parameters
CACHE_SIZE = 200
CACHE_TTL = RRSIG_LIFETIME - 2 * (RRSIG_INCEPTION_OFFSET)


class DnssecUnsupported(RuntimeError):
    """
    Raised when hand-signed (18, 238, 239) signing needs a dnspython facility this build lacks
    (the private _make_rrsig_signature_data). A RuntimeError (not a
    signer-domain error) so crypto.py has no dependency on signer.py.
    """


def rrsig_signing_data(rrset, template):
    """
    Return the RFC 4034 3.1.8.1 data to be signed for rrset, given an RRSIG
    template rdata with an empty signature.

    Uses dnspython's algorithm-agnostic _make_rrsig_signature_data(), a private
    API; it is checked here, at signing time, so a future dnspython that
    removes it fails loudly for the hand-signed algorithms alone rather than
    breaking import (and thus alg 8/13/15 signing) for the whole module.
    """
    if not hasattr(dns.dnssec, "_make_rrsig_signature_data"):
        raise DnssecUnsupported(
            "hand-signed algorithm (18, 238, 239) signing requires "
            "dns.dnssec._make_rrsig_signature_data; this dnspython build "
            "lacks it")
    return dns.dnssec._make_rrsig_signature_data(rrset, template, None)


def hand_sign_function(private_key, algorithm):
    """
    Return a callable mapping data-to-be-signed to a signature, for the
    algorithms dns.dnssec.sign() cannot handle: ML-DSA-44 (18, pure, empty
    context, hedged) and the composite algorithms (238, 239).
    """
    if algorithm in COMPOSITE_ALGS:
        return private_key.sign
    return lambda data: private_key.sign(data, context=None)


def hand_rrsig_rdata(rrset, sign, signer,   # pylint: disable=too-many-positional-arguments
                     dnskey, inception, expiration):
    """
    Build an RRSIG rdata for a hand-signed algorithm (18, 238, 239).

    dns.dnssec.sign() raises UnsupportedAlgorithm for these, so we assemble the
    RRSIG the way it does internally: an RRSIG rdata with an empty signature,
    the data to be signed from rrsig_signing_data(), signed by sign(), and the
    signature spliced in. Signing is hedged (no deterministic option in
    cryptography); that is valid for ML-DSA.

    Callers pass absolute owner names and absolute POSIX-int times, so no origin
    derelativization or timestamp normalization is needed (origin=None). Shared
    by the server's cached sign_rrset() and the offline signer.

    Remove the ML-DSA-44 part once dnspython signs algorithm 18 natively.
    """
    rrname = rrset.name
    labels = len(rrname) - 1
    if rrname.is_wild():
        labels -= 1
    template = dns.rdtypes.ANY.RRSIG.RRSIG(
        rdclass=rrset.rdclass, rdtype=dns.rdatatype.RRSIG,
        type_covered=rrset.rdtype, algorithm=dnskey.algorithm, labels=labels,
        original_ttl=rrset.ttl, expiration=expiration, inception=inception,
        key_tag=dns.dnssec.key_id(dnskey), signer=signer, signature=b"")
    signature = sign(rrsig_signing_data(rrset, template))
    return template.replace(signature=signature)


def check_key_matches_dnskey(private_key, dnskey):
    """
    Raise ValueError if a composite private key and DNSKEY disagree: a
    composite key of another algorithm or public key, or a non-composite key
    paired with a composite-algorithm DNSKEY. Other algorithms: no check.
    """
    if isinstance(private_key, CompositePrivateKey):
        if private_key.algorithm != dnskey.algorithm:
            raise ValueError(
                f"private key is algorithm {private_key.algorithm} but "
                f"DNSKEY is algorithm {dnskey.algorithm}")
        if private_key.public_bytes_raw() != dnskey.key:
            raise ValueError("private key does not match the DNSKEY "
                             "public key")
    elif dnskey.algorithm in COMPOSITE_ALGS:
        raise ValueError(
            f"DNSKEY is algorithm {dnskey.algorithm} but the private key "
            "is not a composite key")


@cachetools.cached(cache=cachetools.TTLCache(maxsize=CACHE_SIZE,
                                             ttl=CACHE_TTL),
                   info=True,
                   lock=threading.Lock())
def sign_rrset(zone, h_rrset):
    """Sign RRset with zone's private key and return RRSIG record"""
    rrset = h_rrset.rrset
    inception = int(time.time() - RRSIG_INCEPTION_OFFSET)
    alg = zone.signing_dnskey.algorithm
    if alg in HAND_SIGNED_ALGS:
        rrsig_rdata = hand_rrsig_rdata(rrset,
                                       hand_sign_function(zone.privatekey,
                                                          alg),
                                       zone.origin,
                                       zone.signing_dnskey,
                                       inception,
                                       inception + RRSIG_LIFETIME)
    else:
        rrsig_rdata = dns.dnssec.sign(rrset,
                                      zone.privatekey,
                                      zone.origin,
                                      zone.signing_dnskey,
                                      inception=inception,
                                      lifetime=RRSIG_LIFETIME)
    rrsig = dns.rrset.RRset(rrset.name,
                            dns.rdataclass.IN,
                            dns.rdatatype.RRSIG)
    rrsig_rdataset = dns.rdataset.Rdataset(dns.rdataclass.IN,
                                           dns.rdatatype.RRSIG,
                                           ttl=rrset.ttl)
    rrsig_rdataset.add(rrsig_rdata)
    rrsig.update(rrsig_rdataset)
    return rrsig


def load_private_key(keyfile):
    """
    Load a DNSSEC private key for signing. Content decides the format: a file
    starting with "Private-key-format:" is a v1.3 composite key (algorithms
    238/239); anything else is parsed as PEM.
    """
    with open(keyfile, 'rb') as fkeyfile:
        data = fkeyfile.read()
    data_stripped = data
    # Skip a UTF-8 byte order mark (U+FEFF), which some editors prepend.
    if data_stripped.startswith(b"\xef\xbb\xbf"):
        data_stripped = data_stripped[3:]
    data_stripped = data_stripped.lstrip(b" \t\r\n")
    if data_stripped.startswith(b"Private-key-format:"):
        try:
            text = data_stripped.decode("ascii")
        except UnicodeDecodeError:
            raise ValueError(
                "composite private key file is not ASCII text") from None
        try:
            return CompositePrivateKey.from_private_key_text(text)
        except ImportError:
            raise ValueError(
                "composite algorithms (238, 239) need cryptography >= "
                "50.0.0") from None
    return load_pem_private_key(data, password=None)


def key_basename(zonename, algorithm, keytag):
    """Return the keytag-named base filename (no extension) shared by adnskeygen
    and signzone: '<zonename>+<alg:03d>+<keytag:05d>'. zonename must be the
    origin text with any trailing dot stripped. Matches BIND's +%03d+%05d
    convention so the files are greppable and self-describing."""
    return f"{zonename}+{algorithm:03d}+{keytag:05d}"
