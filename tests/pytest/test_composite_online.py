"""
Online (dynamic) signing of a zone whose CSK is a composite ML-DSA key
(algorithm 238 or 239): the server generates each RRSIG live. The
composite_online_server fixture is parametrized over both algorithms and
reuses the committed mldsa-online.test zonefile.

dns.dnssec.validate rejects these algorithms, so RRSIGs are verified with
adns.composite.composite_verify over independently-reconstructed RFC 4034
3.1.8.1 data.
"""

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

import dns.flags
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.ANY.RRSIG

from adns.composite import composite_verify
from adns.crypto import rrsig_signing_data
from conftest import _make_query_fn

ZONE = "mldsa-online.test."
SIG_LEN = {238: 2516, 239: 2534}


def _verify_rrsig(rrset, rrsig_rrset, alg, pub_bytes):
    """Assert each RRSIG in rrsig_rrset is a valid composite signature."""
    for rrsig in rrsig_rrset:
        assert rrsig.algorithm == alg
        assert len(rrsig.signature) == SIG_LEN[alg]
        template = rrsig.replace(signature=b"")
        data = rrsig_signing_data(rrset, template)
        assert composite_verify(alg, pub_bytes, data, rrsig.signature)


def _answer_pair(resp, qtype):
    """Return (rrset, rrsig_rrset) for qtype at the zone apex in resp.answer."""
    name = dns.name.from_text(ZONE)
    rdtype = dns.rdatatype.from_text(qtype)
    rrset = resp.get_rrset(resp.answer, name, dns.rdataclass.IN, rdtype)
    rrsig = resp.get_rrset(resp.answer, name, dns.rdataclass.IN,
                           dns.rdatatype.RRSIG, covers=rdtype)
    return rrset, rrsig


def _query(server, qname, qtype, **kwargs):
    """Query the fixture's server."""
    return _make_query_fn(server["endpoint"])(qname, qtype, **kwargs)


def test_soa_rrsig_live_signed(composite_online_server):
    """The apex SOA carries a live composite RRSIG that verifies."""
    srv = composite_online_server
    resp = _query(srv, ZONE, "SOA", do=True, udpsize=4096, tcp=True)
    rrset, rrsig = _answer_pair(resp, "SOA")
    assert rrset is not None
    assert rrsig is not None
    _verify_rrsig(rrset, rrsig, srv["alg"], srv["pub"])


def test_dnskey_rrsig_live_signed(composite_online_server):
    """The apex DNSKEY RRset is self-signed live by the CSK, and verifies."""
    srv = composite_online_server
    resp = _query(srv, ZONE, "DNSKEY", do=True, udpsize=4096, tcp=True)
    rrset, rrsig = _answer_pair(resp, "DNSKEY")
    assert rrset is not None
    assert rrsig is not None
    _verify_rrsig(rrset, rrsig, srv["alg"], srv["pub"])


def test_sig_cache_returns_stable_signature(composite_online_server):
    """
    Two identical DO queries return byte-identical RRSIG signatures. Signing
    is randomized, so a stable signature proves the cached online path.
    """
    srv = composite_online_server
    _, rrsig1 = _answer_pair(
        _query(srv, ZONE, "SOA", do=True, udpsize=4096, tcp=True), "SOA")
    _, rrsig2 = _answer_pair(
        _query(srv, ZONE, "SOA", do=True, udpsize=4096, tcp=True), "SOA")
    assert rrsig1 is not None and rrsig2 is not None
    assert rrsig1[0].signature == rrsig2[0].signature


def test_negative_response_nsec_signed(composite_online_server):
    """
    An NXDOMAIN carries live-signed NSEC + SOA whose RRSIGs all verify.
    Queried over TCP, since the signed response exceeds the UDP size.
    """
    srv = composite_online_server
    resp = _query(srv, "nope." + ZONE, "A", do=True, udpsize=4096, tcp=True)
    assert resp.rcode() == dns.rcode.NXDOMAIN
    verified = 0
    for rrsig_rrset in resp.authority:
        if rrsig_rrset.rdtype != dns.rdatatype.RRSIG:
            continue
        covered = resp.get_rrset(resp.authority, rrsig_rrset.name,
                                 dns.rdataclass.IN, rrsig_rrset.covers)
        assert covered is not None
        _verify_rrsig(covered, rrsig_rrset, srv["alg"], srv["pub"])
        verified += 1
    assert verified >= 2   # at least the SOA and an NSEC proof


def test_udp_response_truncates(composite_online_server):
    """A DO DNSKEY query over UDP with a small buffer is truncated (TC)."""
    srv = composite_online_server
    resp = _query(srv, ZONE, "DNSKEY", do=True, udpsize=1232)
    assert resp.flags & dns.flags.TC
