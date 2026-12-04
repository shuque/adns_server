"""
Negative-response TTL: RFC 9077 section 3.

The TTL of NSEC/NSEC3 records (and of the SOA in negative responses, RFC 2308
section 3) MUST be the lesser of the SOA MINIMUM field and the SOA record's
own TTL. Zone.set_soa_min_ttl() computes this once at load time, and every
denial path, online and in the offline signer, takes its TTL from it.

The other test zones all have SOA TTL 86400 > MINIMUM 3600, where the correct
answer equals MINIMUM. That can't catch an implementation that wrongly uses
MINIMUM alone (seen at one large provider, whose SOA TTL 900 < MINIMUM 86400
gave NSEC TTL 86400 instead of 900). These tests cover that shape.
"""

import importlib
import os
import sys

import dns.name
import dns.rdatatype
import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import adns.zone     # noqa: E402

ZONE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "test_zones")

ZONE_TEMPLATE = """\
$ORIGIN ttl.test.
@	{soa_ttl}	IN	SOA	ns.ttl.test. hostmaster.ttl.test. (
			1 7200 900 1209600 {minimum} )
@	3600	IN	NS	ns.ttl.test.
ns	3600	IN	A	192.0.2.1
"""


@pytest.mark.parametrize("soa_ttl, minimum, expected", [
    (900, 86400, 900),      # SOA TTL below MINIMUM: the SOA TTL wins
    (86400, 3600, 3600),    # SOA TTL above MINIMUM: MINIMUM wins
    (3600, 3600, 3600),     # equal
])
def test_soa_min_ttl_is_lesser_of_ttl_and_minimum(tmp_path, soa_ttl,
                                                   minimum, expected):
    """zone_from_file sets soa_min_ttl = min(SOA TTL, SOA MINIMUM)."""
    zonefile = tmp_path / "zonefile"
    zonefile.write_text(ZONE_TEMPLATE.format(soa_ttl=soa_ttl,
                                             minimum=minimum))
    zone = adns.zone.zone_from_file(dns.name.from_text("ttl.test."),
                                    str(zonefile))
    assert zone.soa_min_ttl == expected


def _load_with_low_soa_ttl(zone_name):
    """
    Load a signer fixture, then give its SOA a TTL of 900 and a MINIMUM of
    86400 (the shape where using MINIMUM alone is wrong) and recompute
    soa_min_ttl, as a fresh load of such a zone would.
    """
    cwd = os.getcwd()
    os.chdir(ZONE_DIR)          # $INCLUDE is resolved relative to cwd
    try:
        zone = adns.zone.zone_from_file(dns.name.from_text(zone_name),
                                        zone_name + "/zonefile")
    finally:
        os.chdir(cwd)
    origin = zone.origin
    soa = zone.find_rdataset(origin, dns.rdatatype.SOA)
    new_soa = soa[0].replace(minimum=86400)
    zone.delete_rdataset(origin, dns.rdatatype.SOA)
    zone.find_rdataset(origin, dns.rdatatype.SOA, create=True).add(new_soa,
                                                                   900)
    zone.set_soa_min_ttl()
    assert zone.soa_min_ttl == 900
    return zone


@pytest.mark.signer
@pytest.mark.parametrize("zone_name, rdtype", [
    ("signer-nsec.test", dns.rdatatype.NSEC),
    ("signer-nsec3.test", dns.rdatatype.NSEC3),
])
def test_signer_denial_chain_uses_lesser_ttl(zone_name, rdtype):
    """The offline signer's NSEC/NSEC3 records get min(SOA TTL, MINIMUM)."""
    sz = importlib.import_module("adns.signer")
    zone = _load_with_low_soa_ttl(zone_name)
    keys = sz.discover_keys(zone, os.path.join(ZONE_DIR, zone_name))
    sz.strip_dnssec(zone)
    now = 1_700_000_000
    sz.sign_zone(zone, keys, now - 3600, now + 2592000, 0)

    ttls = [rdataset.ttl
            for node in zone.nodes.values()
            for rdataset in node.rdatasets
            if rdataset.rdtype == rdtype]
    assert ttls, f"no {dns.rdatatype.to_text(rdtype)} records were built"
    assert set(ttls) == {900}
