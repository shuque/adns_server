"""Shared helpers for tests that generate a key and sign a fixture zone."""
import os
import subprocess
import sys

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import adns.signer    # noqa: E402
import adns.zone      # noqa: E402

ZONE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_zones")
GENKEY = [sys.executable, "-m", "adns.keygen"]

# Child processes need the repo root on PYTHONPATH to resolve `-m adns.keygen`.
SUBPROCESS_ENV = {**os.environ,
                  "PYTHONPATH": REPO_ROOT + os.pathsep +
                  os.environ.get("PYTHONPATH", "")}

NOW = 1_700_000_000


def sign_fixture_with_new_key(tmp_path, zone_name, algorithm, flags=257):
    """
    Generate a key with adnskeygen, sign the named fixture zone with it.

    Runs the keygen CLI into tmp_path/keys, loads test_zones/<zone_name>,
    injects the generated apex DNSKEY, then discover_keys -> strip_dnssec ->
    sign_zone. Returns (zone, keys, dnskey_rdata).
    """
    keydir = tmp_path / "keys"
    keydir.mkdir()
    subprocess.run(
        GENKEY + [zone_name, "-a", str(algorithm), "-f", str(flags),
                  "-K", str(keydir)],
        capture_output=True, text=True, check=True, env=SUBPROCESS_ENV)
    dnskey_file = list(keydir.glob(f"{zone_name}+{algorithm:03d}+*.dnskey"))[0]

    cwd = os.getcwd()
    os.chdir(ZONE_DIR)
    try:
        zone = adns.zone.zone_from_file(
            dns.name.from_text(zone_name), f"{zone_name}/zonefile")
    finally:
        os.chdir(cwd)
    # The .dnskey file is "<owner> <ttl> IN DNSKEY <rdata>".
    dnskey_line = dnskey_file.read_text().split("DNSKEY", 1)[1].strip()
    dnskey_rdata = dns.rdata.from_text(dns.rdataclass.IN,
                                       dns.rdatatype.DNSKEY, dnskey_line)
    zone.find_rdataset(zone.origin, dns.rdatatype.DNSKEY, create=True).add(
        dnskey_rdata, 7200)

    keys = adns.signer.discover_keys(zone, str(keydir))
    adns.signer.strip_dnssec(zone)
    adns.signer.sign_zone(zone, keys, NOW - 3600, NOW + 2592000, 0)
    return zone, keys, dnskey_rdata


def iter_rrsigs(zone):
    """Yield (covered_rrset, rrsig_rdata) for every RRSIG in the zone."""
    for name, node in zone.nodes.items():
        for rrsig_ds in [r for r in node.rdatasets
                         if r.rdtype == dns.rdatatype.RRSIG]:
            covered_ds = node.get_rdataset(dns.rdataclass.IN, rrsig_ds.covers)
            rrset = dns.rrset.RRset(name, dns.rdataclass.IN, rrsig_ds.covers)
            rrset.update(covered_ds)
            for rrsig in rrsig_ds:
                yield rrset, rrsig
