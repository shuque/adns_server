#!/usr/bin/env python3
#

"""
Generate DNSSEC keys and corresponding DNSKEY record data for use with
online DNSSEC signing.
"""

import argparse
import base64
import errno
import os
import dns.name
import dns.dnssec
import dns.rdata
import dns.rrset
import dns.rdataset
import dns.rdataclass
import dns.rdatatype
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric import ed448
from cryptography.hazmat.primitives.asymmetric import rsa
from dns.rdtypes.dnskeybase import SEP

from adns.composite import COMPOSITE_ALGS, CompositePrivateKey
from adns.crypto import HAND_SIGNED_ALGS, key_basename


ECDSA_CURVES = {13: ec.SECP256R1(), 14: ec.SECP384R1()}
RSA_BITS_FLOOR = 1280
RSA_BITS_DEFAULT = 1280
RSA_PUBLIC_EXPONENT = 65537
PROTOCOL = 3
TTL = 7200
ALG_MLDSA44 = 18
PRIVATE_KEY_SUFFIXES = (".pem", ".prepublish.pem", ".private",
                        ".prepublish.private")


def process_arguments():
    """Process command line arguments"""

    parser = argparse.ArgumentParser(prog="adnskeygen")
    parser.add_argument("zone", help="DNS zone name")
    parser.add_argument("-a", type=int, dest='algorithm', metavar='N',
                        default=13,
                        choices=[8, 13, 14, 15, 16, 18, 238, 239],
                        help="DNSSEC algorithm number: 8 (RSASHA256), "
                             "13 (ECDSAP256SHA256), 14 (ECDSAP384SHA384), "
                             "15 (ED25519), "
                             "16 (ED448), 18 (MLDSA44), "
                             "238 (MLDSA44-ECDSAP384SHA384), "
                             "239 (MLDSA44-ED448) (default: %(default)d)")
    parser.add_argument("-b", "--bits", type=int, metavar='N',
                        default=RSA_BITS_DEFAULT,
                        help="RSA key size in bits for algorithm 8; ignored "
                             f"for all other algorithms (default: %(default)d, "
                             f"minimum: {RSA_BITS_FLOOR})")
    parser.add_argument("-f", type=int, dest='flags', metavar='N',
                        default=257,
                        help="Value of DNSKEY flags field (default: %(default)d)")
    parser.add_argument("-K", "--keydir", metavar='DIR', default=None,
                        help="write keytag-named private key (.pem; .private "
                             "for 238/239), .dnskey and .ds files into this "
                             "existing directory (the private key is then "
                             "not printed)")
    parser.add_argument("--prepublish", action="store_true",
                        help="write the private key as .prepublish.pem "
                             "(.prepublish.private for 238/239) so the "
                             "DNSKEY can be pre-published while signzone "
                             "ignores it until it is renamed (requires -K)")
    return parser.parse_args()


def generate_key(algorithm, bits=RSA_BITS_DEFAULT):
    """
    Generate DNSSEC key for given algorithm.

    For algorithm 8 (RSASHA256), bits sets the RSA modulus size (minimum
    RSA_BITS_FLOOR); bits is ignored for all other algorithms, which have
    fixed key sizes.
    """
    if algorithm == 8:
        if bits < RSA_BITS_FLOOR:
            raise ValueError(
                f"RSA key size {bits} below minimum {RSA_BITS_FLOOR} bits")
        private_key = rsa.generate_private_key(
            public_exponent=RSA_PUBLIC_EXPONENT, key_size=bits)
    elif algorithm in ECDSA_CURVES:
        private_key = ec.generate_private_key(ECDSA_CURVES[algorithm])
    elif algorithm == 15:
        private_key = ed25519.Ed25519PrivateKey.generate()
    elif algorithm == 16:
        private_key = ed448.Ed448PrivateKey.generate()
    elif algorithm in COMPOSITE_ALGS:
        private_key = CompositePrivateKey.generate(algorithm)
    elif algorithm == ALG_MLDSA44:
        # Imported lazily: the mldsa module requires a recent cryptography
        # (bundled OpenSSL with ML-DSA), newer than the package floor, so a
        # top-level import would break alg 8/13/15 keygen on the minimum.
        from cryptography.hazmat.primitives.asymmetric import \
            mldsa  # pylint: disable=import-outside-toplevel
        private_key = mldsa.MLDSA44PrivateKey.generate()
    else:
        raise ValueError(f"Unsupported key algorithm: {algorithm}")
    public_key = private_key.public_key()
    return private_key, public_key


def pem_data_for_private_key(key):
    """Generate PEM PKCS8 string data for given private key"""

    serialized_private = key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption())
    return serialized_private.decode()


def private_key_data(key):
    """Text of the private key file: v1.3 .private text or PEM PKCS8"""
    if isinstance(key, CompositePrivateKey):
        return key.private_key_text()
    return pem_data_for_private_key(key)


def private_key_suffix(algorithm, prepublish=False):
    """File suffix for the private key: .private for composite, else .pem"""
    ext = ".private" if algorithm in COMPOSITE_ALGS else ".pem"
    return ".prepublish" + ext if prepublish else ext


def dnskey_rdata_for(public_key, algorithm, flags, protocol=PROTOCOL):
    """
    Build the DNSKEY rdata for a public key.

    dnspython 2.7.0's dns.dnssec.make_dnskey() cannot serialize an ML-DSA
    (algorithm 18) or composite (238/239) public key, so for those we
    assemble the DNSKEY from presentation text instead --
    '<flags> <protocol> <algorithm> <base64 key>', where the key is the FIPS
    204 raw public key (alg 18) or, for 238/239, the ML-DSA-44 raw public key
    followed by the classical public key. dns.dnssec.key_id() and make_ds()
    operate on the resulting rdata unchanged.
    """
    if algorithm in HAND_SIGNED_ALGS:
        pubkey_b64 = base64.b64encode(public_key.public_bytes_raw()).decode()
        return dns.rdata.from_text(
            dns.rdataclass.IN, dns.rdatatype.DNSKEY,
            f"{flags} {protocol} {algorithm} {pubkey_b64}")
    return dns.dnssec.make_dnskey(public_key, algorithm, flags, protocol)


def build_dnskey_rrset(zone, dnskey_rdata):
    """Build the apex DNSKEY RRset (single key) for printing / .dnskey output."""
    rrset = dns.rrset.RRset(zone, dns.rdataclass.IN, dns.rdatatype.DNSKEY)
    rdataset = dns.rdataset.Rdataset(dns.rdataclass.IN, dns.rdatatype.DNSKEY,
                                     ttl=TTL)
    rdataset.add(dnskey_rdata)
    rrset.update(rdataset)
    return rrset


def write_private_key_file(path, data):
    """
    Create path owner-only (0600) before writing any secret bytes to it.

    The mode is applied by open(2) itself, so there is no window in which
    the file is group/other-readable (a later chmod would not revoke a
    descriptor another user opened in the meantime); the umask can only
    remove bits. O_EXCL refuses an existing file or symlink (POSIX: O_CREAT
    with O_EXCL does not follow a symlink), so a file pre-planted in a shared
    directory, or an existing key with a colliding keytag, raises
    FileExistsError instead of being written into or overwritten.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(data)


# pylint: disable-next=too-many-positional-arguments
def write_key_triple(keydir, zone, algorithm, keytag, private_key,
                     dnskey_rrset, ds_rr, prepublish=False):
    """
    Write <basename>.pem/.dnskey (.private for composite algs 238/239) into
    keydir, plus <basename>.ds when ds_rr is not None. zone is a
    dns.name.Name.

    The .ds file is written only for SEP keys (KSK/CSK); a ZSK is passed
    ds_rr=None and gets no DS file, since it is not a secure entry point in
    common operator practice.

    When prepublish is true the private key is written as
    <basename>.prepublish.pem (.prepublish.private) instead of <basename>.pem
    (.private), so signzone's
    exact-match key discovery ignores it (the DNSKEY is published but not used
    to sign) until an operator activates it by renaming to <basename>.pem. The
    .dnskey and .ds companions are written unchanged.

    Nothing is overwritten: if any file of the triple, or the other private
    key variant (.pem, .prepublish.pem, .private, .prepublish.private, for any
    algorithm), already exists -- in practice a
    keytag collision with an existing key -- FileExistsError is raised before
    anything is written. The private key file is created 0600 (see
    write_private_key_file). keydir must already exist; it is never created
    here, so a mistyped path fails instead of scattering keys.
    """
    basename = key_basename(zone.to_text().rstrip('.'), algorithm, keytag)
    key_path = os.path.join(keydir,
                            basename + private_key_suffix(algorithm,
                                                          prepublish))
    dnskey_path = os.path.join(keydir, basename + ".dnskey")
    ds_path = os.path.join(keydir, basename + ".ds")
    for suffix in PRIVATE_KEY_SUFFIXES + (".dnskey", ".ds"):
        path = os.path.join(keydir, basename + suffix)
        if os.path.lexists(path):
            raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST),
                                  path)
    write_private_key_file(key_path, private_key_data(private_key))
    with open(dnskey_path, "w", encoding="utf-8") as f:
        f.write(dnskey_rrset.to_text() + "\n")
    if ds_rr is not None:
        with open(ds_path, "w", encoding="utf-8") as f:
            f.write(f"{zone.to_text()} IN DS {ds_rr.to_text()}\n")
    return basename


def main():
    """
    CLI entry point.

    Without -K the private key (PEM, or v1.3 text for 238/239) is printed to
    stdout (the only place it goes). With -K it is written owner-only to the
    keydir and not printed, so it doesn't end up in terminal scrollback or
    captured logs; the files are written before anything is printed, so a
    collision exits with no output.
    """

    config = process_arguments()
    if config.prepublish and not config.keydir:
        raise SystemExit("adnskeygen: --prepublish requires -K/--keydir")
    # Check the keydir before generating anything: it is never created, so a
    # mistyped path is an error rather than a new directory holding the key.
    if config.keydir and not os.path.isdir(config.keydir):
        raise SystemExit(f"adnskeygen: key directory {config.keydir} does "
                         "not exist or is not a directory")
    zone = dns.name.from_text(config.zone)

    try:
        private_key, public_key = generate_key(config.algorithm, config.bits)
    except ValueError as exc:
        raise SystemExit(f"adnskeygen: {exc}") from exc
    except ImportError:
        raise SystemExit("adnskeygen: algorithms 18, 238 and 239 need "
                         "cryptography >= 50.0.0") from None

    dnskey_rdata = dnskey_rdata_for(public_key, config.algorithm, config.flags)
    keytag = dns.dnssec.key_id(dnskey_rdata)
    dnskey_rrset = build_dnskey_rrset(zone, dnskey_rdata)

    # DS is only emitted for SEP keys (KSK/CSK): a plain ZONE-flag key (ZSK) is
    # not a secure entry point in common operator practice, so no DS is useful.
    # (SEP is advisory, so a ZSK *could* be secured by a DS in the parent; if
    # ever needed, its DS is easy to derive separately from the DNSKEY.)
    ds = (dns.dnssec.make_ds(zone, dnskey_rdata, algorithm=2)
          if config.flags & SEP else None)

    basename = None
    if config.keydir:
        try:
            basename = write_key_triple(config.keydir, zone, config.algorithm,
                                        keytag, private_key, dnskey_rrset, ds,
                                        prepublish=config.prepublish)
        except FileExistsError as exc:
            raise SystemExit(
                f"adnskeygen: {exc.filename} already exists (keytag "
                "collision with an existing key?); not overwriting. Rerun "
                "to generate a new key.") from exc
    else:
        print("### Private Key file contents:")
        print(private_key_data(private_key))

    print("### DNSKEY RDATA:")
    print(dnskey_rdata)
    print("### DNSKEY keytag:", keytag)
    print('')

    print("### DNSKEY RRset:")
    print(dnskey_rrset)
    print('')

    if ds is not None:
        print("### DS record")
        print(ds)

    if basename is not None:
        key_suffix = private_key_suffix(config.algorithm,
                                        config.prepublish)[1:]
        files = f"{{{key_suffix},dnskey,ds}}" if ds is not None \
            else f"{{{key_suffix},dnskey}}"
        print('')
        print(f"### Wrote key files: {basename}.{files}")


if __name__ == '__main__':
    main()
