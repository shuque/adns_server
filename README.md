# adns_server

This is a fully functional authoritative DNS server written in Python.
It serves DNS zones in master file format. I mainly use it for functional
testing and prototyping new protocol features. It is not intended for
production use or high performance applications.

For a detailed technical design document, see **[Design.md](Design.md)**.

## DNSSEC Support

The server implements the DNSSEC protocol extensions. It can serve
pre-signed master file format zones, both NSEC and NSEC3 (e.g. zones
generated with an offline signer like BIND's dnssec-signzone or the
signzone program included in this package). It can also perform online
signing with a combined signing key. For online signing it supports
several methods of denial of existence:

* [Compact Denial of Existence](https://datatracker.ietf.org/doc/rfc9824/)
  (RFC 9824), using either NSEC or NSEC3. This is enabled per zone with
  'compact_denial: true'.
* [Minimally Covering NSEC records](https://datatracker.ietf.org/doc/rfc4470/)
  (RFC 4470), sometimes called NSEC "white lies": per-query synthesized NSEC
  records covering the smallest interval that proves nonexistence, so no real
  zone contents are exposed and the zone cannot be walked. This is the default
  for an online-signed NSEC zone (i.e. Compact Denial not enabled, and no
  NSEC3PARAM record in the zone). An 'nsec_ideal_predecessor' preference selects
  the ideal (0xff-padded) predecessor form; the default is a shorter,
  human-readable sentinel form.
* Traditional
  [NSEC3 White Lies](https://www.rfc-editor.org/rfc/rfc7129.html#appendix-B)
  (RFC 7129, Appendix B).

The 'dnssec: true' parameter must be specified in the configuration file
for signed zones. The 'dynamic_signing: true' and 'private_key:
/path/to/privatekey' options are needed for online signing. The private key is
a PKCS#8 PEM file or, for the composite algorithms 238 and 239, a `.private`
file (see **Composite private key files** below); the server tells the two
apart by content, not by file name. A composite key must match the zone's
signing DNSKEY (algorithm and public key), or the zone fails to load.

## Offline Signing

The package includes an offline zone signer, `signzone` (`adns/signer.py`, also
runnable as `python3 -m adns.signer`), for operators who prefer to serve
pre-signed zones rather than sign online. It reads an unsigned master file and a
directory of private keys, and writes a conventional signed zone
(`<zonefile>.signed`) that this server — or any RFC 4035 / 5155 authoritative
server — can serve.

```
$ signzone example.com zonefile.example
```

It signs both NSEC and NSEC3 zones (add an `NSEC3PARAM` record at the apex to
select NSEC3), supports CSK and split KSK/ZSK key setups, and enables key
rollover by treating a published DNSKEY with no matching private key as
publish-only. Keys are the keytag-named files produced by `adnskeygen`
(`<zone>+<alg>+<keytag>.pem`, or `<zone>+<alg>+<keytag>.private` for the
composite algorithms 238 and 239; see below); `-K/--keydir` points at that
directory. A DNSKEY with both a `.pem` and a `.private` file is an error, and
so is a composite key that does not match its DNSKEY. RRSIG validity is
controlled with `-i/--inception`, `-e/--expiration` (BIND-compatible time
syntax, e.g. `+30d`), and `-j/--jitter`.

The signer shares its entire zone and DNSSEC model with the server, so its
output matches the server's serving semantics by construction. This is what lets
it sign DELEG zones correctly (see below), which most third-party signers cannot
do. See the offline-signer section of **[Design.md](Design.md)** (§8) for the
full CLI, key-discovery rules, and signing pipeline.

## DELEG Support

The server implements the authoritative-server behavior for DELEG, a newly
proposed mechanism for extensible delegation capabilities in the DNS. The
implementation follows
[draft-ietf-deleg-11](https://datatracker.ietf.org/doc/draft-ietf-deleg/) and
[draft-ietf-dnsop-delext-10](https://datatracker.ietf.org/doc/draft-ietf-dnsop-delext/).
DELEG is modeled on the DS record: a DELEG record appears in the parent zone at
the delegation point, is authoritative in the parent, and creates a zone cut.
It uses the (pre-standardization) RR type code 61440 (`TYPE61440`); the
associated DELEGPARAM indirection type uses code 65433.

DELEG handling is always active: any `TYPE61440` RRset in a served zone is
treated as a delegation type. DELEG-aware resolvers negotiate the feature with
the EDNS(0) DE (Delegation Extensions) flag; the server tailors its referral and
occlusion behavior to whether that flag is set. DELEG is supported in both
signed and unsigned zones, and in referrals to signed or unsigned child zones.

For signed zones, DELEG works with both the online signing modes and pre-signed
zones. Most third-party tools that generate pre-signed zones do not understand
that DELEG is a delegation type that must be signed at the parent's delegation
point (they treat it as non-authoritative glue and do not sign it, or
mis-generate the delegation-point NSEC/NSEC3 bitmaps). With online signing, this
program recognizes the DELEG record, places it in the referral for the
corresponding delegation, and generates the signature dynamically.

For offline signing, the bundled `signzone` tool (see **Offline Signing**
above) is DELEG-aware: it signs the DELEG RRset at the cut and sets the DELEG
bit in the delegation-point NSEC/NSEC3 bitmap, so the program can serve
pre-signed zones with DELEG. See the offline-signer section of
**[Design.md](Design.md)** (§8).

For the full details of the implementation — type codes and EDNS signaling, the
DE=1 and DE=0 referral/occlusion behavior, the DNSSEC proofs used, the relevant
functions in the code, and specific tweaks needed to support Compact Denial of
Existence — see **[DELEG.md](DELEG.md)**.

### Pre-requisites

* Python 3.9 or later
* Python Cryptography module, version 43.0.0 or later (50.0.0 or later, with
  ML-DSA support, for algorithms 18, 238 and 239)
* The dnspython module, version 2.7.0 or later
* sortedcontainers
* PyYAML module
* siphash module (for DNS cookie support)
* cachetools, version 5.4.0 or later (for the online signature cache)

`pip3 install` (below) pulls these in automatically.

### Installation

To install from a local copy of this repository:

```
pip3 install .
```

To install from the git repo directly:

```
pip3 install git+https://github.com/shuque/adns_server.git
```

To install a specific released version, append the tag, e.g.
`...adns_server.git@v0.19.0`.

For development, install in editable mode from a local checkout so that the
console scripts (`adns-server`, `signzone`, `adnskeygen`, `deleg-rdata`) point
back at your working tree and pick up edits without reinstalling:

```
pip3 install -e .
```

Without any install, the entry points can also be run directly from the repo
as modules: `python3 -m adns`, `python3 -m adns.signer`, `python3 -m
adns.keygen`, `python3 -m adns.deleg_rdata`.

### Usage

```
$ adns-server -h
usage: adns-server [-h] [--version] [-c FILE] [-w DIR] [-d] [-p N] [-s ADDR]
                   [-u USER] [-g GROUP] [-4 | -6] [-f] [-t] [-e N]

adns-server version X.Y.Z - An authoritative DNS server

options:
  -h, --help   show this help message and exit
  --version    show program's version number and exit
  -c FILE      Configuration file (default: adnsconfig.yaml)
  -w DIR       Working directory (overrides config workdir)
  -d           Turn on debugging
  -p N         Listen on port N (default: 53)
  -s ADDR      Bind to server address (default: wildcard)
  -u USER      Drop privileges to UID of specified user (if started as root)
  -g GROUP     Drop privileges to GID of specified group (if started as root)
  -4           Use IPv4 only
  -6           Use IPv6 only
  -f           Remain attached to foreground
  -t, --check  Check the config and zone files load, then exit (0 = ok)
  -e N         Max EDNS bufsize in octets for responses we send out (-e 0
               disables EDNS support)

Note: a configuration file that minimally specifies the zones to load must be present.
```

### Configuration file

An example configuration file looks like the following. At a minimum
it needs to specify the "zones:" section, defining the zone names and
zone files for each zone that the server will serve.

The configuration file supports additional options beyond what can
be specified via command line switches. Such as contents of the NSID
option, DNSSEC parameters, etc.

```
config:
  port: 5309
  user: "named"
  group: "named"
  edns: 1432
  minimal_any: false
  nsid: "dnstest.example.com"
zones:
  - name: "example.com"
    file: "zonefile.example"
  - name: "signedzone.com"
    dnssec: true
    file: "zonefile.signedzone"
  - name: "onlinesigning.com"
    dnssec: true
    file: "zonefile.onlinesigning"
    dynamic_signing: true
    private_key: "/path/to/privatekey.pem"    # or a .private file (238/239)
```

### Checking a configuration

`adns-server -t` (`--check`) loads the config file and every zone, with the
same code the server uses, then exits without binding sockets, daemonizing or
touching a running server. It reports each zone's result and every error found
(not just the first), and exits 0 if everything loaded and 1 otherwise:

```
$ adns-server -t -c /usr/local/etc/adns/adnsconfig.yaml
Reading config from: /usr/local/etc/adns/adnsconfig.yaml
checking as user named, group named
ok     example.com.  serial 2027010101  online, alg 13, tag 34063
ok     example.net.  serial 2027010101  pre-signed
ERROR  example.org.  private key /usr/local/etc/adns/zones/example.org.pem: [Errno 13] Permission denied
warning: zone example.com.: unrecognized option 'compact_denail'
1 of 3 zones failed
```

Each zone is shown as `online, alg N, tag T` (online signing), `pre-signed`,
or `unsigned`. An unrecognized key in a zone entry is only a warning.

Run as root, `-t` checks as the configured `user`/`group` (or `-u`/`-g`), the
identity a reload runs as. Run as another user, it checks as that user and
says so. Startup loads the config, zones and keys as root, before dropping
privileges, so a key the server user can't read loads at startup and fails
only on the first reload. Run `-t` as root before reloading, especially after
adding keys.

A relative `workdir` is made absolute at startup. dnspython resolves a zone
file's `$INCLUDE` paths against the process's current directory, and a
daemonized server changes to its `workdir`, whereas startup and `-t` load from
the directory they were started in. Use absolute `$INCLUDE` paths (or run `-t`
from the `workdir`) so that `-t`, startup and a reload all see the same files.

### Reloading

SIGHUP re-reads the config file and all zones. The reload is all-or-nothing:
the new configuration replaces the old one only if the whole config and every
zone loaded. Otherwise each error is logged, followed by `control: reload
failed; still serving the previous configuration`, and the server keeps
serving the old data. Startup, by contrast, still exits with status 1 after
printing every error.

On a successful reload, zones removed from the config stop being served, the
online signature cache is cleared, and the zone count is logged. Settings that
only take effect at startup (`port`, `server` address, address family, `user`,
`group`, `pidfile`, `workdir`, `max_workers`, `daemon`) keep their startup
values; a new value applies after a restart. Options given on the command line
(e.g. `-e`) keep overriding the config file after a reload. A SIGHUP that
arrives while a reload is running is logged and ignored. Use a config file path
that stays valid after startup: `-c` is made absolute at startup, and zone and
key paths resolve against `workdir`, as at startup.

### Running under systemd

A sample systemd unit, `contrib/systemd/adns-server.service`, runs the server
as an unprivileged user with only the capability to bind port 53, supports
`systemctl start`/`stop`/`restart`/`reload`, and restarts it on failure. It
runs `adns-server -t` before starting and before each reload. See
[contrib/systemd/README.md](contrib/systemd/README.md) for installation.

### Key Generation for DNSSEC Signing

This package also includes a small console script, `adnskeygen` (`adns/keygen.py`,
also runnable as `python3 -m adns.keygen`), to help generate DNSSEC keys, used
for both online signing configurations and offline signing with the `signzone`
tool.

```
$ adnskeygen -h
usage: adnskeygen [-h] [-a N] [-b N] [-f N] [-K DIR] [--prepublish] zone

positional arguments:
  zone                  DNS zone name

options:
  -h, --help            show this help message and exit
  -a N                  DNSSEC algorithm number: 8 (RSASHA256), 13
                        (ECDSAP256SHA256), 14 (ECDSAP384SHA384), 15 (ED25519),
                        16 (ED448), 18 (MLDSA44), 238
                        (MLDSA44-ECDSAP384SHA384), 239 (MLDSA44-ED448)
                        (default: 13)
  -b N, --bits N        RSA key size in bits for algorithm 8; ignored for all
                        other algorithms (default: 1280, minimum: 1280)
  -f N                  Value of DNSKEY flags field (default: 257)
  -K DIR, --keydir DIR  write keytag-named private key (.pem; .private for
                        238/239), .dnskey and .ds files into this existing
                        directory (the private key is then not printed)
  --prepublish          write the private key as .prepublish.pem
                        (.prepublish.private for 238/239) so the DNSKEY can be
                        pre-published while signzone ignores it until it is
                        renamed (requires -K)
```

An example usage to generate an ECDSA NIST P256 (algorithm 13)
key for example.com follows.

```
$ adnskeygen example.com
### Private Key file contents:
-----BEGIN PRIVATE KEY-----
XXXXXXX+++++++++++++++++++++REDACTEDKEY+++++++++++++++++XXXXXXXX
XXXXXXX+++++++++++++++++++++REDACTEDKEY+++++++++++++++++XXXXXXXX
XXXXXXX+++++++++++++++++++++REDACTEDKEY+++++++++XXXXXXXX
-----END PRIVATE KEY-----

### DNSKEY RDATA:
257 3 13 oBQvOkuVPdp7Wes6EcWra7UlyI3u9EeM nRd79CSmq4ggIobc7oVPxTq3NhespdTC hZ4gArRqrftxjsUxjP0dOQ==
### DNSKEY keytag: 56959

### DNSKEY RRset:
example.com. 7200 IN DNSKEY 257 3 13 oBQvOkuVPdp7Wes6EcWra7UlyI3u9EeM nRd79CSmq4ggIobc7oVPxTq3NhespdTC hZ4gArRqrftxjsUxjP0dOQ==

### DS record
56959 13 2 ac2c59edcb0d9021d6898e2824cd63fd67c3d8c0b6da69943121b5b5263bdbad
```

`adnskeygen` generates keys for algorithms 8 (RSASHA256), 13 (ECDSAP256SHA256),
and 15 (ED25519) — the set marked RECOMMENDED for signing in the IANA DNSSEC
Algorithm Numbers registry — plus 14 (ECDSAP384SHA384) and 16 (ED448), for
which signing is MAY in that registry; 18 (ML-DSA-44), the post-quantum
algorithm of FIPS 204, tracking draft-westerbaan-dnssec-mldsa (see Design.md
§11); and 238 (MLDSA44-ECDSAP384SHA384) and 239 (MLDSA44-ED448), the composite
ML-DSA-44 + classical algorithms of draft-huque-dnsop-composite-mldsa-01 (see
Design.md §12). A composite signature is the concatenation of an ML-DSA-44 and
a classical signature over the same data, and is valid only if both are. 238
and 239 are squatted experimental code points that the draft uses until IANA
assigns numbers; don't use them in production. For algorithm 8, `-b/--bits`
sets the RSA modulus (default and minimum 1280 bits; a small default keeps
NSEC3 negative responses under the common path-MTU). Algorithms 18, 238 and 239
require a `cryptography` build with ML-DSA support (50.0.0 or later). The
server itself imposes no algorithm allowlist for serving or online signing: it
serves zones pre-signed with any algorithm supported by dnspython/`cryptography`
(e.g. RSA zones signed by BIND's `dnssec-signzone`) and can online-sign with any
algorithm `adnskeygen` produces (8, 13, 14, 15, 16, 18, 238, 239).

Without `-K`, the private key is printed to standard output, as in the example
above, and goes nowhere else. With `-K DIR`, it is written only to
`DIR/<zone>+<alg>+<keytag>.pem` (or `.prepublish.pem`) — for algorithms 238 and
239, `DIR/<zone>+<alg>+<keytag>.private` (or `.prepublish.private`) — and is
not printed. That file is created owner-only (mode 0600) before any key
material is written, with `O_EXCL`, so an existing file or symlink at the path
is refused rather than written through. `DIR` must already exist:
`adnskeygen` never creates it, so a mistyped path is an error (reported before
any key is generated) rather than a new directory holding the key. Create it
with the permissions your deployment needs, e.g. 0700, or 0750 with the
server's group if the server re-reads keys after dropping privileges (a SIGHUP
reload does; `adns-server -t` run as root confirms it can). Existing files are
never overwritten: if the `.dnskey` or `.ds` file, or a private key under any of the four suffixes (`.pem`,
`.prepublish.pem`, `.private`, `.prepublish.private`, whatever the key's
algorithm), already exists for the key's basename (e.g. a keytag collision with
an existing key), `adnskeygen` exits with an error and writes nothing.

#### Composite private key files (`.private`)

Algorithms 238 and 239 have no PKCS#8 encoding (there is no OID for them, and
`cryptography` has no composite key type), so their private keys are stored in
the text format described in draft-huque-dnsop-composite-mldsa-01 §6.5: the
v1.3 private-key file format used by several DNSSEC implementations (and in the
examples of draft-westerbaan-dnssec-mldsa), with both component keys in one
`PrivateKey` field. Only 238 and 239 use it; every other algorithm, including
18, keeps PKCS#8 PEM. A 238 key file looks like this:

```
Private-key-format: v1.3
Algorithm: 238 (MLDSA44-ECDSAP384SHA384)
PrivateKey: <base64 of the 80-octet private key>
```

* `Private-key-format:` must be `v1.3`.
* `Algorithm:` the algorithm number, then its mnemonic in parentheses
  (`239 (MLDSA44-ED448)` for 239). Only the leading number is read, and it must
  be 238 or 239; the mnemonic is informational.
* `PrivateKey:` the base64 encoding, on one line, of the 32-octet ML-DSA-44
  seed followed by the classical private key: the 48-octet big-endian P-384
  private scalar for 238 (80 octets in all), or the 57-octet Ed448 private key
  for 239 (89 octets in all).

`adnskeygen` writes exactly these three lines, each ending in a newline. When
reading, each line is stripped of surrounding whitespace and blank lines are
skipped, so CRLF line endings are accepted; a wrong format version, a
non-composite algorithm, a missing field, invalid base64, or a decoded key of
the wrong length is an error. The server (`private_key:`) and `signzone` both
detect the format by content, not by suffix: a file that begins with
`Private-key-format:` is read as a composite key, and anything else as PEM.
Wherever a composite key is paired with a DNSKEY (`signzone` key discovery, and
the zone's signing DNSKEY for online signing), its algorithm and public key
must match that DNSKEY, so a wrong key file is an error rather than a zone of
bad signatures.

The file holds the unencrypted private key, and gets the same 0600, `O_EXCL`
and no-overwrite treatment as a PEM key (above).

## Generating DELEG / DELEGPARAM Records

The package includes a console script, `deleg-rdata` (`adns/deleg_rdata.py`,
also runnable as `python3 -m adns.deleg_rdata`), that generates a DELEG or
DELEGPARAM resource record in RFC 3597 generic (`\#`) presentation format from
a set of DelegInfo `key=value` pairs. The RDATA is the DelegInfos list of
draft-ietf-deleg Section 3, which reuses the SVCB SvcParams wire encoding
(RFC 9460). The reusable codec lives in the `adns.deleg` library module.

```
$ deleg-rdata child.example. server-ipv4=192.0.2.1 server-ipv6=2001:db8::1
child.example. IN TYPE61440 \# 28 00010004c00002010002001020010db8000000000000000000000001

$ deleg-rdata --type DELEGPARAM -v cfg.example. \
              server-name=ns1.example.,ns2.example.
cfg.example. IN TYPE65433 \# ...
```

Use `--type DELEGPARAM` (default is `DELEG`) or a numeric type code, `--ttl` to
include a TTL, `--origin` to resolve relative names in
`server-name`/`include-delegparam` values, `--strict` to treat Section 3.4/3.5
semantic violations as errors instead of warnings, and `-v` for an octet-level
breakdown of the RDATA on stderr.

## Testing

An automated test suite lives under `tests/pytest/`. It launches a private
instance of the server on an ephemeral loopback port, tests it with real DNS
queries via dnspython, and asserts on the semantics of the responses (RCODE,
flags, sections, Extended DNS Errors). For signed zones it also cryptographically
validates the DNSSEC signatures and NSEC/NSEC3 proofs.

The suite is self-contained: it manages the server process and uses its own
purpose-built zones under `tests/pytest/test_zones/` (online signed at runtime),
so no manual setup or pre-signed data is required.

To install the test dependency (pytest) and run the suite:

```
pip3 install -e '.[test]'
pytest
```

Or run it directly without installing the extra:

```
python3 -m pytest tests/pytest -v
```

Set `ADNS_TEST_KEEP_LOG=1` to print the server log on teardown when debugging a
startup failure. See `tests/pytest/README.md` for details on the fixtures,
assertion helpers, and test zones.

### Running a subset of the tests

The suite defines pytest markers so functional areas can be run in isolation
with `-m`:

| Marker   | Selects                                                      |
| -------- | ----------------------------------------------------------- |
| `signer` | offline zone signer (`adns.signer`) tests — no running server |
| `deleg`  | DELEG delegation-extension behavior tests                   |

```
python3 -m pytest tests/pytest -m signer    # just the signer tests
python3 -m pytest tests/pytest -m deleg     # just the DELEG tests
python3 -m pytest tests/pytest -m "not deleg"
```

The `signer` set is self-contained and never launches the server, so it runs
in a fraction of the full-suite time. `pytest --markers` lists the registered
markers. You can also select by path (`tests/pytest/test_signzone*.py`) or by
node-name substring (`-k signzone`).
