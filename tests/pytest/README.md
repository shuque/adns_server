# Automated test suite for adns_server

An automated, self-contained pytest suite that launches a private instance of
`adns` (`python3 -m adns`) and drives it with real DNS queries, asserting on the
semantics of the responses (rcode, flags, sections, EDE codes) and, for signed
zones, **cryptographically validating** the DNSSEC signatures and NSEC/NSEC3
proofs.

This replaces the visual review of the `tests/dotests-*.sh` transcript scripts
with precise, deterministic assertions. It ignores the volatile parts of a
response (signatures bytes, timestamps, message IDs, RR ordering) by asserting
on structure and validity rather than diffing text.

## Running

From the repository root:

```
pip install -e '.[test]'      # installs pytest
pytest                        # runs tests/pytest/
```

Or directly:

```
python3 -m pytest tests/pytest -v
```

Set `ADNS_TEST_KEEP_LOG=1` to print the server log on teardown when debugging a
startup failure.

## Layout

- `conftest.py` — fixtures: a session-scoped server launched on an ephemeral
  loopback port (`server`), a second instance with RFC 8482 minimal ANY
  (`minimal_any_server`), alg-18 servers built at test time (`mldsa_servers`,
  `mldsa_online_server`), an online-signing server with a fresh composite
  238/239 key (`composite_online_server`, parametrized over both algorithms),
  a `query(...)` helper (DO/DE/CO flags, cookies, TCP, 0x20 case
  randomization), and a cached `dnskey(zone)` trust anchor.
- `dnsutil.py` — assertion vocabulary: rcode/flags/section inspection,
  `validate_all()` (DNSSEC signature validation), NSEC/NSEC3 coverage and
  matching, type-bitmap and EDE helpers.
- `signutil.py` — shared helpers for tests that generate a key with
  `adnskeygen`, sign a fixture zone with it (`sign_fixture_with_new_key`), and
  walk the resulting RRSIGs (`iter_rrsigs`); used by `test_signzone.py` and
  `test_composite.py`.
- `vectors/` — `composite-mldsa-vectors.json`, the composite ML-DSA test
  vectors (algorithms 238 and 239) published with
  draft-huque-dnsop-composite-mldsa, copied verbatim from the draft's
  repository (`scripts/vectors/vectors.json`, commit `830f844`); see
  `vectors/README.md` for the provenance. Update only by re-copying. It
  contains the draft's published example private keys, on purpose: they
  reproduce the published DNSKEYs, DS records, key files and signatures.
- `test_zones/` — purpose-built minimal zones, plus `test.yaml` and
  `test-minimal-any.yaml`. Server-side signatures are generated at runtime, so
  no pre-signed data is checked in.

Server behavior (live server unless noted):

- `test_basic.py` — positive answers, wildcards, ENT, NODATA/NXDOMAIN.
- `test_cname_dname.py` — CNAME, wildcard CNAME, and DNAME synthesis.
- `test_edns.py` — EDNS/DE-flag echo, unknown version, meta types, ANY.
- `test_tcp.py` — TCP framing and split-segment reassembly.
- `test_zerox20.py` — 0x20 case randomization and signature-cache regression.
- `test_nsec3.py` — NSEC3 denial-of-existence proofs.
- `test_rfc4470.py` — RFC 4470 white lies (live server and direct import).
- `test_length_limits.py` — NSEC owner/next names at the 63/255-octet limits.
- `test_negative_ttl.py` — negative-response TTL per RFC 9077.
- `test_deleg.py` — DELEG DE=1/DE=0 referral and occlusion matrix.
- `test_wildcard_deleg.py` — delext §4.4 wildcard-DELEG rejection (unit).
- `test_mldsa_serving.py` / `test_mldsa_online.py` — serving a pre-signed
  ML-DSA-44 zone, and online ML-DSA-44 signing.
- `test_composite_online.py` — online signing with a composite 238/239 CSK
  (`composite_online_server`): live RRSIGs on SOA, DNSKEY and NSEC denial
  verify with `adns.composite.composite_verify`, the signature cache is stable,
  and large UDP responses truncate.
- `test_error_handling.py` — worker exceptions give a logged SERVFAIL (direct
  import, fault injection).
- `test_daemon.py` — daemonization, pidfile, fd close, SIGTERM.
- `test_zone_module.py` — `adns.zone` imports standalone.
- `test_config_load.py` — the shared loader `adns.config.load_config`: error
  collection across zones and config, warnings, precedence, startup-only
  settings (direct import).
- `test_check.py` — `adns-server -t`: per-zone report and exit status, all
  errors reported, no port bound, startup listing every error.
- `test_reload.py` — atomic SIGHUP reload (`adns.server.reload_config`): a
  failed reload keeps the old data, removed zones stop being served, command
  line options survive, and a live server sent a real SIGHUP with a broken
  zone keeps serving.

Tools (no server):

- `test_signzone.py` — offline signer and key generator unit and round-trip
  tests (`-m signer`).
- `test_signzone_oracle.py` — BIND `dnssec-verify` and byte-determinism
  checks; skipped where BIND is absent.
- `test_deleg_rdata.py` — `deleg-rdata` / `adns.deleg` codec, including the
  deleg-11 Appendix B test vectors.
- `test_composite.py` — composite ML-DSA algorithms 238/239: the draft's test
  vectors (DNSKEY, key tag, DS and `.private` text reproduced byte for byte;
  the data to be signed and the classical signature half byte-matched; all 18
  vectors accepted or rejected by `composite_verify`), `.private` parsing and
  the content-based `load_private_key` dispatch, the key/DNSKEY consistency
  check, `adnskeygen` `.private` output and no-overwrite, `signzone` key
  discovery and signing, and server start-up with a mismatched key (the server
  must refuse to start). Not marked `signer`.

## Test zones

Served by the main test server (`test.yaml`):

- `deleg.test` — NSEC + compact denial, DELEG enabled, DNSKEY-ADT set. Carries
  the sub1..sub7 delegation matrix (NS/DS/DELEG combinations).
- `nsec3.test` — NSEC3, DELEG enabled. Has a DELEG-only cut (`degonly`).
- `unsigned.test` — unsigned, DELEG enabled.
- `whitelies.test` — NSEC, online signed, no compact denial (RFC 4470 white
  lies). Includes ENTs and names at the 63/255-octet limits.

Used by individual fixtures and tests:

- `mldsa.test` — offline-signed at test time with a freshly generated alg-18
  key, then served (`mldsa_servers`).
- `mldsa-online.test` — online-signed with a freshly generated alg-18 key
  (`mldsa_online_server`), or a fresh composite 238/239 key
  (`composite_online_server`).
- `signer-nsec.test`, `signer-nsec3.test`, `signer-2key.test`,
  `signer-mldsa.test` — offline-signer inputs (single CSK, NSEC3, KSK/ZSK
  pair, and alg 18; the alg-18 key is generated at test time).
  `signer-mldsa.test` is also signed with fresh composite 238/239 keys.

To regenerate a zone's key (if ever needed), see `adns/keygen.py` (installed as
the `adnskeygen` console script, or run as `python3 -m adns.keygen`). The
server zones' keys live under `test_zones/<zone>/privkey.pem` with the matching
DNSKEY in `dnskey.txt`.
