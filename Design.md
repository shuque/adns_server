# adns_server — Architecture and Design

This document describes the architecture of `adns_server`: the authoritative DNS
server (`adns/server.py`, entrypoint `adns/__main__.py`), the offline DNSSEC
zone signer (`adns/signer.py`), and the key generator (`adns/keygen.py`), all
built on a shared zone/DNSSEC model (`adns/zone.py`).

Companion documents:
- **DELEG.md** — serving-side DELEG semantics (type codes, DE-flag signaling,
  DE=1/DE=0 referral and occlusion behavior, the DNSSEC proofs, the
  Compact-Denial interaction). This document does not restate that material; §5
  references it.
- **README.md** — user-facing feature summary, installation, configuration, and
  usage.

---

## 1. Overview and scope

`adns_server` is a functional, authoritative DNS server written in Python.
Its main purpose is prototyping and protocol-conformance experimentation —
DELEG, Compact Denial of Existence, online signing, DNS cookies, etc. It
is not intended for production serving or very high throughput.

The package comprises three programs over one shared library, all inside the
`adns/` package (console scripts `adns-server`/`signzone`/`adnskeygen`; see
§10 for the full module layout):

| Program | Role |
|---|---|
| `adns/server.py` (+ `adns/__main__.py`) | The authoritative server: loads zones, answers queries, signs online. |
| `adns/signer.py` | Offline DNSSEC signer: strip-and-re-sign a zone to a `.signed` file. |
| `adns/keygen.py` | DNSSEC key generator: emits keytag-named private key (PEM, or `.private` for 238/239) / DNSKEY / DS files. |
| `adns/zone.py` | Shared model: the `Zone` subclass, NSEC/NSEC3 helpers, `RRtype`. |
| `adns/composite.py` | Composite ML-DSA keys (algorithms 238/239, §12): the key class, the `.private` format, signing and verification. |

**What the server does:** serves zones in master-file format; supports unsigned
zones, pre-signed zones (NSEC and NSEC3), and online (dynamic) signing with a
combined signing key. For online signing it offers three denial-of-existence
styles — Compact Denial (RFC 9824), RFC 4470 minimally-covering NSEC ("white
lies"), and traditional NSEC3 white lies.

**DELEG support:** It also supports the DELEG protocol (in-progress work in the
IETF). No special server or zone configuration is needed for this. If a served
zone contains DELEG records, the server will automatically employ DELEG protocol
compliant behavior for serving such delegations.

**Not yet supported:** Features not supported today, but which might be
implemented in the future, include Zone Transfer (AXFR/IXFR), Dynamic Update,
persistent TCP connections, Secure Transport (DoT or DoQ), etc.

**Runtime shape:** one multi-threaded process with a `select()`-driven accept
loop that dispatches each query to a short-lived worker thread, capped by a bounded
semaphore. State is held in a `ServerContext` passed explicitly down the query
path; the only process-wide singletons are the logging facility and the online
signature cache.

---

## 2. Data model

The data model is the foundation the rest of the system builds on, and it lives
in `adns/zone.py` so both the server and the offline signer share the same
notion of what a zone is. (`load_private_key`/`key_basename` live in
`adns/crypto.py`.)

### 2.1 The `Zone` subclass and its `SortedDict` backend

`Zone(dns.zone.Zone)` overrides dnspython's node map with a `SortedDict`
(`map_factory = SortedDict`) from the `sortedcontainers` package instead of the
default `dict`. This allows the server to correctly and efficiently implement
DNSSEC functions.

DNSSEC authenticated denial is fundamentally about *ordering*: NSEC proves
nonexistence by naming the canonically-adjacent owners that bracket a gap, and
NSEC3 does the same over hashed owners. A plain hash map gives O(1) lookup but
no notion of "the name just below X" or "the next name after Y." A sorted
container gives both: `SortedDict.bisect_left` / `bisect_right` / `peekitem`
locate the predecessor or successor of an arbitrary (even nonexistent) name in
O(log n), which is exactly the primitive the covering-NSEC and covering-NSEC3
searches need.

Concretely, the sorted dictionary backend powers:
- `nsec_covering(name)` — walk left from `bisect_left(name) - 1` to the nearest
  owner that actually has an NSEC RRset.
- `nsec3_covering(name)` — the same over hashed owner names (NSEC3 sorts by
  hash, so the zone's sorted order *is* the NSEC3 chain order once owners are
  hashed).
- `covering_predecessor(name, ideal)` / `covering_successor(name)` — the RFC
  4470 white-lie synthesis, which must find the real floor/ceiling around a
  synthetic name to guarantee the synthesized owner neither collides with nor
  spans a real name.

`zone_from_file()` loads the zone with dnspython — whose reader honors the
`Zone.map_factory`, so `zone.nodes` comes back as a `SortedDict` directly — then
runs the ENT pass and computes the SOA minimum TTL. (A dnspython 2.0-era
regression once remapped the node dict back to a plain `dict`, fixed well before
our 2.7.0 floor; the invariant is guarded by
`test_zone_nodes_use_map_factory` rather than a runtime re-wrap.)

Names are stored **fully qualified, non-relativized** (`relativize=False`).
Relativized names would break canonical ordering and the label surgery used
throughout NSEC synthesis.

Note that dnspython version 2.8 now supports a btree zone implementation
("dns/btreezone.py provides another zone versioned implementation built on
top of a B-tree. It maintains DNSSEC sort order, labels nodes as delegation
points or glue, and can find the “bounds” of a name."). However, it needs
Python 3.10, which exceeds our current required ceiling of Python 3.9, the
version of Python that ships on popular platforms like RHEL 9 and Amazon
Linux 2023.


### 2.2 Empty non-terminals (ENT synthesis)

An empty non-terminal is a name that owns no RRset but has descendants (e.g.
`b.example.` when only `a.b.example.` exists) that do.

`add_ent_nodes()` (called at load time by `zone_from_file()`) walks every owner
up toward the apex and inserts an explicit empty `Node` into the `SortedDict`
for each missing interior name. This makes ENTs first-class nodes so
`get_node()` distinguishes "exists but empty" (NODATA) from "does not exist"
(NXDOMAIN) with a single lookup, and so covering searches see the ENT in sorted
order. (An alternative future design could forego this pre-population in favor
of dynamically detecting ENT nodes at the cost of a few more runtime lookups
into the Zone database.)

ENTs interact with the two denial styles oppositely, and this asymmetry is a
recurring subtlety (see §5 and the signer):
- **NSEC:** ENTs get **no** NSEC record (RFC 4035 §2.3 — only names that owned
  an RRset before signing get an NSEC). The signer's NSEC pass must therefore
  positively select real-data / delegation owners and skip synthesized ENTs.
- **NSEC3:** every ENT **does** get an NSEC3 (RFC 5155 §7.1). The signer's
  NSEC3 pass hashes ENT nodes too.

### 2.3 `HashableRRset`

`dns.rrset.RRset` is not hashable, but the online signature cache needs RRsets
as dictionary keys. `HashableRRset` wraps an RRset and derives a hash/equality
key from the owner name, type, **and** a canonical order-independent
representation of the RDATA (`frozenset` of each rdata's `to_digestable()`).

Keying on RDATA — not just name+type — is essential: synthesized records
(an NSEC with a computed next-name, or a minimal NSEC3) can share an owner name
and type while carrying different RDATA across different responses. Keying on
RDATA prevents the cache from returning a signature computed over one variant
for a different one.

### 2.4 `AUTH_IN_PARENT_RRTYPES` and `RRtype`

`RRtype` is an `IntEnum` of type codes the system uses that are not (yet)
available as named constants in dnspython: `NXNAME = 128` (Compact Denial),
`DELEG = 61440`, `DELEGPARAM = 65433`. These fall into two distinct categories:

- `NXNAME` **is standardized** — it is defined by RFC 9824 (Compact Denial of
  Existence). It appears here only because the installed dnspython release does
  not yet recognize it; once dnspython catches up this entry becomes redundant.
- `DELEG` and `DELEGPARAM` are **not yet standardized**. Their code points are
  pre-standardization placeholders agreed with collaborators
  (`DELEG = 0xF000`, in the proposed delegation-TYPE range; `DELEGPARAM =
  65433`) and will change if/when IANA assigns them.

`AUTH_IN_PARENT_RRTYPES = [DS, DELEG]` is the set of types that are
authoritative *in the parent* at a delegation cut. The server uses it to
decide when a query at a cut is answered locally versus referred, and the signer
uses it to decide which RRsets at a cut get signed (DS and DELEG yes; NS and
glue no).

### 2.5 `ZoneDict`

`ZoneDict` maps zone origins to `Zone` objects and answers "which zone is
authoritative for this qname?" via `find()`, which scans a reverse-sorted zone
list so the longest (most specific) enclosing origin wins. It is a plain dict
plus a cached sorted name list.

---

## 3. Zone and configuration mechanism

### 3.1 Configuration sources and precedence

Server configuration comes from three sources, in strict precedence order:
**command line > config file > `Preferences` defaults.**

- `Preferences` is a dataclass holding every tunable with its default value. It
  is deliberately constructed with no argparse defaults for options that can
  also be set in the config file, so an unsupplied CLI option stays `None` and
  does not clobber a config-file value.
- `load_config()` reads the YAML config, applying `config:` keys onto a new
  `Preferences` and loading the `zones:` list into a new `ZoneDict` (§3.2).
- `parse_command_line()` parses the command line and records only the options
  that were actually given, in `Preferences.cli_overrides`. `load_config()`
  re-applies them over the config file on every load, including reloads, so
  the command line keeps winning.

`ServerContext` bundles the resolved `Preferences`, the loaded `ZoneDict`, the
DNS-cookie secret, and the socket dispatch table. It is passed explicitly into
the query path rather than held globally, so the request machinery has no hidden
dependencies (which also makes it directly unit-testable — see the test suite's
`ctx` modality).

The one intentional exception is logging: `log_message()` and its state are a
process-wide singleton because logging must work before any context exists
(early startup, argument parsing) and is global regardless of how many zones are
served.

### 3.2 Per-zone loading

`make_single_zone()` builds each `Zone`:
1. `zone_from_file()` parses the master file (fully-qualified, ENT-augmented,
   SOA-min-TTL computed).
2. If `dnssec: true`, `init_dnssec()` records the DNSSEC posture and captures
   the apex NSEC3PARAM (enforcing a single-NSEC3PARAM rule); the presence or
   absence of that record is the NSEC3-vs-NSEC switch, data-driven with no
   separate flag.
3. If `dynamic_signing: true`, the private key is loaded (PEM or `.private`,
   by content; §12.3) and `init_key()` records it plus the signing DNSKEY and
   its keytag, after checking a composite key against that DNSKEY (§12.5); a
   load or mismatch error fails the zone load. `compact_denial` is read.
4. `reject_wildcard_deleg()` enforces delext §4.4 (no Delegation Types at a
   wildcard owner) at load time — the same invariant the signer enforces.
5. Per-zone serving flags (`udp_truncate_all`, `require_server_cookie`) are
   recorded.

`load_config()` is the one loader for startup, SIGHUP reload and
`adns-server -t`. It never exits or prints and never touches live state: it
builds a fresh `Preferences` and `ZoneDict` and returns them with the per-zone
results, and lists of errors and warnings. Config-level problems (unreadable
file, YAML error, unknown `config:` option, no zones) are collected as errors.
Every zone is attempted, and a failure in one is recorded against that zone
(`ZoneLoadError`, raised by `make_single_zone()` and its helpers) while loading
continues, so all errors are reported at once. An unrecognized key in a zone
entry is a warning, not an error. The caller decides what to do: startup
prints the errors and exits 1; `-t` prints them (§10.2, `adns/check.py`);
reload logs them and keeps the old configuration (§3.3).

Relative zone/key paths are resolved against the working directory; a `-w` on
the command line wins over the config `workdir`, across reloads too
(`workdir_cli`). The `-c` path is made absolute at startup, since `daemon()`
changes directory. dnspython resolves `$INCLUDE` paths relative to the
process's current directory, and a daemonized server changes to its workdir
(made absolute at startup) while startup and `-t` load from the directory they
were started in: use absolute `$INCLUDE` paths (or run `-t` from the workdir)
so that `-t`, startup and a reload all see the same files.

### 3.3 Reload and Termination

SIGHUP calls `reload_config()`, which is all-or-nothing. It builds a complete
new configuration with `load_config()` (as the dropped-privilege user, like
any reload), and only if there were no errors does it replace `ctx.prefs` and
`ctx.zonedict` (plain reference assignments, so in-flight queries finish on the
old zone data) and clear the online signature cache. Zones removed from the
config therefore stop being served. On any error, each is logged with
`log_message` (so it reaches syslog in daemon mode), followed by "reload
failed; still serving the previous configuration", and nothing changes,
including the cache. An unexpected exception during a reload is caught and
treated the same way. Warnings are logged either way. A query reads `zonedict`
once but `prefs` several times, so only the zone data is guaranteed consistent
within one query across a reload.

Precedence is preserved on reload: the command-line overrides in
`cli_overrides` are re-applied over the new config. Settings that only take
effect at startup (`STARTUP_ONLY_PREFS`: port, address, address family, user,
group, pidfile, workdir, max_workers, daemon) are copied from the running
preferences; new values are ignored until restart. A SIGHUP arriving while a
reload is running is logged and ignored (a non-blocking lock guards
`reload_config()`, because the handler runs on the main thread and a blocking
acquire would deadlock).

Startup loads config, zones and keys as root before dropping privileges, so a
key unreadable by the server user loads at startup and would fail only on a
reload (now logged and survived). `adns-server -t` (`adns/check.py`) runs the
same loader without serving anything: as root it first drops privileges to the
configured user/group exactly as `drop_privs()` does, so a passing check means
a reload will succeed. It prints one line per zone and exits 0 or 1. Zone
*files* are the source of truth; the server never writes them back.

SIGTERM cleanly terminates the server, and in background mode, deletes the
pid file.

---

## 4. Query-processing pipeline

A query's life, from wire to wire:

1. **Ingress** (`handle_connection_udp` / `handle_connection_tcp`) reads the
   datagram or the length-prefixed TCP message and constructs a `DNSquery`,
   which parses the wire message, extracts qname/qtype/qclass, and logs it. TCP
   reads are governed by a whole-transaction deadline (§7).
2. **`DNSresponse.__init__`** builds the response skeleton via
   `make_response()`, canonicalizes (downcases) the qname for internal
   processing — critical so synthesized owner names and NSEC next-names stay in
   canonical case and online signatures match regardless of 0x20 case
   randomization — clears AA, and calls `prepare_response()`.
3. **`prepare_response()`** is the top-level dispatcher: it handles opcode
   (NOTIFY/UPDATE/non-QUERY early-outs), EDNS negotiation (`do_edns_init`,
   version check, cookie processing), the BADCOOKIE and header-only paths, the
   QCLASS and meta-type checks, then calls `find_answer()`. Finally it emits the
   EDNS OPT RR (`do_edns_final`) and sets AA on authoritative NOERROR/NXDOMAIN
   answers.
4. **`find_answer()`** selects the zone from the `ZoneDict` (REFUSED with an EDE
   if none), then applies pre-serving gates: force-truncate zones, and the
   require-server-cookie gate. Otherwise it calls `find_answer_in_zone()`.
5. **`find_answer_in_zone()` / `process_name()`** is the descent down the DNS
   tree from apex toward the qname, one label at a time. At each interior name
   `process_name()` checks, in order: does the node exist (else wildcard or
   NXDOMAIN); is there a DNAME (redirect); is there a delegation cut (NS and/or
   DELEG → referral or occlusion, per DE flag — see §5 and DELEG.md). When the
   search name reaches the qname, `find_rrtype()` produces the answer.
   This roughly follows the algorithm specified in RFC 1034, Section 4.3.2,
   enhanced to incorporate DNAME and DELEG processing.
6. **`find_rrtype()`** resolves the terminal outcome: ANY handling, CNAME
   chasing, the exact-type answer, or NODATA (which triggers the denial machinery
   in §5).
7. **Egress** (`to_wire`) serializes with the computed max size, truncating
   (TC=1) if the response overflows the UDP budget.

CNAME and DNAME chains are followed within `find_answer` with loop detection
(owner lists → SERVFAIL on a loop). The descent returns a boolean "finished"
signal so the caller knows whether to append the next label or stop.

---

## 5. DNSSEC

This section covers the server's online (dynamic) DNSSEC: on-demand signing, the
denial-of-existence matrix, and DELEG signing. The offline signer and key
generator are described separately in §8 and §9. The serving-side DELEG
*semantics* (DE=1/DE=0 referral and occlusion, the Compact-Denial interaction)
live in **DELEG.md**.

### 5.1 Online signing and the signature cache

When a zone has `dynamic_signing: true`, RRsets are signed on demand as
responses are built. `sign_rrset(zone, h_rrset)`, defined in `adns/crypto.py`,
wraps `dns.dnssec.sign` (or, for algorithms 18, 238 and 239, which dnspython
cannot sign, the hand-built RRSIG path of §11.3) with inception/expiration
derived from the current time (`RRSIG_INCEPTION_OFFSET`, `RRSIG_LIFETIME`) and
returns an RRSIG RRset.

It is wrapped in a `cachetools.TTLCache` (keyed by zone + `HashableRRset`, §2.3)
because the same RRset is frequently re-signed across queries, and public-key
signing is the server's dominant cost. The cache TTL is set below the signature
lifetime so cached signatures never approach expiry. A successful SIGHUP
reload clears the cache (a failed one leaves it alone).

`add_rrset()` is the choke point through which every RRset reaches a response
section: it dedups, then — for DO queries — either signs online, fetches a
precomputed RRSIG from a pre-signed zone, or does nothing (unsigned). It also
handles the RFC 2308 / RFC 4034 §3 TTL subtlety for SOA-in-negative-responses
(lower the wire TTL to the SOA minimum without disturbing the RRSIG Original
TTL).

### 5.2 The denial-of-existence matrix

Denial of existence is the most intricate part of the response machinery, because
the server supports several styles and each has an NSEC and an NSEC3 form, times
NXDOMAIN vs NODATA, times online vs pre-signed. The dispatch is centralized in
`nxdomain()` and `nodata()`, which branch on `online_signing()`, `nsec3param`,
and `compact_denial`:

| Style | NXDOMAIN | NODATA |
|---|---|---|
| Online NSEC, white lies (RFC 4470) | `nxdomain_nsec_online` — covering NSEC around the next-closer + wildcard | `nodata_nsec_online` — matching NSEC |
| Online NSEC, Compact Denial | `nxdomain_nsec_online_compact` — NXNAME black lie | `nodata_nsec_online` |
| Online NSEC3, white lies | `nxdomain_nsec3_online` — closest-encloser proof | `nodata_nsec3_online` |
| Online NSEC3, Compact Denial | `nxdomain_nsec3_online_compact` — NXNAME black lie | `nodata_nsec3_online_compact` |
| Pre-signed NSEC | `nxdomain_nsec` | `nodata_nsec` |
| Pre-signed NSEC3 | `nxdomain_nsec3` | `nodata_nsec3` |

The two **online white-lie** constructions — `nxdomain_nsec_online` (RFC 4470)
and `nxdomain_nsec3_online` — are the subtlest code in this area. Both
synthesize *minimal* covering records on the fly whose intervals must
reconstruct the correct closest encloser / next-closer for a strict validator,
without colliding with or spanning a real name. The NSEC form synthesizes two
NSECs (one covering the queried name, one covering the relevant wildcard) with
owner/next names built around the *next-closer* name rather than the full qname;
the `successor_name` / `covering_predecessor` / `covering_successor` helpers
(`adns/zone.py`) implement the interval endpoints and collision-avoidance
rules, described in §5.3. The NSEC3 form is arguably more involved: it assembles the full
closest-encloser proof from three minimal NSEC3 records — closest-encloser
match, next-closer cover, and wildcard cover — each over hashed owner names.

**Compact Denial** (RFC 9824) replaces a conventional NXDOMAIN response with a
NODATA response that contains a single NXNAME-bearing "black lie" NSEC/NSEC3 at
the queried name, and sets NXDOMAIN in the RCODE only when the client signaled
Compact-Answers-OK.
Its NSEC next names follow RFC 9824 exactly, as corrected by the erratum for
63-octet labels and 254/255-octet names: `immediate_successor()` implements
§3.1 (`\000.qname`, falling back to the §3.4 procedure at 254/255 octets) and
`successor_name()` implements §3.4 (the subtree successor used in
unsigned-referral NSECs). Their docstrings spell out the steps. White-lie and
Compact Denial zones share these for NODATA and referral NSECs.
The DELEG-occlusion path deliberately does **not** downgrade to a black lie even
in Compact-Denial zones — see DELEG.md for that rationale (keeping the DELEG bit
visible for downgrade detection).

### 5.3 Online NSEC white lies (RFC 4470)

This is the default denial style for an online-signed NSEC zone (no
`compact_denial`, no NSEC3PARAM). RFC 4470 §3 leaves the functions that
produce the covering NSEC's owner and next name (its "epsilon functions") to
the implementation. They "need not be perfect or consistent", but the NSEC
must not cover any existing name, and should cover as few names as possible.
adns_server doesn't use the exact predecessor (RFC 4471), because that is a
maximum-length name, built from labels of 0xFF octets, that is costly to
compute and send. It uses shorter *approximate* owners instead. They give a
slightly wider span than the minimum, but one that still denies only
nonexistent names. This section describes how the endpoints are built and how
the corner cases behave.

Notation: `x{n}` is a label of *n* `x` octets; `\ddd` is an octet in decimal;
names are relative to the zone apex `@`.

#### 5.3.1 What an NXDOMAIN response contains

`nxdomain_nsec_online(zobj, sname)` adds two NSECs, each built by
`covering_nsec()`:

1. **The next-closer cover:** `covering_predecessor(sname)` →
   `covering_successor(sname)`, where `sname` is the *next-closer name* (the
   closest encloser plus one label toward the qname), not the qname itself.
2. **The wildcard cover:** the same construction around `*.<closest encloser>`.

Both use TTL `soa_min_ttl` (RFC 9077). The type bitmap is RRSIG and NSEC,
unless the owner is an existing name (§5.3.4), in which case it lists that
name's real types too. If the two NSECs come out identical, `add_rrset()`
drops the duplicate.

**Why the next-closer name and not the qname.** RFC 4035 doesn't define how a
validator finds the closest encloser from NSEC records. Unbound
(`nsec_closest_encloser()` in `val_nsec.c`) takes the longest suffix the qname
shares with the NSEC's owner or next name, and then requires a wildcard denial
at `*.` that name. Both endpoints are therefore built as *siblings* of `sname`
(same parent, same label count), so the longest shared suffix is exactly the
closest encloser. Building them around a deeper qname would leak extra shared
labels; the validator would then derive too deep a closest encloser and look
for a wildcard NSEC that was never sent, giving SERVFAIL ("Missing NSEC
record"). The span around `sname` still covers the whole qname, since every
descendant of `sname` sorts between `sname`'s predecessor and successor.

NODATA answers (`nodata_nsec_online`) and referrals (`add_nsec_online`) don't
use white lies. They use the same matching NSEC as Compact Denial zones (§5.2).

#### 5.3.2 The next name: `covering_successor`

`covering_successor(name)` returns `successor_name(name, origin)`, the
*subtree successor*: the first name in canonical order after `name` and all of
its descendants. This is the RFC 9824 §3.4 procedure as corrected by the
erratum. After lowercasing:

1. If the first label is under 63 octets and the name is under 255, append a
   0x00 octet to the first label: `nonexist` → `nonexist\000`.
2. Otherwise increment the last octet of the first label that is below 0xFF,
   dropping any octets after it (0x40 `@` becomes 0x5B `[`, skipping the
   uppercase letters): `y{63}` → `y{62}z`.
3. Otherwise (the label is all 0xFF) remove the label. Return the apex if that
   is what remains; otherwise repeat on the parent:
   `\255{63}.foo` → `foo\000`.

Steps 1 and 2 keep the label count, so the next name stays a sibling. The
true immediate successor, `\000.name`, would not: it makes `name` an apparent
ancestor of the next name, so Unbound derives `name` itself as the closest
encloser. Step 3 does change the label count, but the owner (§5.3.3) is still
a sibling of `name` and shares the right suffix, and Unbound uses whichever
endpoint shares more.

Because `name` doesn't exist, it has no descendants, so the span between it
and its subtree successor is empty of real names. The next name is
**never checked for existence**. An NSEC denies only the names strictly
between its owner and next name, so the next name may exist (for example, a
real `foo\000` when the query is for `foo`). Replacing an existing successor
with a later name would deny that name. (RFC 4470 asks for a next name
"before any existing name". An existing next name is equally safe: the next
name of a conventional NSEC is always an existing name.)

#### 5.3.3 The owner: `predecessor_name`

`predecessor_name(name, ideal)` changes only the first label, after
lowercasing:

- **Decrement** its last octet. 0x5B `[` decrements to 0x40 `@`, skipping
  the uppercase letters (RFC 4471 §4.2). A last octet of 0x00 is dropped
  instead, and if that empties the label, the label is removed (the
  predecessor of `\000.foo` is `foo`).
- **Pad**, if there is room in both the label (63 octets) and the name
  (255 octets):
  - *Good enough* (the default): append one `~` (0x7E): `nonexist` →
    `nonexiss~`. `~` sorts above every octet in ordinary labels (letters,
    digits, `-`, `_`, `*`), so the span excludes every ordinary name that
    begins with `nonexiss`, and the owner prints cleanly.
  - *Ideal* (the `nsec_ideal_predecessor` preference): pad with 0xFF octets
    up to the label and name limits: `nonexiss\255{55}`. The span is
    tighter, but the names are long and ugly.
  - *No room* (a 63-octet label or a 255-octet name): just the decrement:
    `y{63}` → `y{62}x`.

These are approximations. The exact predecessor of `nonexist` is
`nonexiss\255{55}` followed by further leading labels of 0xFF octets up to
255 octets. The span from the approximate owner is wider: it covers names like
`nonexiss\127` and the descendants of the owner. Any real name among those is
handled by the floor check below, so the wider span never denies a real name.

#### 5.3.4 Collision avoidance: `covering_predecessor`

`covering_predecessor(name)` compares the predecessor with the *floor*: the
greatest existing name (including empty non-terminals and glue) strictly below
`name`. Every name strictly between the floor and `name` is nonexistent, so
any owner in [floor, name) is safe:

| Condition | Owner returned |
|---|---|
| predecessor > floor (the usual case) | the predecessor |
| otherwise, floor < `successor_name(floor)` < `name` | `successor_name(floor)` (the "snap") |
| otherwise | the floor itself, with its real type bitmap |

The snap can't land on a real name: the floor's descendants all lie between
the floor and its successor, and any that existed below `name` would be the
floor. The last row covers the cases where no synthetic name fits between the
floor and `name`. That happens when `name` is a descendant of the floor
(`\000.@`, `\000.foo`) or is the floor's subtree successor (`foo\000`, with
`foo` existing). The owner then exists, and RFC 4470 §3 requires that name's
real NSEC, so `covering_nsec()` lists its real types (an NSEC from `foo`
listing only RRSIG and NSEC would deny `foo`'s A record).

**Disclosure.** The snap and the floor-as-owner cases reveal the floor's name.
With the `~` sentinel this only happens when:
- a real name has a `~`-or-higher octet at the relevant position (a query for
  `fop` reveals a real `foo\127`); or
- the query is built to sit just after a real name (it ends in a 0x00 octet,
  or its first label is `\000`), which reveals only a name the querier already
  guessed.

So ordinary zones stay unwalkable.

#### 5.3.5 Examples

From the `whitelies.test` test zone (`foo`, `www`, `*.wild`, ENTs `ent` and
`deep.ent`, the 63-octet delegation `x{63}`, and the 255-octet name
`e{41}.b{63}.c{63}.d{63}.long`), plus `foo\127` for the snap row:

| Query (nonexistent) | Next-closer NSEC (owner → next) | Note |
|---|---|---|
| `nonexist` | `nonexiss~` → `nonexist\000` | Usual case. Wildcard NSEC: `)~` → `*\000`. |
| `nonexist` (ideal) | `nonexiss\255{55}` → `nonexist\000` | Padded to 63 octets. |
| `a.b.c` | `b~` → `c\000` | Built around the next-closer name `c`, not the qname. |
| `foo[` | `foo@~` → `foo[\000` | `[` decrements to `@`, not `Z`. |
| `y{63}` | `y{62}x` → `y{62}z` | No room for `~` or `\000`; step 2. |
| `a{41}.b{63}.c{63}.d{63}.long` (255 octets) | `a{40}\096` → `a{40}b` | No room at the name limit (0x60 is `` ` ``). |
| `\255{63}.foo` | `\255{62}\254.foo` → `foo\000` | Step 3. |
| `fop` (with `foo\127` existing) | `foo\127\000` → `fop\000` | Snap: `foo~` would span `foo\127`. |
| `fop` (ideal) | `foo\255{60}` → `fop\000` | No snap: `foo\255{60}` > `foo\127`. |
| `\000` | `@` → `\000\000` | Floor (the apex) as owner, real bitmap. |
| `\000.foo` | `foo` → `\000\000.foo` | Floor as owner. |
| `foo\000` | `foo` → `foo\000\000` | Floor as owner. |

### 5.4 DELEG signing (online)

For online-signed zones the DELEG record at a cut is recognized, placed in the
referral, and signed dynamically like any authoritative RRset, because
`AUTH_IN_PARENT_RRTYPES` classifies it as authoritative-in-parent (§2.4). The
delegation-point NSEC/NSEC3 bitmap includes the DELEG bit because it is built
from the node's actual present types. `add_nsec_online()`'s special
covering-next-name form (`owner` → `owner\000`, the RFC 9824 §3.4 subtree
successor; see §5.2) is triggered by NS **or** DELEG
at the cut, so a DELEG-only cut gets the same covering NSEC a classic NS
delegation would.

### 5.5 Supported signature algorithms

The **key-generation tool (`adnskeygen`, §9) generates algorithms 8
(RSASHA256), 13 (ECDSAP256SHA256), 14 (ECDSAP384SHA384), 15 (ED25519), 16
(ED448), 18 (ML-DSA-44), 238 (MLDSA44-ECDSAP384SHA384), and 239
(MLDSA44-ED448)**: the three marked RECOMMENDED for signing in the IANA DNSSEC
Algorithm Numbers registry, plus ECDSA P-384 and Ed448 (MAY in that registry),
the pre-standard post-quantum algorithm 18 (see §11), and the two composite
ML-DSA-44 + classical algorithms of draft-huque-dnsop-composite-mldsa, on
squatted experimental code points (see §12).
ECDSA/EdDSA remain the natural choice for online signing (cheap public-key
operations); RSASHA256 is supported primarily for precomputed offline
signatures and interoperability with the large installed base of RSA-signed
zones. For algorithm 8 the RSA modulus is set by `adnskeygen -b/--bits`
(default and floor 1280 bits — deliberately small so NSEC3 negative responses
stay under the common Internet path-MTU and avoid fragmentation/TCP retry).

**Serving and online signing impose no algorithm allowlist.** The serving path
emits DNSKEY/RRSIG/NSEC(3) rdata opaquely, and online signing delegates hash
selection to `dns.dnssec.sign()` via the DNSKEY's algorithm (algorithms 18, 238
and 239, which it cannot sign, take the hand-built path of §11.3). So any
signature algorithm whose keys or precomputed signatures are present and
supported by the underlying dnspython and `cryptography` packages will be served
(and, if a matching private key is configured, online-signed) correctly —
independent of `adnskeygen`'s narrower generation set.

---

## 6. Network and runtime

### 6.1 Sockets and the event loop

`setup_sockets()` opens UDP and TCP listeners for the configured address
family/families and returns a dispatch dict keyed by `fileno` →
`(sock, handler, is_tcp)`. Keying on fileno lets `select()` consume the dict's
keys as its read list and lets the loop look up a ready descriptor directly.

`run_event_loop()` is a classic `select()` accept loop: wait for readable
descriptors, and for each, acquire a worker slot and dispatch. It is
single-threaded at the accept layer; concurrency comes from handing each query
to a worker thread.

### 6.2 Worker threads

Each accepted query runs in its own thread (`spawn_worker`), created as a
**daemon thread** so a worker still blocked at shutdown (e.g. a TCP thread in
`recv()` on a stalled client) does not delay interpreter exit — non-daemon
threads would be joined by `threading._shutdown()`, making SIGTERM hang and
defeating the atexit pidfile cleanup. The worker wrapper releases its semaphore
slot in a `finally` so the slot returns however the handler exits.

### 6.3 Daemonization, privileges, signals

- `daemon()` does the double-fork/setsid dance, writes the pidfile (registering
  an atexit remover), closes inherited descriptors via a bounded helper
  (`close_range` where available), and reopens 0/1/2 to `/dev/null`.
- `drop_privs()` drops to a configured uid/gid when started as root.
- Signal handlers: SIGTERM exits cleanly (letting atexit run); SIGHUP calls
  `reload_config()` (§3.3), which swaps in a fully loaded new configuration and
  clears the signature cache, or logs the errors and changes nothing.
  `handle_sighup` closes over the context to pass to `reload_config()`, since
  `signal.signal` handlers take a fixed `(signum, frame)` signature.

---

## 7. Resource limiting and hardening

These mechanisms bound local resource consumption under load. They are not, and
are not intended to be, defenses against spoofed-source or amplification
attacks — that is out of scope for a prototype (`run_event_loop`'s docstring
states this explicitly).

- **Concurrency cap.** A `BoundedSemaphore(max_workers)` (default 256) caps
  concurrent worker threads. When the cap is hit the loop *sheds* the event
  rather than blocking the accept loop: for UDP it reads and drops the datagram;
  for TCP it accepts and immediately closes. Both consume the readable event so
  `select()` does not re-fire on the same fd and spin.
- **Slow-client protection.** TCP reads use a whole-transaction deadline
  (`tcp_timeout`, default 5s, RFC 7766 §8): the socket timeout is reset to the
  remaining budget before each `recv()`, so a client that dribbles bytes cannot
  reset the clock and hold a worker indefinitely. On timeout the connection is
  dropped (no SERVFAIL to a peer that is not reading).
- **DNS cookies** (RFC 7873, SipHash-2-4). The server computes a server cookie
  over the client cookie, client IP, and a timestamp under a per-process secret,
  with drift and recalculation windows. Zones may set `require_server_cookie` to
  gate answers on a verified cookie (BADCOOKIE otherwise), mitigating
  off-path spoofing and amplification for cookie-capable clients. There is no
  capability yet however to require cookies selectively (e.g. under conditions
  of duress).
- **Rate-limited logging.** `RateLimitedLog` emits at most one message per
  interval with a suppressed-since count, so events that recur at
  attacker-controlled rates (request shedding under the worker cap) cannot turn
  the log itself into an amplification/DoS vector.
- **Response size / truncation.** `max_size()` computes the UDP budget from the
  EDNS payload negotiation; `truncate()` sets TC and empties sections when a
  response overflows. Zones may force truncation (`udp_truncate_all`) to test
  TCP fallback.

---

## 8. The offline signer (`adns/signer.py`)

The offline signer produces a conventional pre-signed zone (`.signed`) that the
server — or any RFC 4035/5155 authoritative server — can serve. It exists so
DELEG zones can be served pre-signed, which current third-party signers mostly
can't do (they treat DELEG as non-authoritative glue and neither sign it nor set
its bitmap bit). It shares the entire zone/DNSSEC model with the server via
`adns/zone.py` (plus `adns/crypto.py` for key loading and `adns/constants.py`
for `AUTH_IN_PARENT_RRTYPES`), so its output matches the server's serving
semantics by construction. It ships as the `signzone` console script
(`adns.signer:main`), and is also runnable as `python3 -m adns.signer`.

**CLI and I/O contract.** `signzone [options] <zonename> <zonefile>`; zone
name is explicit (no `$ORIGIN` guessing). Output is `<zonefile>.signed` by
default (`-o -` for stdout), written to a temp file and atomically renamed on
success so a failed run leaves no partial output and never overwrites the input.

| Flag | Meaning | Default |
|---|---|---|
| `-K, --keydir DIR` | directory of keytag-named private keys (`.pem`, or `.private` for 238/239) | `.` |
| `-o, --output FILE` | output file (`-` = stdout) | `<zonefile>.signed` |
| `-e, --expiration T` | RRSIG expiration | `+30d` |
| `-i, --inception T` | RRSIG inception | `-1h` |
| `-j, --jitter N` | ± window applied per-RRSIG to expiration | `6h` |
| `--bump` | increment SOA serial (in-memory only) | off |
| `-v, --verbose` | per-RRset signing trace | off |

Time syntax accepts bare seconds, `s/m/h/d/w/y` suffixes, signed relative forms
(`+30d`, `-1h`), and a 14-digit absolute `YYYYMMDDHHMMSS` (BIND-compatible).

**Key discovery.** DNSKEYs come from the zonefile. For each, the signer computes
the keytag and looks for `<keydir>/<zone>+<alg>+<keytag>.pem` and
`<keydir>/<zone>+<alg>+<keytag>.private` by **exact** filename (not a glob), so
differently-suffixed files (e.g. `.prepublish.pem`, `.prepublish.private`) are
deliberately ignored. Whichever one exists is loaded with
`crypto.load_private_key()`, which picks PEM or the composite `.private` format
by content (§12.3). If both exist for one DNSKEY, the run fails with an error
naming both files: ambiguous key material is never resolved silently. Each
loaded key is checked against its DNSKEY (`crypto.check_key_matches_dnskey()`,
§12.5), so a composite key of the wrong algorithm or public key, or a
non-composite key for a composite DNSKEY, is a hard error rather than a zone of
bad signatures. A DNSKEY with no matching private key is **publish-only** (kept
in the RRset, not used to sign); no private key for *any* DNSKEY is a hard
error. This publish-only rule enables key rollover.

**Key classification and roles** (SEP bit, `dns.rdtypes.dnskeybase.SEP`):
- **CSK** (single SEP key, no separate ZSK) signs everything.
- **KSK + ZSK:** the KSK signs only the DNSKEY RRset; the ZSK signs everything
  else.
- Invariant: sign the DNSKEY RRset with every SEP key that has a private key;
  sign everything else with every non-SEP key that has a private key (a CSK
  counts as both).

This makes multi-key rollover possible: two ZSKs where one is publish-only
is a pre-publish ZSK roll; two KSKs both with private keys is a
double-signature KSK roll.

**Signing pipeline.** Strip all existing RRSIG/NSEC/NSEC3 (retain DNSKEY and
NSEC3PARAM); resolve one absolute RRSIG window (shared inception, per-RRSIG
jitter on expiration); walk the zone in sorted canonical order signing each
authoritative RRset — at a cut only DS and DELEG are signed, never NS or glue;
then build the denial chain. NSEC mode links each real-data/delegation owner's
NSEC to the next in canonical order (ENTs excluded, §2.2); NSEC3 mode
(data-driven from apex NSEC3PARAM) hashes every owner **including ENTs**, sorts
by hash, and links the hash-ordered chain. The signing RRSIG helper is a plain,
un-cached function in `adns/signer.py` (distinct from the server's cached
`sign_rrset`).

**DELEG in the signer** reduces to: the cut predicate recognizes
`RRtype.DELEG`, and the authoritative-at-a-cut set is `AUTH_IN_PARENT_RRTYPES`.
Everything else is the generic engine. DELEG and DELEGPARAM are handled as RFC
3597 generic rdata; dnspython loads, digests, and builds NSEC/NSEC3 bitmaps for
the numeric types without registration. `reject_wildcard_deleg()` runs first
and fails the run (nonzero, no output) on a wildcard-DELEG violation. The
DNSKEY-ADT bit needs no signer code: `adnskeygen -f 259` generates such a
key and the signer treats it generically.

**Operator workflows.** (i) *Unsigned zone as source of truth* (recommended):
edit the small unsigned file, regenerate `.signed` on each change; `--bump` is a
convenience (source-relative, so for durable monotonic serials advance the
source serial). (ii) *Re-feed the signed zone*: feeding a `.signed` file back in
strips and re-signs — the right tool for rollover / expiry refresh, the wrong
tool for editing contents.

**Non-goals** (explicit): NSEC3 opt-out; online/dynamic black-lie generation
(CDOE is an online technique); incremental/partial re-signing; serial policy
beyond `--bump`; key generation (that is `adns/keygen.py`).

**Deferred:** Multi-algorithm zone support will be implemented in the future.
The plan will be to deliberately *not* enforce the strict RFC 4035 §2.2 "one
signature per algorithm per RRset" rule, aligning instead with the relaxation
in draft-huque-dnsop-multi-alg-rules.

---

## 9. Key generation (`adns/keygen.py`)

`adns/keygen.py` (console script `adnskeygen`, `adns.keygen:main`; also
runnable as `python3 -m adns.keygen`) generates an RSASHA256 (alg 8), ECDSA
P-256 (alg 13), ECDSA P-384 (alg 14), Ed25519 (alg 15), Ed448 (alg 16),
ML-DSA-44 (alg 18), or composite MLDSA44-ECDSAP384SHA384 (alg 238) or
MLDSA44-ED448 (alg 239) key and prints the DNSKEY RDATA/keytag, the DNSKEY
RRset, and (for SEP keys) the DS. With `-K DIR` it writes the keytag-named
files the signer consumes: `<zone>+<alg>+<keytag>.{pem,dnskey}` (`.private`
instead of `.pem` for 238/239, §12.3), plus `.ds` **only for SEP keys**
(KSK/CSK) — a plain ZSK gets no DS, matching common operator practice.
`--prepublish` writes the private key as `.prepublish.pem`
(`.prepublish.private`) so the DNSKEY can be pre-published while the signer
ignores it until it is activated by renaming to `.pem` (`.private`).

Composite keys come from `CompositePrivateKey.generate()` (§12.2), which always
makes a fresh ML-DSA seed and a fresh classical key; there is no option to
build a composite from an existing alg 13/14/16/18 key. Their DNSKEY is built
from presentation text, as for alg 18 (§11.2), and the private key is written
as `.private` text rather than PEM. Every other algorithm keeps PKCS8 PEM.

**Private key handling (0.17.2).** Without `-K`, the private key (PEM, or the
`.private` text for 238/239) is printed to stdout; that is its only copy. With
`-K`, it is written only to the keydir and not printed, so it doesn't land in
terminal scrollback or captured logs. The files are written before anything is
printed, so a failed write produces no output. The private key file
(unencrypted PKCS8 PEM, or `.private` text) is created with
`os.open(path, O_WRONLY|O_CREAT|O_EXCL, 0o600)`, so its mode is set by
open(2) itself, before any secret byte is written. Previously it was created
with the umask-derived mode, written, and then chmod'ed 0600. That left a
window in which another local user could open it, and a later chmod does not
revoke an already-open descriptor. `O_EXCL` also refuses an existing file or
symlink at the path, so a file pre-planted in a shared directory isn't written
into. Before writing, `write_key_triple` checks that none of
`.pem`/`.prepublish.pem`/`.private`/`.prepublish.private`/`.dnskey`/`.ds`
exists for the basename, whatever the key's algorithm, and raises
`FileExistsError` if one does. In practice that means a keytag collision with
an existing key, which used to be silently overwritten. The CLI reports it and
asks for a rerun. The keydir must already exist: `adnskeygen` checks it before
generating a key and never creates it, so a mistyped `-K` path fails loudly
instead of leaving a private key in a new, unnoticed directory, and the
directory's permissions are always the operator's choice (as with BIND's
`dnssec-keygen -K`). The `.dnskey` and `.ds` files are public and use ordinary
file creation.

---

## 10. Module architecture (`adns/` package)

The system was originally a single ~2000-line `adns_server.py` module, plus
the standalone `signzone.py` and `adnskeygen.py` scripts and a shared
`dnssec_util.py`. In 0.12.0 it was split into the importable `adns/` package
described here. The split was a pure internal reorganization (§10.4).

### 10.1 Packaging

`adns` is an importable package with console-script entrypoints (replacing
the earlier `script-files`, which copied scripts verbatim into `bin/`, off
`sys.path`):

```toml
[project.scripts]
adns-server = "adns.__main__:main"
signzone = "adns.signer:main"
adnskeygen = "adns.keygen:main"
deleg-rdata = "adns.deleg_rdata:main"
```

The console scripts are thin `main()` wrappers over the package, and each is
also runnable as `python3 -m adns`, `python3 -m adns.signer`, and so on.
Deployment is `pip install` into a venv. No top-level modules remain outside
the package (`py-modules` is empty).

`PROGNAME` (`adns/config.py`) is the literal `"adns-server"`, not
`os.path.basename(sys.argv[0])`. Under `python3 -m adns`, `sys.argv[0]` is the
path to `__main__.py`, which would otherwise leak into the `--version`/`-h`
banners, the startup log line, the `/tmp/{PROGNAME}.pid` fallback path, and
`syslog.openlog()`.

### 10.2 Module layout (`adns/` package)

| Module | Responsibility |
|---|---|
| `adns/log.py` | process-wide logging singleton (`log_message`, `log_fatal`, `RateLimitedLog`, `init_logging`); bottom leaf, imports nothing internal |
| `adns/__init__.py` | `__version__`, package exports |
| `adns/constants.py` | `RRtype`, `AUTH_IN_PARENT_RRTYPES`, `EdnsFlag`, `EDECode`; leaf, imports nothing internal |
| `adns/zone.py` | `Zone`, `ZoneDict`, `HashableRRset`, ENT synthesis, NSEC/NSEC3 name+hash helpers, all three record-builders, `zone_from_file`, predecessor/successor helpers |
| `adns/composite.py` | composite ML-DSA keys (§12): `PARAMS`, `COMPOSITE_ALGS`, `CompositePrivateKey` (generate, `.private` text, sign), `CompositePublicKey`, `composite_verify`; leaf, imports nothing internal, imports `mldsa` lazily |
| `adns/crypto.py` | `sign_rrset` + signature cache, `HAND_SIGNED_ALGS` + `hand_rrsig_rdata`/`hand_sign_function`/`rrsig_signing_data` (hand-built RRSIGs for 18/238/239, §11.3), `load_private_key` (PEM or `.private`, dispatched on content), `check_key_matches_dnskey`, `key_basename` |
| `adns/response.py` | `DNSquery`, `DNSresponse` + the 4 mixins (§10.3) |
| `adns/config.py` | `Preferences`, `ServerContext`, `load_config` (the shared non-exiting loader; `LoadResult`, `ZoneLoadError`, `STARTUP_ONLY_PREFS`), `parse_command_line` |
| `adns/check.py` | `adns-server -t`: `run_check` (privilege drop, per-zone report, exit status) |
| `adns/server.py` | sockets, event loop, worker pool, daemon/privdrop/pidfile, signals |
| `adns/__main__.py` | `main()` glue |
| `adns/signer.py` | offline signer (§8) |
| `adns/keygen.py` | key generator (§9) |
| `adns/deleg.py` | DelegInfo (draft-ietf-deleg §3) wire codec: key registry, SvcParam-style encode/decode, §3.4/§3.5 validators, RR-line and octet-breakdown formatters; imports `constants` only, I/O-free |
| `adns/deleg_rdata.py` | thin CLI front end over `adns/deleg.py` (the `deleg-rdata` console script) |

All three NSEC/NSEC3 record-builders (`make_nsec_rrset`, `make_nsec3_rrset`,
`make_nsec3_rrset_minimal`) live in `adns/zone.py`, with the rest of the
zone/DNSSEC data model. `adns/crypto.py` is narrowly scoped to signing
(`sign_rrset` and its cache, the hand-built RRSIG builder for algorithms 18, 238
and 239) and private-key loading and checking; the composite key itself lives in
`adns/composite.py`.

Import layering (acyclic, low to high): `log`, `constants`, `composite` →
`crypto` → `zone` → `response` (which also imports `crypto`) → `config` →
`server` → `check` → `__main__`. `composite` imports nothing internal, and
`crypto` only `composite`; `zone` imports `crypto` for `check_key_matches_dnskey`.
`adns/signer.py` depends on `zone`, `crypto`, and `constants`;
`adns/keygen.py` on `composite` and `crypto`. `adns/deleg.py`
depends on `constants` only, and `adns/deleg_rdata.py` on `adns/deleg.py` and
`__version__`: a self-contained side branch that the server/response path does
not import.

### 10.3 Decomposing `DNSresponse` with mixins

`DNSresponse` is the dominant mass (~47 methods, ~1,070 lines) and its methods
form one cohesive request-handling algorithm that communicates entirely through
shared `self.` state (`self.response`, `self.query`, `self.qname`,
`self.edns_options`, …). The goal of the split was **testability and
navigation, not decoupling** — the methods are legitimately entangled through
that shared state, so a decomposition that pretended otherwise (free functions,
collaborator objects) would have fought the code.

Mixins fit exactly this shape: multiple inheritance composes grouped method sets
onto one object, `self` stays shared across all of them, and the move was close
to cut-and-paste. The class is:

```python
class DNSresponse(DenialMixin, ReferralMixin, ResolveMixin, EdnsCookieMixin):
    # Core plumbing stays on the class itself:
    #   __init__, to_wire, max_size, truncate, add_rrset, add_soa,
    #   prepare_response, dnssec_ok, need_edns
```

| Mixin | Methods |
|---|---|
| `DenialMixin` | `nxdomain`, `nxdomain_nsec_online_compact`, `nxdomain_nsec_online`, `covering_nsec`, `nxdomain_nsec3_online`, `nxdomain_nsec3_online_compact`, `nxdomain_nsec`, `nxdomain_nsec3`, `nodata`, `nodata_nsec_online`, `nodata_nsec3_online`, `nodata_nsec3_online_compact`, `nodata_nsec`, `nodata_nsec3`, `wildcard_no_closer_match`, `add_nsec_matching`, `add_nsec_online` — the §5.2 denial matrix (largest cluster) |
| `ReferralMixin` | `do_referral`, `do_referral_traditional`, `do_referral_deleg`, `get_glue`, `add_new_delegation_only_ede`, `next_closer_name`, `occluded_nxdomain`, `occluded_nxdomain_nsec3` — referral + DELEG occlusion |
| `ResolveMixin` | `process_any_metatype`, `find_rrtype`, `process_cname`, `process_dname`, `process_name`, `find_answer_in_zone`, `find_answer` — the name-resolution walk |
| `EdnsCookieMixin` | `add_cookie_option`, `verify_server_cookie`, `calculate_server_cookie`, `process_cookie`, `do_edns_init`, `do_edns_final` — EDNS + cookies |

Each mixin's docstring names the `self.` attributes and sibling methods it
relies on — the written contract that compensates for the implicit dependencies
inherent to mixins. If a cluster later proves genuinely separable in state (a
candidate: denial-of-existence), it can graduate to a collaborator object; the
mixin split does not preclude that.

`adns/response.py` also holds the three predicate helpers (`query_meta_type`,
`compact_answer_ok`, `deleg_ext_ok`) and the cookie/message-size constants
(`METATYPE_MIN`/`MAX`, `COOKIE_TIMESTAMP_DRIFT`, `COOKIE_RECALCULATE_TIME`,
`UDP_MAXSIZE_NOEDNS`, `TCP_MAXSIZE`).

### 10.4 What did not change

Wire behavior, config format, and the test suite's black-box assertions were
identical across the split. The direct-import (`ctx`) test modality imports
`adns.config`/`adns.zone`/`adns.response`/`adns.server` directly. The black-box
modality launches the server as `python3 -m adns ...`, with `PYTHONPATH` set on
the subprocess `env` so the child can resolve the `adns` package (the parent's
`sys.path.insert` does not propagate to a child process).

The split landed as `0.12.0`, a minor bump rather than a patch: the internal
reorganization is semver-invisible on its own, but the CLI surface changed, as
`adns_server.py`/`signzone.py`/`adnskeygen.py` became the
`adns-server`/`signzone`/`adnskeygen` console scripts.

---

## 11. ML-DSA-44 (DNSSEC algorithm 18)

The server supports **ML-DSA-44** (DNSSEC algorithm 18), the post-quantum
signature scheme of FIPS 204, tracking **draft-westerbaan-dnssec-mldsa**
(committed in `specs/`). Only ML-DSA-44 is defined for DNSSEC; the larger
parameter sets (65, 87) are not. Support spans all three DNSSEC surfaces —
key generation (§9), offline signing (§8), and online signing (§5.1) — and the
server serves and (given a private key) online-signs alg-18 zones just as it
does alg 8/13/15.

An alg-18 DNSKEY carries the 1312-octet FIPS 204 raw public key; an RRSIG
carries a 2420-octet signature. Both are far larger than the classical
algorithms', so alg-18 responses routinely exceed the common path-MTU and the
server's EDNS budget; the ordinary `max_size()`/`truncate()` machinery (§7)
handles this by setting TC and forcing TCP fallback — there is no alg-18-specific
size handling.

### 11.1 dnspython limitations

ML-DSA is pre-standardization, and **dnspython 2.7.0 does not implement
algorithm 18**: `dns.dnssec.make_dnskey()`, `sign()`, and `validate()` all raise
`UnsupportedAlgorithm` for it. The cryptographic primitive itself lives in the
`cryptography` package (`cryptography.hazmat.primitives.asymmetric.mldsa`,
requiring a build whose bundled OpenSSL has ML-DSA — 50.0.0 is known good).
The implementation therefore bridges the gap by calling `cryptography` directly
for the parts dnspython does not support, while reusing every dnspython helper
that *is* algorithm-agnostic. Three helpers turn out to work unchanged for alg 18 —
`dns.dnssec.key_id()` (keytag) and `dns.dnssec.make_ds()` (DS digest), which
operate on the DNSKEY RDATA opaquely, and PKCS8 PEM key loading via
`crypto.load_private_key()`. Signing for the algorithms dnspython cannot sign
(18, 238, 239) also relies on one **private** dnspython helper,
`dns.dnssec._make_rrsig_signature_data()`, which builds the RFC 4034 data to be
signed; §11.3 describes how that dependency is guarded.

Because `mldsa` needs a much newer `cryptography` than the project's floor
(`cryptography>=43.0.0`), it is imported **lazily**, inside the alg-18 branch,
never at module top level — a top-level import would `ImportError` on the floor
and break alg 8/13/15 for everyone. The `mldsa` import in `keygen.py` carries a
`pylint: disable=import-outside-toplevel` for this reason; `adns/composite.py`
imports it the same way for algorithms 238 and 239 (§12.2).

### 11.2 Key generation

`adnskeygen -a 18` (§9) generates a random key with
`mldsa.MLDSA44PrivateKey.generate()` and writes it as a **PKCS8 PEM** — the same
on-disk format as the other algorithms, so the keytag-named `.pem` triple stays
uniform and `crypto.load_private_key()` reads it with no special case. Since
`make_dnskey()` rejects alg 18, `dnskey_rdata_for()` builds the DNSKEY from
presentation text (`f"{flags} 3 18 {base64(pub.public_bytes_raw())}"`) and then
reuses the unchanged `key_id()`/`make_ds()` on the resulting RDATA.

### 11.3 Signing (offline and online)

Both the offline signer and the online signing path route alg-18 signing (and
composite 238/239 signing, §12.4) through a single shared builder,
`crypto.hand_rrsig_rdata(rrset, sign, signer, dnskey, inception, expiration)`,
where `sign` is a callable mapping the data to be signed to a signature.
`crypto.hand_sign_function(private_key, algorithm)` supplies it: for alg 18,
`lambda data: private_key.sign(data, context=None)`; for 238/239, the composite
key's own `sign`. The builder reconstructs what `dns.dnssec.sign()` does
internally, but with the signature computed by `cryptography`:

1. Build an RRSIG rdata template with an **empty** signature (labels =
   `len(name) - 1`, minus one more for a wildcard; `key_tag = key_id(dnskey)`).
2. Obtain the RFC 4034 §3.1.8.1 data-to-be-signed with
   `crypto.rrsig_signing_data(rrset, template)`, which calls dnspython's
   algorithm-agnostic **private** helper
   `dns.dnssec._make_rrsig_signature_data(rrset, template, None)`.
3. Sign with `sign(data)` — for alg 18, pure ML-DSA with the spec's empty
   context, yielding the 2420-octet signature.
4. Splice it in with `template.replace(signature=...)`.

`crypto.HAND_SIGNED_ALGS` (`{18, 238, 239}`) is the set of algorithms
`dns.dnssec.sign()` cannot sign. `crypto.sign_rrset()` branches on
`zone.signing_dnskey.algorithm in HAND_SIGNED_ALGS` to call this builder
instead of `dns.dnssec.sign()`; the offline signer's `rrsig_rdata()` branches
identically on the same set. Everything downstream — the signature cache, the
response machinery, the denial-of-existence constructions — is
algorithm-independent and unchanged. A CSK is the natural fit for online alg-18
signing (§5.1).

**Signing is hedged (randomized).** `cryptography` exposes no deterministic
ML-DSA option, so the same RRset signed twice yields two different, both-valid
signatures — which is exactly what draft-westerbaan-dnssec-mldsa prefers for
online signing. The process-wide signature cache (§5.1) is what makes repeated
online answers byte-stable despite this.

**The `_make_rrsig_signature_data` dependency is guarded at signing time.** It
is a private dnspython API; a future dnspython could remove it.
`rrsig_signing_data()` checks
`hasattr(dns.dnssec, "_make_rrsig_signature_data")` on each call and raises
`crypto.DnssecUnsupported` (a `RuntimeError`, not `SignerError` — the check
lives in `crypto.py`, which `signer.py` imports, so it cannot depend on
`signer.py` without a circular import). Checking at signing time rather than
import time preserves the property that a missing private helper breaks only
hand-signed (18, 238, 239) signing, never the algorithms dnspython signs itself.
The offline signer's CLI catches `(SignerError, DnssecUnsupported)` so the
abort is a clean error message; on the online path a fired guard degrades to
SERVFAIL via the response handler's exception path.

### 11.4 Validation and testing

dnspython cannot **validate** alg 18 either, so the test suite never calls
`dns.dnssec.validate()` for it. Instead the alg-18 tests
(`tests/pytest/test_mldsa_serving.py`, `test_mldsa_online.py`, and the signer
tests) use a self-contained oracle: they rebuild the §3.1.8.1 signing input from
a fresh empty-signature RRSIG template and verify with
`MLDSA44PublicKey.from_public_bytes(pub).verify(sig, data, context=None)`. This
matches the suite's minimize-external-tool-dependencies philosophy and, because
hedged signatures are not reproducible, is verify-based rather than
fixed-vector. Keys are generated at test time (no key material is committed);
the modules are guarded with `pytest.importorskip` on the `mldsa` primitive so
they skip cleanly where `cryptography` lacks it.

---

## 12. Composite ML-DSA (DNSSEC algorithms 238 and 239)

The server implements the two composite algorithms of
**draft-huque-dnsop-composite-mldsa-01**: 238 (MLDSA44-ECDSAP384SHA384) and 239
(MLDSA44-ED448). Each combines ML-DSA-44 (§11) with a classical algorithm:
ECDSA P-384 with SHA-384 (as in alg 14), or Ed448 (as in alg 16). A composite
signature is the concatenation of the two component signatures over the same
data, and it is valid only if both components verify. Support spans the same
surfaces as alg 18: key generation (§9), offline signing (§8), online signing
(§5.1), and serving.

**Code points.** The draft leaves the numbers as TBD1 and TBD2. 238 and 239 are
the values its examples and test vectors use, taken from the First Come First
Served experimental range (228-243) proposed in the expired
draft-johani-dnsop-dnssec-alg-experimental-range. That registry was never
created, so the values are squatted, not assigned: they must not be used in
production, and they will change when IANA assigns numbers. dnspython knows
nothing of them; it parses composite DNSKEY and RRSIG records as opaque rdata,
and `key_id()` and `make_ds()` work on them unchanged, as for alg 18 (§11.1).

Composite DNSKEYs and RRSIGs are slightly larger than alg 18's, so the same
TC/TCP fallback applies (§7, §11), with no composite-specific size handling.

### 12.1 Wire format

Fixed by the draft (sizes in octets):

| | 238 MLDSA44-ECDSAP384SHA384 | 239 MLDSA44-ED448 |
|---|---|---|
| Public key | ML-DSA-44 key (1312) ‖ P-384 x‖y (96, no 0x04 prefix) = 1408 | ML-DSA-44 key (1312) ‖ Ed448 key (57) = 1369 |
| Signature | ML-DSA-44 sig (2420) ‖ P-384 r‖s (48+48) = 2516 | ML-DSA-44 sig (2420) ‖ Ed448 sig (114) = 2534 |
| Private key (`.private`) | ML-DSA-44 seed (32) ‖ P-384 scalar (48, big-endian) = 80 | ML-DSA-44 seed (32) ‖ Ed448 private key (57) = 89 |
| ML-DSA context | `DNSSEC-MLDSA44-ECDSAP384SHA384` (30) | `DNSSEC-MLDSA44-ED448` (20) |
| Classical half | ECDSA P-384, SHA-384 | Ed448, empty context |

Both halves sign the same M, the RFC 4034 §3.1.8.1 data to be signed (whose
RRSIG RDATA part carries the composite algorithm number). Unlike alg 18, which
uses the empty context, the ML-DSA half is signed with the per-algorithm context
string above. Verification checks the key and signature lengths first, then
requires both halves to verify.

### 12.2 `adns/composite.py`

The composite key logic lives in its own module, a leaf that imports nothing
internal:

- `PARAMS`, the per-algorithm parameter table (number, mnemonic, context,
  classical half, public/signature/private lengths), and
  `COMPOSITE_ALGS = {238, 239}`.
- `CompositePrivateKey`, holding the algorithm, the 32-octet ML-DSA seed and the
  classical private key. `generate(alg)` makes a fresh key;
  `private_key_text()` and `from_private_key_text()` write and read the
  `.private` text (§12.3); `public_bytes_raw()` returns the DNSKEY public key
  field; `sign(data)` returns the composite signature (§12.4). Its `repr()`
  shows only the algorithm, and parse errors don't echo the file's contents, so
  key material doesn't reach logs.
- `CompositePublicKey`, a length-checked DNSKEY public key field.
- `composite_verify(alg, public_key, data, signature)`: length checks, then both
  halves; it returns False on any failure and never raises. The server does not
  validate, so this is the test suite's oracle (§12.6), and is available to a
  future validator.

As for alg 18 (§11.1), the `mldsa` module of `cryptography` is imported lazily,
inside the functions that need it. Importing `adns.composite`, `adns.crypto`,
`adns.keygen` or `adns.signer` never imports `mldsa`, so they work on a
`cryptography` without ML-DSA, and algorithms 8 through 16 keep working there;
loading a `.private` file on such a build fails with an error naming the
`cryptography` version required.

### 12.3 The `.private` key file

A composite key has no PKCS8 form: there is no OID for it, and `cryptography`
has no composite key type. A PEM with an invented label would be an
adns-only format that no other tool reads. Composite keys therefore use the
text format described in §6.5 of the draft, the v1.3 private-key file format
used by several DNSSEC implementations (and in the examples of
draft-westerbaan-dnssec-mldsa), with one `PrivateKey` field holding both
components:

```
Private-key-format: v1.3
Algorithm: 238 (MLDSA44-ECDSAP384SHA384)
PrivateKey: <base64 of the 80-octet (238) or 89-octet (239) private key>
```

The `PrivateKey` value is the private key of §12.1: the ML-DSA-44 seed followed
by the classical private key. `private_key_text()` emits exactly these three
lines, each newline-terminated, byte-identical to the draft vectors'
`private_key_file`. `from_private_key_text()` strips each line and skips blank
ones (so CRLF line endings are accepted), then requires
`Private-key-format: v1.3`, an `Algorithm:` whose leading number is 238 or 239
(the parenthesized mnemonic is not checked), and a `PrivateKey:` that is valid
base64 of the right decoded length for that algorithm; anything else raises
`ValueError`. Only 238 and 239 use this format; every other algorithm,
including 18 (§11.2), stays PKCS8 PEM.

Files are named `<zone>+<alg>+<keytag>.private` (`.prepublish.private` when
pre-published), beside the `.pem` names of the other algorithms (§8, §9).

**The loader dispatches on content, not suffix.** `crypto.load_private_key()`
reads the file; if it begins with `Private-key-format:`, it is parsed as a
composite key, and anything else goes to `load_pem_private_key()` as before.
That one function serves both the server's `private_key:` and the signer's key
discovery, so both accept `.private` files with no further plumbing.

### 12.4 Signing

Composite keys take the hand-built RRSIG path shared with alg 18 (§11.3): 238
and 239 are in `crypto.HAND_SIGNED_ALGS`, and `hand_sign_function()` returns
the key's own `sign`. `CompositePrivateKey.sign(M)`:

1. signs M with ML-DSA-44 (pure ML-DSA, with the algorithm's context string),
   **hedged**: `cryptography` has no deterministic ML-DSA, and the draft
   recommends the hedged variant;
2. signs M with the classical key: ECDSA P-384 with SHA-384 and **RFC 6979
   deterministic** nonces (`deterministic_signing=True`), its DER signature
   converted to fixed-width r‖s; or Ed448, deterministic by definition;
3. returns the ML-DSA signature followed by the classical one.

So the ML-DSA half differs on every signing while the classical half is
reproducible. As for alg 18, the signature cache (§5.1) keeps repeated online
answers byte-stable.

**No partial signatures** (draft §9.10). If either half fails, the exception
propagates and no signature is returned; no code path emits an RRSIG with only
one half. Offline, that aborts the signer before any output is written; online,
it degrades to SERVFAIL through the response handler's exception path.

**No component key reuse** (draft §5, §9.3). `CompositePrivateKey.generate()`
always makes a fresh ML-DSA seed and a fresh P-384 or Ed448 key, and neither
`adnskeygen` nor `signzone` can build a composite key from an existing
standalone alg 13/14/16/18 key.

### 12.5 Key and DNSKEY consistency check

`crypto.check_key_matches_dnskey(private_key, dnskey)` runs wherever a private
key is paired with a DNSKEY: in the signer's `discover_keys()` (a failure is a
`SignerError`), and in `Zone.init_key()` for online signing, against the zone's
signing DNSKEY (a failure fails the zone load in `make_single_zone()`). A
composite key must have the DNSKEY's algorithm and exactly its public key, and
a composite-algorithm DNSKEY must have a composite key. This turns a wrong key
file under the right name, such as a `.private` copied from another zone or an
alg-13 PEM renamed to `+238+`, into an error instead of a zone of bad
signatures. Keys of other algorithms are not checked, as before.

### 12.6 Validation and testing

dnspython cannot validate 238 or 239, so the tests use `composite_verify()` as
their oracle, over M rebuilt independently from an empty-signature RRSIG
template. `tests/pytest/test_composite.py` covers the key class, the `.private`
format, the loader, the consistency check, `adnskeygen` and `signzone`;
`tests/pytest/test_composite_online.py` covers online signing by a live server
for both algorithms. Both are guarded with `pytest.importorskip` on the `mldsa`
primitive.

**Test vectors.** `tests/pytest/vectors/composite-mldsa-vectors.json` is a
verbatim copy of `scripts/vectors/vectors.json` from the draft's repository
(github.com/shuque/draft-huque-dnsop-composite-mldsa, commit `830f844`), to be
updated only by re-copying; `tests/pytest/vectors/README.md` records this. It
holds the draft's two published example keys, which are intended test material
(the rest of the suite generates its keys at test time). The checks against it
fall into two groups:

- **Byte-matched.** From each example's ML-DSA seed and classical private key:
  the DNSKEY public key, key tag (37260 for 238, 49573 for 239), DS, and
  `private_key_file` text, plus the round trip through
  `from_private_key_text()`. For all 18 vectors, M rebuilt through
  `crypto.rrsig_signing_data()` equals the published `signed_data_hex`. The
  classical half of our signature over M equals the last 96 (238) or 114 (239)
  octets of the published signature.
- **Verify-only.** The ML-DSA half. The published signatures use deterministic
  ML-DSA (rnd = 0), which `cryptography` cannot produce, so our hedged half is
  checked by verification. `composite_verify()` accepts the 2 positive vectors
  and rejects the 16 negative ones (`empty-ctx`, `other-ctx`, `swapped`,
  `bad-classical`, `bad-mldsa`, `sig-short`, `sig-long` and `key-short`, for
  each algorithm).

Round trips with fresh keys: `adnskeygen -a 238/239 -K` writes a 0600
`.private` file, `.dnskey` and `.ds`, and no `.pem`; `signzone` signs a fixture
zone, and every RRSIG has the exact length and verifies; the
`composite_online_server` fixture serves `mldsa-online.test` with a fresh
composite CSK, and its live RRSIGs (SOA, DNSKEY, NSEC denial) verify. Negative
cases cover no-overwrite across all private-key suffixes, `.pem` and `.private`
for one key, key/DNSKEY mismatch (signer, `init_key()`, server start-up),
malformed `.private` text, a signing failure in either half (no partial
signature), and that importing the package does not import `mldsa`.

**Interoperability** is checked by hand, outside pytest: adns-generated keys
and signatures are written out as a vectors-format document (marked
`deterministic: false`) and checked with the draft repository's independent Go
verifier (`scripts/verify/`), which checks the DS, key tag, private key file, M
and composite signature of each vector. On 2026-12-31 the verifier
accepted `adnskeygen`-generated 238 and 239 keys and adns hedged signatures.
Its "valid vector is not marked deterministic; regeneration cannot be
checked" line is the expected note for hedged signatures, printed after
verification succeeds.
