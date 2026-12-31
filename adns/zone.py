"""
Shared zone/DNSSEC data model for adns_server and the offline signer.

Contains the sorted, ENT-aware Zone model; the ZoneDict authoritative-zone
lookup table; HashableRRset (the online signature cache's dict key wrapper);
and the pure NSEC/NSEC3 name and hash helpers, including all three record
builders (make_nsec_rrset, make_nsec3_rrset, make_nsec3_rrset_minimal). Kept
free of server-only concerns (config, sockets, online signing cache) so both
adns.server and adns.signer can import it. See Design.md sections 2 and 8.
"""

import hashlib
import base64

import dns.zone
import dns.name
import dns.node
import dns.rrset
import dns.rdataset
import dns.rdataclass
import dns.rdatatype
import dns.dnssec
from dns.rdtypes.ANY import NSEC
from dns.rdtypes.ANY import NSEC3
from sortedcontainers import SortedDict

from adns.crypto import check_key_matches_dnskey
from adns.constants import RRtype, AUTH_IN_PARENT_RRTYPES  # pylint: disable=unused-import


class Zone(dns.zone.Zone):

    """
    Modified dns.zone.Zone class.

    The nodes dictionary uses the SortedDict class from sortedcontainers,
    rather than the standard dict class. This maintains a sorted keylist,
    which makes it easier and more efficient to implement DNSSEC functions.

    When add_ent_nodes() is called, it will iterate through the zone and
    add all empty non-terminals as explicit nodes in the dictionary.

    Fully qualified origin must be specified. Doesn't support relativized
    names.
    """

    node_factory = dns.node.Node
    map_factory = SortedDict

    def __init__(self, origin, rdclass=dns.rdataclass.IN, relativize=False):
        """Initialize a zone object."""

        super().__init__(origin, rdclass, relativize=relativize)
        self.nodes = self.map_factory()
        self.ent_nodes = {}
        self.dnssec = False
        self.privatekey = None
        self.signing_dnskey = None
        self.compact_denial = False
        self.udp_truncate_all = False
        self.require_server_cookie = False
        self.keytag = None
        self.nsec3param = None
        self.soa_min_ttl = None

    def __hash__(self):
        return hash((self.origin, self.rdclass))

    def init_dnssec(self):
        """set DNSSEC parameters"""

        self.dnssec = True
        rdataset = self.get_rdataset(self.origin, dns.rdatatype.NSEC3PARAM)
        if rdataset and len(rdataset) > 1:
            raise ValueError("Only 1 NSEC3PARAM record is supported")
        self.nsec3param = rdataset

    def init_key(self, privatekey):
        """Initialize key for online signing"""
        self.signing_dnskey = self.get_rdataset(self.origin,
                                                dns.rdatatype.DNSKEY)[0]
        check_key_matches_dnskey(privatekey, self.signing_dnskey)
        self.privatekey = privatekey
        self.keytag = dns.dnssec.key_id(self.signing_dnskey)

    def set_soa_min_ttl(self):
        """Calculate SOA min TTL value"""
        soa_rrset = self.get_rrset(self.origin, dns.rdatatype.SOA)
        self.soa_min_ttl = min(soa_rrset.ttl, soa_rrset[0].minimum)

    def online_signing(self):
        """Does this zone utilize online signing?"""
        return self.dnssec and (self.privatekey is not None)

    def get_ent_nodes(self):
        """Find all empty non-terminals in the zone"""

        seen = {}
        for name in self.keys():
            if name == self.origin:
                continue
            current_name = name
            while current_name not in seen:
                seen[current_name] = 1
                parent = current_name.parent()
                if parent == self.origin:
                    break
                if self.get_node(parent) is None:
                    self.ent_nodes[parent] = 1
                current_name = parent

    def add_ent_nodes(self):
        """Add all empty non-terminals as explicits nodes in the Dict"""

        self.get_ent_nodes()
        for entry in self.ent_nodes:
            node = self.node_factory()
            self.nodes[entry] = node

    def nsec_matching(self, name):
        """Return NSEC RRset matching the name"""

        return self.get_rrset(name, dns.rdatatype.NSEC)

    def nsec_covering(self, name):
        """Return NSEC RRset covering the name"""

        # Ordered by canonical owner name, so the floor for any in-zone query is
        # the apex (which always bears an NSEC) -- unlike the hash-ordered NSEC3
        # chain, a legitimate query can't sort below the minimum. We still scan
        # with a modulo wrap bounded by the node count so the below-minimum and
        # termination guarantees hold by construction, not by relying on that
        # apex invariant (mirrors nsec3_covering).
        count = len(self.nodes)
        position = (self.nodes.bisect_left(name) - 1) % count
        for _ in range(count):
            nsec_name = self.nodes.peekitem(position)[0]
            nsec_rrset = self.get_rrset(nsec_name, dns.rdatatype.NSEC)
            if nsec_rrset:
                return nsec_rrset
            position = (position - 1) % count
        return None

    def covering_predecessor(self, name, ideal=False):
        """
        Return the owner name for an RFC 4470 covering NSEC around the
        nonexistent `name`: a name P with floor <= P < name, where floor is
        the greatest existing name strictly less than `name`. Every name
        strictly between floor and `name` is nonexistent, so an NSEC from P
        never denies a real name.

        The syntactic predecessor (predecessor_name) is used when it sorts
        above the floor. Otherwise it would land on or span the floor, so we
        snap to successor_name(floor): the first name after the floor and its
        descendants (none of which exist below `name`, or one would be the
        floor). That snap is still below `name` unless `name` is itself a
        descendant of the floor, or the floor's subtree successor -- e.g. the
        floor is the apex, or `name` is floor\\000 or \\000.floor. Then
        there is no synthetic name to use, and the floor itself is returned.
        That owner exists, so the caller must give the NSEC the floor's real
        type bitmap.

        Snapping reveals the floor's name (as the owner, or inside the snapped
        name). With the default '~' sentinel that only happens when a real
        name has a '~'-or-higher octet at the relevant position, or the query
        is built to sit just after a real name (`name` ends in a 0x00 octet,
        or its first label is \\000), so ordinary queries in ordinary zones
        never reveal a real name.
        """
        candidate = predecessor_name(name, ideal=ideal)
        index = self.nodes.bisect_left(name) - 1
        if index < 0:
            return candidate                      # nothing below name; safe
        floor = self.nodes.peekitem(index)[0]
        if candidate > floor:
            return candidate
        snap = successor_name(floor, self.origin)
        if floor < snap < name:
            return snap
        return floor

    def covering_successor(self, name):
        """
        Return the next name for an RFC 4470 covering NSEC around the
        nonexistent `name`: its subtree successor, successor_name(). This is
        normally `name` with a 0x00 octet appended to its leftmost label
        (name\\000), a same-parent sibling.

        It is deliberately not checked for existence. An NSEC denies only the
        names strictly between its owner and next name, so the next name may
        exist. And nothing can lie between `name` (which has no descendants,
        since it doesn't exist) and its successor, so replacing an existing
        successor with any later name would deny that name.
        """
        return successor_name(name, self.origin)

    def nsec3_hash(self, name):
        """Return NSEC3 hash of name"""

        params = self.nsec3param[0]
        return nsec3hash(name,
                         params.algorithm, params.salt, params.iterations)

    def nsec3_hashed_owner(self, name):
        """Return NSEC3 hashed owner name"""

        n3hash = self.nsec3_hash(name)
        owner = dns.name.Name((n3hash.encode(),) + self.origin.labels)
        return owner

    def nsec3_matching(self, name):
        """Return NSEC3 RRset matching the name"""

        if not self.nsec3param:
            return None
        owner = self.nsec3_hashed_owner(name)
        return self.get_rrset(owner, dns.rdatatype.NSEC3)

    def nsec3_covering(self, name):
        """Return NSEC3 RRset covering the name"""

        if not self.nsec3param:
            return None

        owner = self.nsec3_hashed_owner(name)
        # The NSEC3 chain is circular: a hash that sorts below the smallest
        # NSEC3 owner is covered by the last (largest-hash) NSEC3, whose next
        # field wraps around to the smallest. Scan downward from the floor,
        # wrapping past index 0 back to the top of the map (bounded by the node
        # count) rather than giving up -- otherwise below-minimum names get no
        # covering NSEC3 (e.g. a wildcard/NXDOMAIN next-closer proof loses its
        # record and the response fails to validate).
        count = len(self.nodes)
        search_index = (self.nodes.bisect(owner) - 1) % count
        for _ in range(count):
            nsec3_name, node = self.nodes.peekitem(search_index)
            rdataset = node.get_rdataset(dns.rdataclass.IN,
                                         dns.rdatatype.NSEC3)
            if rdataset:
                return rrset_from_rdataset(nsec3_name, rdataset)
            search_index = (search_index - 1) % count
        return None

    def reject_wildcard_deleg(self):
        """
        Enforce delext-10 4.4: a wildcard owner name MUST NOT have Delegation
        Types. Wildcard expansion (RFC 4592) does not create delegation points,
        so a DELEG RRset at a '*' owner is prohibited. Raises ValueError on the
        first offending owner. DELEG handling is always active, so this is
        enforced for every zone at load (and by the offline signer).
        """
        for name, node in self.nodes.items():
            if name.labels[0] != b'*':
                continue
            if node.get_rdataset(dns.rdataclass.IN, RRtype.DELEG):
                raise ValueError(
                    f"wildcard owner {name} has a DELEG RRset; delext-10 4.4 "
                    f"prohibits Delegation Types at a wildcard domain name")

    def __str__(self):
        return f"<Zone: {self.origin}>"


def zone_from_file(name, zonefile):
    """Obtain Zone object from zone name and file"""

    zone = dns.zone.from_file(zonefile, origin=name, zone_factory=Zone,
                              relativize=False)
    zone.add_ent_nodes()
    zone.set_soa_min_ttl()
    return zone


class HashableRRset:

    """
    dns.rrset.RRset is not hashable. So we define another class
    that contains an instance of it. (Subclassing requires more
    complicated changes to more code.). This is so that we can use
    it as a component of a key into our online signature cache.

    The key includes the RRset's RDATA, not just its name and type.
    Synthesized records (e.g. NSEC with a computed next-name, or minimal
    NSEC3) can share an owner name and type while carrying different RDATA
    across different responses; keying on RDATA too prevents returning a
    signature computed over one variant for a differing one.
    """

    def __init__(self, rrset):
        self.rrset = rrset
        # Canonical, order-independent representation of the RDATA.
        self._rdata_key = frozenset(
            rdata.to_digestable(rrset.name) for rdata in rrset)

    def __hash__(self):
        return hash((self.rrset.name, self.rrset.rdtype, self._rdata_key))

    def __eq__(self, other):
        if isinstance(other, HashableRRset):
            if self.rrset.name != other.rrset.name:
                return False
            if self.rrset.rdtype != other.rrset.rdtype:
                return False
            if self._rdata_key != other._rdata_key:
                return False
            return True
        return False


class ZoneDict:
    """Zone Dictionary object: zone names -> zone objects"""

    def __init__(self):
        self.data = {}
        self.zonelist = None

    def set_zonelist(self):
        """Create list of zone names"""
        self.zonelist = list(reversed(sorted(self.data.keys())))

    def get_zonelist(self):
        """Return zone list"""
        return self.zonelist

    def add(self, zonename, zone):
        """Add zonename->zone object"""
        self.data[zonename] = zone

    def find(self, qname):
        """Return closest enclosing zone object for the qname"""
        for zname in self.zonelist:
            if qname.is_subdomain(zname):
                return self.data[zname]
        return None


B32_TO_EXT_HEX = bytes.maketrans(b'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567',
                                 b'0123456789ABCDEFGHIJKLMNOPQRSTUV')
NSEC3HASH_SIZE_IN_OCTETS = 20

def hashalg(algnum):
    """Return hash function corresponding to hash algorithm number"""

    if algnum == 1:
        return hashlib.sha1
    raise ValueError(f"unsupported NSEC3 hash algorithm {algnum}")


def nsec3hash(name, algnum, wire_salt, iterations, binary_out=False):

    """Compute NSEC3 hash for given domain name and parameters"""

    if iterations < 0:
        raise ValueError("iterations must be >= 0")
    wire_name = name.to_digestable()
    hashfunc = hashalg(algnum)
    digest = wire_name
    while iterations >= 0:
        digest = hashfunc(digest + wire_salt).digest()
        iterations -= 1
    if binary_out:
        return digest
    output = base64.b32encode(digest)
    output = output.translate(B32_TO_EXT_HEX).decode()
    return output


def rrset_from_rdataset(name, rdataset):
    """Build an RRset with the given owner name from an existing rdataset.

    The RRset's type is taken from the rdataset (rdataset.rdtype), so callers
    can't accidentally pair a name/type with a mismatched rdataset. Replaces
    the repeated RRset(name, IN, type); rrset.update(rdataset) idiom."""
    rrset = dns.rrset.RRset(name, dns.rdataclass.IN, rdataset.rdtype)
    rrset.update(rdataset)
    return rrset


def make_nsec_rrset(owner, nextname, rrtypes, ttl):
    """Create NSEC RRset from components"""

    rdata = NSEC.NSEC(rdclass=dns.rdataclass.IN,
                      rdtype=dns.rdatatype.NSEC,
                      next=nextname,
                      windows=NSEC.Bitmap.from_rdtypes(rrtypes))
    rrset = dns.rrset.RRset(owner,
                            dns.rdataclass.IN,
                            dns.rdatatype.NSEC)
    rdataset = dns.rdataset.Rdataset(dns.rdataclass.IN,
                                     dns.rdatatype.NSEC,
                                     ttl=ttl)
    rdataset.add(rdata)
    rrset.update(rdataset)
    return rrset


def make_nsec3_rrset(params, owner, nextname, rrtypes, ttl):
    """Create NSEC3 RRset from components"""

    rdata = NSEC3.NSEC3(rdclass=dns.rdataclass.IN,
                        rdtype=dns.rdatatype.NSEC3,
                        algorithm=params.algorithm,
                        flags=params.flags,
                        iterations=params.iterations,
                        salt=params.salt,
                        next=nextname,
                        windows=NSEC3.Bitmap.from_rdtypes(rrtypes))
    rrset = dns.rrset.RRset(owner,
                            dns.rdataclass.IN,
                            dns.rdatatype.NSEC3)
    rdataset = dns.rdataset.Rdataset(dns.rdataclass.IN,
                                     dns.rdatatype.NSEC3,
                                     ttl=ttl)
    rdataset.add(rdata)
    rrset.update(rdataset)
    return rrset


def make_nsec3_rrset_minimal(params, zone, owner, rrtypes, ttl,  # pylint: disable=too-many-positional-arguments
                             covering=False):
    """
    Create minimal NSEC3 RRset. If "covering" is True, then the NSEC3
    record will cover the given owner name, otherwise it will match it.
    """

    owner_hash = nsec3hash(owner,
                           params.algorithm, params.salt, params.iterations,
                           binary_out=True)
    hash_owner_int = int.from_bytes(owner_hash, byteorder='big')

    owner_int = (hash_owner_int - 1) if covering else hash_owner_int
    owner_bytes = owner_int.to_bytes(NSEC3HASH_SIZE_IN_OCTETS, 'big')
    owner_hash = base64.b32encode(owner_bytes).translate(NSEC3.b32_normal_to_hex)
    new_owner = dns.name.Name((owner_hash,) + zone.labels)

    next_int = hash_owner_int + 1
    next_bytes = next_int.to_bytes(NSEC3HASH_SIZE_IN_OCTETS, 'big')

    return make_nsec3_rrset(params,
                            new_owner,
                            next_bytes,
                            rrtypes,
                            ttl)


MAX_LABEL_OCTETS = 63
MAX_NAME_OCTETS = 255
PREDECESSOR_SENTINEL = 0x7e            # '~': sorts above LDH, '_', '*', digits


def _decrement_label(label):
    """
    Return `label` (already lowercased) with its last octet decremented, or
    the label minus its last octet if that octet is 0x00 (possibly empty).
    Per RFC 4471 section 4.2, 0x5b ('[') decrements to 0x40 ('@'), skipping
    the uppercase letters, which canonical ordering treats as lowercase.
    """
    ordinal = label[-1]
    if ordinal == 0:
        return label[:-1]
    ordinal = 0x40 if ordinal == 0x5b else ordinal - 1
    return label[:-1] + bytes([ordinal])


def _pad_room(label, name):
    """Octets that can be appended to `label`, the first label of `name`."""
    return min(MAX_LABEL_OCTETS - len(label),
               MAX_NAME_OCTETS - len(name.to_wire()))


def predecessor_label_good(label, room=1):
    """
    Good-enough RFC 4470 predecessor of a (lowercased) label: decrement the
    last octet and append a single sentinel octet ('~', 0x7e). '~' sorts
    canonically above every octet used in conventional labels (letters,
    digits, '-', '_', '*'), so the resulting synthetic name excludes all
    normal host names while printing cleanly (e.g. "fon~" rather than
    "fon\\255"). If the last octet is already 0x00 there is no smaller value,
    so the octet is dropped (an empty result means the predecessor is the
    parent name). `room` is how many octets the label and name can still
    grow by; with no room the sentinel is omitted (63-octet labels and
    255-octet names).
    """
    newlabel = _decrement_label(label)
    if len(newlabel) < len(label) or room < 1:
        return newlabel
    return newlabel + bytes([PREDECESSOR_SENTINEL])


def predecessor_label_ideal(label, room=MAX_LABEL_OCTETS):
    """
    Ideal (tightest) RFC 4470 predecessor of a (lowercased) label: decrement
    the last octet and pad with 0xff octets as far as the 63-octet label
    limit and the 255-octet name limit (`room`) allow. This yields the
    smallest possible covering interval but produces long, ugly owner names
    and larger packets, so it is opt-in (see the nsec_ideal_predecessor
    preference).
    """
    newlabel = _decrement_label(label)
    if len(newlabel) < len(label):
        return newlabel
    return newlabel + b'\xff' * max(0, min(room, MAX_LABEL_OCTETS - len(label)))


def predecessor_name(name, ideal=False):
    """
    Return the (syntactic) predecessor of a domain name for RFC 4470 minimally
    covering NSEC records. The name is lowercased first (canonical ordering
    treats uppercase as lowercase, RFC 4034 section 6.1), then only the first
    (leftmost) label is altered, never growing the name beyond the 63-octet
    label or 255-octet name limits. This is a pure name computation; collision
    with real zone names is resolved separately by Zone.covering_predecessor().
    """
    name = name.canonicalize()
    fn = predecessor_label_ideal if ideal else predecessor_label_good
    labels = name.labels
    newlabel = fn(labels[0], _pad_room(labels[0], name))
    if not newlabel:
        return dns.name.Name(labels[1:])
    return dns.name.Name((newlabel,) + labels[1:])


def successor_name(name, origin=None):
    """
    Return the subtree successor of a domain name: the first name in canonical
    order that follows `name` and all of its descendants. This is the RFC 9824
    section 3.4 Next Domain Name procedure, as corrected by the erratum for
    63-octet labels and 255-octet names (adapted from RFC 4471). After
    lowercasing the name:

      1. If the first label is shorter than 63 octets and the name is shorter
         than 255 octets, append a 0x00 octet to the first label.
      2. Otherwise, increment the last octet of the first label that is below
         0xff and drop the octets after it (0x40 '@' becomes 0x5b '[',
         skipping the uppercase letters).
      3. Otherwise (the label is all 0xff), remove the first label. If that
         leaves `origin` (the zone apex), return it -- the NSEC chain wraps
         around; otherwise repeat on the shorter name.

    The result is never checked for existence: an NSEC denies only the names
    strictly between its owner and next name, and nothing can lie between
    `name`'s subtree and its subtree successor. Skipping past an existing
    successor would instead deny it.

    Uses: the Next Domain Name of unsigned-referral NSECs (RFC 9824 section
    3.4, also used for classic white-lie zones), the 254/255-octet fallback
    of immediate_successor(), and the next name of RFC 4470 covering NSECs.

    For covering NSECs, steps 1 and 2 keep the label count, so the successor
    stays a sibling of `name`. We must NOT prepend a 0x00 *label*
    (\\000.name) there: that makes `name` a proper suffix of the successor.
    Since the covering NSEC's next name is proven to exist, so is its
    ancestor `name` -- so the NSEC inadvertently proves `name` exists (as an
    empty non-terminal) even as it denies it. A strict validator
    reconstructing the closest encloser from the NSEC then concludes the
    closest encloser is `name` itself and demands a wildcard NSEC at *.name
    rather than *.<real-closest-encloser> -- yielding SERVFAIL / "Missing
    NSEC record". (Closest encloser is defined in RFC 4592 3.3.1; for plain
    NSEC there is no explicit derivation algorithm in the specs, so the
    behavior is that of deployed validators -- confirmed in unbound's
    val_nsec.c, whose nsec_closest_encloser() takes the longest common suffix
    of the qname with the NSEC owner and next names, so a next name of which
    the qname is a suffix yields closest-encloser = qname. See RFC 7129 for a
    tutorial treatment.) Step 3 yields an ancestor of `name`, which only
    shortens the shared suffix; see Design.md for that corner case.
    """
    labels = name.canonicalize().labels
    while True:
        first = labels[0]
        current = dns.name.Name(labels)
        if len(first) < MAX_LABEL_OCTETS and \
                len(current.to_wire()) < MAX_NAME_OCTETS:
            return dns.name.Name((first + b'\x00',) + labels[1:])
        for i in range(len(first) - 1, -1, -1):
            if first[i] < 0xff:
                octet = 0x5b if first[i] == 0x40 else first[i] + 1
                return dns.name.Name((first[:i] + bytes([octet]),) + labels[1:])
        labels = labels[1:]
        parent = dns.name.Name(labels)
        if (origin is not None and parent == origin) or len(labels) == 1:
            return parent


def immediate_successor(name, origin=None):
    """
    Return the immediate successor of a domain name: the smallest name that
    sorts after it (RFC 9824 section 3.1, as corrected by the erratum). This
    is `name` with a leading label of a single 0x00 octet (\\000.name), unless
    the name is 254 or 255 octets long in wire format, where that would
    exceed the 255-octet limit. Such a name cannot have descendants, so its
    subtree successor (successor_name) is then the immediate successor.

    Used for NSEC records whose span must cover nothing: Compact Denial
    NXDOMAIN NSECs and NODATA (matching) NSECs.
    """
    if len(name.to_wire()) <= MAX_NAME_OCTETS - 2:
        return dns.name.Name((b'\x00',) + name.labels)
    return successor_name(name, origin)
