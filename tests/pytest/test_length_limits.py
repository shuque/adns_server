"""
NSEC next and owner names at the DNS length limits (GitHub issue #6).

RFC 9824 forms Next Domain Names by appending a 0x00 octet to the first label
(section 3.4, unsigned referrals) or by prepending a \\000 label (section 3.1,
nonexistent names). Neither works for a 63-octet label or a 254/255-octet
name, and dnspython raises LabelTooLong / NameTooLong, which the server turned
into SERVFAIL. The erratum to RFC 9824 adds a fallback adapted from RFC 4471;
the RFC 4470 white-lie predecessor and successor have the same problem.

Two modalities:

  * Direct-import unit tests of successor_name / immediate_successor /
    predecessor_name, using the worked examples from the erratum
    (example.com zone) plus predecessor edge cases.

  * Live-server tests against deleg.test (Compact Denial) and whitelies.test
    (RFC 4470 white lies), which carry 63-octet delegations and names of up to
    255 octets (see the zonefiles), checking the exact NSEC names and that the
    responses validate.
"""

import os
import sys

import dns.name

import dnsutil as du

sys.path.insert(0, os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..")))
import adns.zone as az   # noqa: E402

ORIGIN = dns.name.from_text("example.com.")


def _lab(char, count):
    """A label of `count` copies of the single octet `char` (bytes or int)."""
    if isinstance(char, int):
        char = bytes([char])
    return char * count


def _name(*labels, origin=ORIGIN):
    """Build an absolute name from raw labels below `origin`."""
    return dns.name.Name(tuple(labels) + origin.labels)


B63, C63, D63 = _lab(b"b", 63), _lab(b"c", 63), _lab(b"d", 63)


# --------------------------------------------------------------------------
# successor_name: the RFC 9824 section 3.4 procedure (erratum examples 3.x)
# --------------------------------------------------------------------------

def test_succ_step1_common_case():
    """3.1: short label -> append 0x00 to it."""
    assert az.successor_name(_name(b"sub"), ORIGIN) == _name(b"sub\x00")


def test_succ_step2_63_octet_label():
    """3.2: 63-octet label (the reported issue) -> increment the last octet."""
    assert az.successor_name(_name(_lab(b"x", 63)), ORIGIN) == \
        _name(_lab(b"x", 62) + b"y")


def test_succ_step2_carry_past_0xff():
    """3.3: a trailing 0xff can't be incremented; increment the octet before
    it and drop the 0xff."""
    assert az.successor_name(_name(_lab(b"x", 62) + b"\xff"), ORIGIN) == \
        _name(_lab(b"x", 61) + b"y")


def test_succ_step2_lowercases_first():
    """3.4: 'Z' is lowercased to 'z' before incrementing, giving '{', not
    '[' (which sorts below 'z' and would make next < owner)."""
    succ = az.successor_name(_name(_lab(b"x", 62) + b"Z"), ORIGIN)
    assert succ == _name(_lab(b"x", 62) + b"{")
    assert succ.labels[0][-1:] == b"{"
    assert _name(_lab(b"x", 62) + b"Z") < succ


def test_succ_step2_at_sign_skips_uppercase():
    """3.4b: 0x40 '@' increments to 0x5b '[', not 'A' (which sorts as 'a')."""
    succ = az.successor_name(_name(_lab(b"x", 62) + b"@"), ORIGIN)
    assert succ.labels[0] == _lab(b"x", 62) + b"["


def test_succ_lowercases_whole_name():
    """The whole name is lowercased (case of the output is immaterial)."""
    succ = az.successor_name(dns.name.from_text("SUB.Example.COM."), ORIGIN)
    assert succ.labels == (b"sub\x00", b"example", b"com", b"")


def test_succ_step3_wraps_to_apex():
    """3.5: an all-0xff label directly below the apex -> the apex."""
    assert az.successor_name(_name(_lab(0xff, 63)), ORIGIN) == ORIGIN


def test_succ_step3_deeper():
    """3.6: an all-0xff label below foo -> remove it, then step 1 on foo."""
    assert az.successor_name(_name(_lab(0xff, 63), b"foo"), ORIGIN) == \
        _name(b"foo\x00")


def test_succ_step3_short_label_on_255_octet_name():
    """3.7: a short all-0xff label on a 255-octet name -> remove it; the
    remaining 247-octet name gets step 1."""
    name = _name(_lab(0xff, 7), _lab(b"e", 41), B63, C63, D63)
    assert len(name.to_wire()) == 255
    assert az.successor_name(name, ORIGIN) == \
        _name(_lab(b"e", 41) + b"\x00", B63, C63, D63)


def test_succ_step3_without_origin_recurses():
    """Without an origin, step 3 recurses past the would-be apex."""
    assert az.successor_name(_name(_lab(0xff, 63))) == \
        dns.name.from_text("example\\000.com.")


def test_succ_255_octet_name_uses_step2():
    """A 255-octet name has no room for a 0x00 octet even in a short label."""
    name = _name(_lab(b"a", 49), B63, C63, D63)
    assert len(name.to_wire()) == 255
    assert az.successor_name(name, ORIGIN) == \
        _name(_lab(b"a", 48) + b"b", B63, C63, D63)


# --------------------------------------------------------------------------
# immediate_successor: RFC 9824 section 3.1 (erratum examples 4.x)
# --------------------------------------------------------------------------

def test_imm_common_case():
    """4.1: prepend a \\000 label."""
    assert az.immediate_successor(_name(b"a"), ORIGIN) == _name(b"\x00", b"a")


def test_imm_253_octets_still_prepends():
    """A 253-octet name has room for the 2-octet \\000 label."""
    name = _name(_lab(b"a", 47), B63, C63, D63)
    assert len(name.to_wire()) == 253
    succ = az.immediate_successor(name, ORIGIN)
    assert succ == dns.name.Name((b"\x00",) + name.labels)
    assert len(succ.to_wire()) == 255


def test_imm_254_octets_fallback_step1():
    """4.2: 254 octets -> fall back to the section 3.4 procedure, step 1."""
    name = _name(_lab(b"a", 48), B63, C63, D63)
    assert len(name.to_wire()) == 254
    assert az.immediate_successor(name, ORIGIN) == \
        _name(_lab(b"a", 48) + b"\x00", B63, C63, D63)


def test_imm_255_octets_fallback_step2():
    """4.3: 255 octets -> step 2."""
    name = _name(_lab(b"a", 49), B63, C63, D63)
    assert az.immediate_successor(name, ORIGIN) == \
        _name(_lab(b"a", 48) + b"b", B63, C63, D63)


def test_imm_254_octets_63_octet_label_fallback_step2():
    """4.4: 254 octets with a 63-octet first label -> step 2."""
    name = _name(_lab(b"a", 63), B63, C63, _lab(b"d", 48))
    assert len(name.to_wire()) == 254
    assert az.immediate_successor(name, ORIGIN) == \
        _name(_lab(b"a", 62) + b"b", B63, C63, _lab(b"d", 48))


# --------------------------------------------------------------------------
# predecessor_name: RFC 4470 white-lie owners at the limits
# --------------------------------------------------------------------------

def test_pred_63_octet_label_omits_sentinel():
    """No room for the '~' sentinel in a 63-octet label: just decrement."""
    pred = az.predecessor_name(_name(_lab(b"x", 63)))
    assert pred == _name(_lab(b"x", 62) + b"w")
    assert pred < _name(_lab(b"x", 63))


def test_pred_255_octet_name_omits_sentinel():
    """No room in a 255-octet name either."""
    name = _name(_lab(b"a", 49), B63, C63, D63)
    pred = az.predecessor_name(name)
    assert pred == _name(_lab(b"a", 48) + b"`", B63, C63, D63)
    assert pred < name


def test_pred_254_octet_name_keeps_sentinel():
    """A 254-octet name has room for exactly one more octet."""
    name = _name(_lab(b"a", 48), B63, C63, D63)
    pred = az.predecessor_name(name)
    assert pred == _name(_lab(b"a", 47) + b"`~", B63, C63, D63)
    assert len(pred.to_wire()) == 255


def test_pred_ideal_pads_to_name_limit():
    """The ideal form pads with 0xff only as far as the name limit allows."""
    name = _name(_lab(b"a", 40), B63, C63, D63)       # 246 octets
    pred = az.predecessor_name(name, ideal=True)
    assert len(pred.to_wire()) == 255
    assert pred.labels[0] == _lab(b"a", 39) + b"`" + _lab(0xff, 9)
    assert pred < name


def test_pred_ideal_63_octet_label():
    """And not at all in a 63-octet label."""
    pred = az.predecessor_name(_name(_lab(b"x", 63)), ideal=True)
    assert pred == _name(_lab(b"x", 62) + b"w")


def test_pred_bracket_skips_uppercase():
    """'[' (0x5b) decrements to '@' (0x40): 'Z' would sort as 'z', above
    '[' (RFC 4471 section 4.2)."""
    name = _name(b"foo[")
    pred = az.predecessor_name(name)
    assert pred == _name(b"foo@~")
    assert pred < name


def test_pred_lowercases_first():
    """The name is lowercased first, so the arithmetic is on canonical
    octets: 'FOA' -> 'fo`~', not the looser 'FO@~'."""
    name = dns.name.from_text("FOA.example.com.")
    pred = az.predecessor_name(name)
    assert pred.labels[0] == b"fo`~"
    assert pred < name


# --------------------------------------------------------------------------
# Live server: Compact Denial (deleg.test)
# --------------------------------------------------------------------------

DELEG = dns.name.from_text("deleg.test.")
LONG_DELEG = _name(B63, C63, D63, b"long", origin=DELEG)        # 209 octets


def _only_nsec(resp):
    nsecs = du.rrsets_of_type(resp.authority, "NSEC")
    assert len(nsecs) == 1
    return nsecs[0]


def test_compact_referral_63_octet_label(query, dnskey):
    """The issue #6 report: a referral to a 63-octet delegation SERVFAILed.
    Its NSEC next name increments the last octet: x{63} -> x{62}y."""
    cut = _name(_lab(b"x", 63), origin=DELEG)
    r = query(_name(b"www", _lab(b"x", 63), origin=DELEG), "A", do=True)
    assert du.rcode(r) == "NOERROR"
    assert "NS" in du.section_types(r.authority)
    nsec = _only_nsec(r)
    assert nsec.name == cut
    assert nsec[0].next == _name(_lab(b"x", 62) + b"y", origin=DELEG)
    du.validate_all(r, dnskey("deleg.test"), "deleg.test")


def test_compact_referral_63_octet_label_uppercase(query, dnskey):
    """x{62}z queried as x{62}Z: next is x{62}{ (lowercased before the
    increment), never x{62}[."""
    r = query(_name(b"www", _lab(b"x", 62) + b"Z", origin=DELEG), "A",
              do=True)
    nsec = _only_nsec(r)
    assert nsec[0].next.labels[0] == _lab(b"x", 62) + b"{"
    assert nsec.name < nsec[0].next
    du.validate_all(r, dnskey("deleg.test"), "deleg.test")


def test_compact_nxdomain_254_octets(query, dnskey):
    """A 254-octet nonexistent name: \\000.qname would be 256 octets; the
    fallback appends 0x00 to the first label."""
    qname = _name(_lab(b"a", 49), B63, C63, D63, origin=DELEG)
    assert len(qname.to_wire()) == 254
    r = query(qname, "A", do=True)
    assert du.rcode(r) in {"NOERROR", "NXDOMAIN"}
    nsec = _only_nsec(r)
    assert nsec.name == qname
    assert nsec[0].next == _name(_lab(b"a", 49) + b"\x00", B63, C63, D63,
                                 origin=DELEG)
    du.validate_all(r, dnskey("deleg.test"), "deleg.test")


def test_compact_nxdomain_255_octets(query, dnskey):
    """A 255-octet nonexistent name: the fallback increments the last octet
    of the first label."""
    qname = _name(_lab(b"a", 50), B63, C63, D63, origin=DELEG)
    assert len(qname.to_wire()) == 255
    r = query(qname, "A", do=True)
    nsec = _only_nsec(r)
    assert nsec.name == qname
    assert nsec[0].next == _name(_lab(b"a", 49) + b"b", B63, C63, D63,
                                 origin=DELEG)
    du.validate_all(r, dnskey("deleg.test"), "deleg.test")


def test_compact_nxdomain_255_octets_uppercase(query, dnskey):
    """A 255-octet name ending in 'Z' (e.g. 0x20 randomization): next is
    ...{, which sorts after the owner."""
    qname = _name(_lab(b"a", 49) + b"Z", B63, C63, D63, origin=DELEG)
    r = query(qname, "A", do=True)
    nsec = _only_nsec(r)
    assert nsec[0].next.labels[0] == _lab(b"a", 49) + b"{"
    assert nsec.name < nsec[0].next
    du.validate_all(r, dnskey("deleg.test"), "deleg.test")


def test_compact_wildcard_nodata_255_octets(query, dnskey):
    """Wildcard NODATA for a 255-octet name under *.b{63}.c{63}.d{63}.long."""
    qname = dns.name.Name((_lab(b"a", 45),) + LONG_DELEG.labels)
    assert len(qname.to_wire()) == 255
    r = query(qname, "TXT", do=True)
    assert du.rcode(r) == "NOERROR"
    assert not r.answer
    nsec = _only_nsec(r)
    assert nsec.name == qname
    assert nsec[0].next == dns.name.Name(
        (_lab(b"a", 44) + b"b",) + LONG_DELEG.labels)
    du.validate_all(r, dnskey("deleg.test"), "deleg.test")


def test_compact_wildcard_answer_255_octets(query, dnskey):
    """And a positive wildcard answer at that length still works."""
    qname = dns.name.Name((_lab(b"a", 45),) + LONG_DELEG.labels)
    r = query(qname, "A", do=True)
    assert du.rcode(r) == "NOERROR"
    assert du.rrsets_of_type(r.answer, "A")
    du.validate_all(r, dnskey("deleg.test"), "deleg.test")


# --------------------------------------------------------------------------
# Live server: RFC 4470 white lies (whitelies.test)
# --------------------------------------------------------------------------

ZONE_WL = "whitelies.test"
WL = dns.name.from_text(ZONE_WL + ".")
LONG_WL = _name(B63, C63, D63, b"long", origin=WL)               # 213 octets


def _covering(resp, name):
    nsecs = du.rrsets_of_type(resp.authority, "NSEC")
    covering = [n for n in nsecs if du.nsec_covers(n, name)]
    assert len(covering) == 1
    return covering[0]


def test_wl_referral_63_octet_label(query, dnskey):
    """The referral path in a white-lie zone: x{63} -> x{62}y."""
    r = query(_name(b"www", _lab(b"x", 63), origin=WL), "A", do=True)
    assert "NS" in du.section_types(r.authority)
    nsec = du.get_rrset(r.authority, _name(_lab(b"x", 63), origin=WL), "NSEC")
    assert nsec is not None
    assert nsec[0].next == _name(_lab(b"x", 62) + b"y", origin=WL)
    du.validate_all(r, dnskey(ZONE_WL), ZONE_WL)


def test_wl_nxdomain_63_octet_label(query, dnskey):
    """A nonexistent 63-octet label (formerly LabelTooLong in the predecessor):
    the covering NSEC is y{62}x -> y{62}z, with no '~' sentinel."""
    qname = _name(_lab(b"y", 63), origin=WL)
    r = query(qname, "A", do=True)
    assert du.rcode(r) == "NXDOMAIN"
    nsec = _covering(r, qname)
    assert nsec.name == _name(_lab(b"y", 62) + b"x", origin=WL)
    assert nsec[0].next == _name(_lab(b"y", 62) + b"z", origin=WL)
    du.validate_all(r, dnskey(ZONE_WL), ZONE_WL)


def test_wl_nxdomain_255_octets(query, dnskey):
    """A 255-octet nonexistent name whose closest encloser is its parent
    (b{63}.c{63}.d{63}.long, an empty non-terminal), so the covering NSEC is
    built around the 255-octet name itself."""
    qname = dns.name.Name((_lab(b"a", 41),) + LONG_WL.labels)
    assert len(qname.to_wire()) == 255
    r = query(qname, "A", do=True)
    assert du.rcode(r) == "NXDOMAIN"
    nsec = _covering(r, qname)
    assert nsec.name == dns.name.Name((_lab(b"a", 40) + b"`",) + LONG_WL.labels)
    assert nsec[0].next == dns.name.Name(
        (_lab(b"a", 40) + b"b",) + LONG_WL.labels)
    wildcard = dns.name.Name((b"*",) + LONG_WL.labels)
    assert any(du.nsec_covers(n, wildcard)
               for n in du.rrsets_of_type(r.authority, "NSEC"))
    du.validate_all(r, dnskey(ZONE_WL), ZONE_WL)


def test_wl_nxdomain_long_name_deep_below_apex(query, dnskey):
    """A 255-octet nonexistent name whose next-closer name is a 63-octet label
    directly below the apex (d{63}.whitelies.test)."""
    qname = _name(_lab(b"a", 46), B63, C63, D63, origin=WL)
    assert len(qname.to_wire()) == 255
    r = query(qname, "A", do=True)
    assert du.rcode(r) == "NXDOMAIN"
    nsec = _covering(r, qname)
    assert nsec.name == _name(_lab(b"d", 62) + b"c", origin=WL)
    assert nsec[0].next == _name(_lab(b"d", 62) + b"e", origin=WL)
    du.validate_all(r, dnskey(ZONE_WL), ZONE_WL)


def test_wl_nodata_255_octets(query, dnskey):
    """NODATA at an existing 255-octet name: the matching NSEC's next name
    can't be \\000.name, so it falls back to e{40}f."""
    name = dns.name.Name((_lab(b"e", 41),) + LONG_WL.labels)
    assert len(name.to_wire()) == 255
    r = query(name, "TXT", do=True)
    assert du.rcode(r) == "NOERROR"
    assert not r.answer
    nsec = du.get_rrset(r.authority, name, "NSEC")
    assert nsec is not None
    assert nsec[0].next == dns.name.Name(
        (_lab(b"e", 40) + b"f",) + LONG_WL.labels)
    du.validate_all(r, dnskey(ZONE_WL), ZONE_WL)

