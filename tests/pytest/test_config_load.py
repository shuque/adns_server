"""
Direct-import tests of the non-exiting shared loader (adns.config.load_config).

Configs are built in tmp_path and reuse fixture zone files from test_zones/
by absolute path. The fixture zones $INCLUDE their DNSKEY relative to
test_zones/, hence the chdir.
"""

import os
import sys

import pytest

import dns.name

sys.path.insert(0, os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..")))
from adns.config import (Preferences, ZoneLoadError,   # noqa: E402
                         load_config, make_single_zone)

ZONE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "test_zones")
UNSIGNED = os.path.join(ZONE_DIR, "unsigned.test", "zonefile")
DELEG = os.path.join(ZONE_DIR, "deleg.test", "zonefile")
DELEG_KEY = os.path.join(ZONE_DIR, "deleg.test", "privkey.pem")


@pytest.fixture(autouse=True)
def _in_zone_dir(monkeypatch):
    monkeypatch.chdir(ZONE_DIR)


def _write(tmp_path, text, name="adns.yaml"):
    path = tmp_path / name
    path.write_text(text)
    return str(path)


UNSIGNED_ENTRY = f"  - name: unsigned.test\n    file: {UNSIGNED}\n"


def test_load_config_good(tmp_path):
    cfg = _write(tmp_path, "zones:\n" + UNSIGNED_ENTRY +
                 f"  - name: deleg.test\n    file: {DELEG}\n"
                 f"    dnssec: true\n    dynamic_signing: true\n"
                 f"    private_key: {DELEG_KEY}\n")
    res = load_config(Preferences(config=cfg))
    assert res.ok and res.errors == [] and res.warnings == []
    assert [r.name for r in res.results] == ["unsigned.test.", "deleg.test."]
    assert all(r.ok for r in res.results)
    assert "unsigned" in res.results[0].detail
    assert "online, alg 13, tag" in res.results[1].detail
    assert res.zonedict.find(dns.name.from_text("www.deleg.test.")) is not None


def test_load_config_collects_every_zone_error(tmp_path):
    bad = tmp_path / "bad.zone"
    bad.write_text("$ORIGIN bad.test.\nthis is not a zone file\n")
    cfg = _write(tmp_path, "zones:\n" + UNSIGNED_ENTRY +
                 f"  - name: missing.test\n    file: {tmp_path}/absent\n"
                 f"  - name: bad.test\n    file: {bad}\n"
                 f"  - name: deleg.test\n    file: {DELEG}\n"
                 f"    dnssec: true\n    dynamic_signing: true\n"
                 f"  - name: deleg.test\n    file: {DELEG}\n"
                 f"    dnssec: true\n    dynamic_signing: true\n"
                 f"    private_key: {tmp_path}/nokey.pem\n"
                 f"  - name: unsigned.test\n    file: {UNSIGNED}\n"
                 f"    dnssec: true\n    dynamic_signing: true\n"
                 f"    private_key: {DELEG_KEY}\n")
    res = load_config(Preferences(config=cfg))
    assert not res.ok
    assert [r.ok for r in res.results] == [True, False, False, False,
                                           False, False]
    assert len(res.errors) == 5
    assert all(e.startswith("load zone ") and " failed: " in e
               for e in res.errors)
    assert any("private key" in e for e in res.errors)
    assert any("private_key" in e for e in res.errors)
    assert any("DNSKEY" in e for e in res.errors)


@pytest.mark.parametrize("text, needle", [
    (None, "config file"),
    ("zones: [\n", "config file"),
    ("- just\n- a list\n", "config file"),
    ("config:\n  bogus: 1\nzones: []\n", "unrecognized config option: bogus"),
    ("config:\n  edns: 1432\n", "no zones defined."),
    ("zones: {a: 1}\n", "zones"),
    ("zones:\n  - 42\n", "zone entry"),
    ("zones:\n  - file: x\n", "name"),
])
def test_load_config_config_errors(tmp_path, text, needle):
    path = str(tmp_path / "absent.yaml") if text is None else _write(
        tmp_path, text)
    res = load_config(Preferences(config=path))
    assert not res.ok and any(needle in e for e in res.errors)


def test_unknown_zone_key_is_warning(tmp_path):
    cfg = _write(tmp_path, "zones:\n" + UNSIGNED_ENTRY +
                 "    compact_denail: true\n")
    res = load_config(Preferences(config=cfg))
    assert res.ok
    assert res.warnings == [
        "zone unsigned.test.: unrecognized option 'compact_denail'"]


def test_duplicate_zone_is_warning_later_wins(tmp_path):
    cfg = _write(tmp_path, "zones:\n" + UNSIGNED_ENTRY + UNSIGNED_ENTRY +
                 "    udp_truncate_all: true\n")
    res = load_config(Preferences(config=cfg))
    assert res.ok and any("duplicate" in w for w in res.warnings)
    zone = res.zonedict.find(dns.name.from_text("unsigned.test."))
    assert zone.udp_truncate_all


def test_cli_overrides_win_over_config(tmp_path):
    cfg = _write(tmp_path, "config:\n  edns: 1432\nzones:\n" + UNSIGNED_ENTRY)
    tmpl = Preferences(config=cfg, cli_overrides={"edns_udp_max": 4096})
    res = load_config(tmpl)
    assert res.prefs.edns_udp_max == 4096
    assert tmpl.edns_udp_max == Preferences().edns_udp_max


def test_keep_startup_uses_template_values(tmp_path):
    cfg = _write(tmp_path, f"config:\n  port: 9999\n  workdir: {tmp_path}\n"
                 "zones:\n" + UNSIGNED_ENTRY)
    res = load_config(Preferences(config=cfg, port=5309), keep_startup=True)
    assert res.prefs.port == 5309 and res.prefs.workdir is None
    res = load_config(Preferences(config=cfg, port=5309))
    assert res.prefs.port == 9999 and res.prefs.workdir == str(tmp_path)


def test_make_single_zone_raises_zone_load_error(tmp_path):
    with pytest.raises(ZoneLoadError):
        make_single_zone(Preferences(), dns.name.from_text("nope.test."),
                         {"file": str(tmp_path / "absent")})


def test_non_string_user_group_pidfile_workdir_rejected(tmp_path):
    for key in ("user", "group", "pidfile", "workdir"):
        cfg = _write(tmp_path, f"config:\n  {key}: 1000\nzones:\n" +
                     UNSIGNED_ENTRY)
        res = load_config(Preferences(config=cfg))
        assert not res.ok
        assert any(f"bad value for config option {key}" in e
                   for e in res.errors), key
        assert res.config_errors == res.errors


def test_bad_nsid_value_rejected(tmp_path):
    cfg = _write(tmp_path, "config:\n  nsid: 42\nzones:\n" + UNSIGNED_ENTRY)
    res = load_config(Preferences(config=cfg))
    assert any("bad value for config option nsid" in e for e in res.errors)


def test_config_errors_subset_of_errors(tmp_path):
    cfg = _write(tmp_path, "config:\n  bogus: 1\nzones:\n" + UNSIGNED_ENTRY +
                 "  - name: nofile.test\n    file: does/not/exist\n")
    res = load_config(Preferences(config=cfg))
    assert res.config_errors == ["unrecognized config option: bogus"]
    assert len(res.errors) == 2


def test_relative_workdir_is_made_absolute(tmp_path, monkeypatch):
    (tmp_path / "wd").mkdir()
    cfg = _write(tmp_path, "config:\n  workdir: wd\nzones:\n" + UNSIGNED_ENTRY)
    monkeypatch.chdir(tmp_path)
    res = load_config(Preferences(config=cfg))
    assert res.prefs.workdir == str(tmp_path / "wd")
    res = load_config(Preferences(config=cfg, workdir_cli="wd"))
    assert res.prefs.workdir == str(tmp_path / "wd")


def test_multiline_yaml_error_is_one_line(tmp_path):
    cfg = _write(tmp_path, "zones: [unclosed\n  - : :\n")
    res = load_config(Preferences(config=cfg))
    assert len(res.errors) == 1 and "\n" not in res.errors[0]
