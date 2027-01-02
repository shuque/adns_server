"""
Tests for the atomic SIGHUP reload (adns.server.reload_config).

Direct-import tests build a ServerContext from a tmp_path config and call
reload_config(); the last test sends a real SIGHUP to a live server. The
fixture zones $INCLUDE files relative to test_zones/, hence the chdir.
"""

import os
import shutil
import signal
import subprocess
import sys
import time

import pytest

import dns.exception
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype

sys.path.insert(0, os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..")))
import adns.server                                       # noqa: E402
from adns.config import (Preferences, ServerContext,     # noqa: E402
                         load_config)
from adns.crypto import sign_rrset                       # noqa: E402
from adns.server import reload_config                    # noqa: E402
from conftest import (SUBPROCESS_ENV, ZONE_DIR,          # noqa: E402
                      _free_port)

UNSIGNED = os.path.join(ZONE_DIR, "unsigned.test", "zonefile")
DELEG = os.path.join(ZONE_DIR, "deleg.test", "zonefile")
DELEG_KEY = os.path.join(ZONE_DIR, "deleg.test", "privkey.pem")

UNSIGNED_ENTRY = f"  - name: unsigned.test\n    file: {UNSIGNED}\n"


@pytest.fixture(autouse=True)
def _in_zone_dir(monkeypatch):
    monkeypatch.chdir(ZONE_DIR)


def _deleg_entry(path):
    return (f"  - name: deleg.test\n    file: {path}\n"
            f"    dnssec: true\n    dynamic_signing: true\n"
            f"    private_key: {DELEG_KEY}\n")


def _write(path, text):
    path.write_text(text)
    return str(path)


def _ctx(cfg, **overrides):
    res = load_config(Preferences(config=str(cfg), cli_overrides=overrides))
    assert res.ok
    return ServerContext(prefs=res.prefs, zonedict=res.zonedict)


def _two_zone_cfg(tmp_path, header=""):
    deleg_copy = tmp_path / "deleg.zone"
    shutil.copy(DELEG, deleg_copy)
    cfg = _write(tmp_path / "adns.yaml",
                 header + "zones:\n" + UNSIGNED_ENTRY +
                 _deleg_entry(deleg_copy))
    return cfg, deleg_copy


def test_failed_reload_keeps_old_config(tmp_path, capsys):
    cfg, deleg_copy = _two_zone_cfg(tmp_path)
    ctx = _ctx(cfg)
    old_zd, old_prefs = ctx.zonedict, ctx.prefs
    deleg_copy.write_text("this is not a zone file (((\n")
    assert reload_config(ctx) is False
    assert ctx.zonedict is old_zd and ctx.prefs is old_prefs
    out = capsys.readouterr().out
    assert "error: load zone deleg.test. failed:" in out
    assert "reload failed; still serving the previous configuration" in out


def test_reload_drops_removed_zone(tmp_path):
    cfg, _ = _two_zone_cfg(tmp_path)
    ctx = _ctx(cfg)
    name = dns.name.from_text("www.deleg.test.")
    assert ctx.zonedict.find(name) is not None
    _write(tmp_path / "adns.yaml", "zones:\n" + UNSIGNED_ENTRY)
    assert reload_config(ctx) is True
    assert ctx.zonedict.find(name) is None


def test_reload_keeps_cli_override(tmp_path):
    cfg = _write(tmp_path / "adns.yaml",
                 "config:\n  edns: 1432\nzones:\n" + UNSIGNED_ENTRY)
    ctx = _ctx(cfg, edns_udp_max=4096)
    assert ctx.prefs.edns_udp_max == 4096
    assert reload_config(ctx) is True
    assert ctx.prefs.edns_udp_max == 4096


def test_reload_ignores_startup_only_change(tmp_path):
    cfg = _write(tmp_path / "adns.yaml",
                 "config:\n  port: 5309\nzones:\n" + UNSIGNED_ENTRY)
    ctx = _ctx(cfg)
    assert ctx.prefs.port == 5309
    _write(tmp_path / "adns.yaml",
           "config:\n  port: 9999\n  minimal_any: true\nzones:\n" +
           UNSIGNED_ENTRY)
    assert reload_config(ctx) is True
    assert ctx.prefs.port == 5309 and ctx.prefs.minimal_any is True


def test_signature_cache_cleared_only_on_success(tmp_path, monkeypatch):
    cfg, deleg_copy = _two_zone_cfg(tmp_path)
    ctx = _ctx(cfg)
    calls = []
    monkeypatch.setattr(sign_rrset.cache, "clear",
                        lambda: calls.append(1))
    good = deleg_copy.read_text()
    deleg_copy.write_text("this is not a zone file (((\n")
    assert reload_config(ctx) is False
    assert not calls
    deleg_copy.write_text(good)
    assert reload_config(ctx) is True
    assert len(calls) == 1


def test_reload_in_progress_is_ignored(tmp_path, capsys):
    cfg, _ = _two_zone_cfg(tmp_path)
    ctx = _ctx(cfg)
    adns.server._RELOAD_LOCK.acquire()
    try:
        assert reload_config(ctx) is False
    finally:
        adns.server._RELOAD_LOCK.release()
    assert "reload is already in progress" in capsys.readouterr().out


def _soa(port):
    query = dns.message.make_query(dns.name.from_text("unsigned.test."),
                                   dns.rdatatype.SOA)
    try:
        resp = dns.query.udp(query, "127.0.0.1", port=port, timeout=1.0)
    except (dns.exception.Timeout, OSError):
        return None
    return resp


def test_live_sighup_with_broken_zone_keeps_serving(tmp_path):
    zonefile = tmp_path / "unsigned.zone"
    shutil.copy(UNSIGNED, zonefile)
    cfg = _write(tmp_path / "adns.yaml",
                 "zones:\n  - name: unsigned.test\n"
                 f"    file: {zonefile}\n    dnssec: false\n")
    port = _free_port()
    logpath = tmp_path / "server.log"
    with open(logpath, "w+", encoding="utf-8") as logfile:
        proc = subprocess.Popen(
            [sys.executable, "-m", "adns", "-c", cfg, "-s", "127.0.0.1",
             "-p", str(port), "-f", "-d"],
            cwd=ZONE_DIR, env={**SUBPROCESS_ENV, "PYTHONUNBUFFERED": "1"},
            stdout=logfile, stderr=subprocess.STDOUT)
        try:
            deadline = time.time() + 10
            resp = None
            while time.time() < deadline and resp is None:
                assert proc.poll() is None
                resp = _soa(port)
                if resp is None:
                    time.sleep(0.1)
            assert resp is not None and resp.rcode() == dns.rcode.NOERROR
            serial = resp.answer[0][0].serial

            zonefile.write_text("this is not a zone file (((\n")
            os.kill(proc.pid, signal.SIGHUP)
            deadline = time.time() + 2
            while time.time() < deadline:
                time.sleep(0.2)
                assert proc.poll() is None
                resp = _soa(port)
                assert resp is not None
                assert resp.rcode() == dns.rcode.NOERROR
                assert resp.answer[0][0].serial == serial
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    assert "reload failed" in logpath.read_text()


def test_unexpected_exception_in_reload_keeps_serving(tmp_path, capsys,
                                                      monkeypatch):
    cfg = _write(tmp_path / "adns.yaml", "zones:\n" + UNSIGNED_ENTRY)
    ctx = _ctx(cfg)
    old_zd, old_prefs = ctx.zonedict, ctx.prefs

    def boom(*_a, **_k):
        raise RuntimeError("boom")

    monkeypatch.setattr(adns.server, "load_config", boom)
    assert reload_config(ctx) is False
    assert ctx.zonedict is old_zd and ctx.prefs is old_prefs
    out = capsys.readouterr().out
    assert "error: reload failed: RuntimeError: boom" in out
    assert "still serving the previous configuration" in out
    assert reload_config.__globals__["_RELOAD_LOCK"].acquire(blocking=False)
    reload_config.__globals__["_RELOAD_LOCK"].release()


def test_reload_warnings_are_logged_and_do_not_block(tmp_path, capsys):
    cfg = _write(tmp_path / "adns.yaml", "zones:\n" + UNSIGNED_ENTRY)
    ctx = _ctx(cfg)
    _write(tmp_path / "adns.yaml",
           "zones:\n" + UNSIGNED_ENTRY + "    compact_denail: true\n")
    assert reload_config(ctx) is True
    assert "warning: " in capsys.readouterr().out
