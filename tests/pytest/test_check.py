"""Tests for adns-server -t/--check and startup on the shared loader."""

import os
import socket
import subprocess
import sys

import pytest

from conftest import CONFIG, SUBPROCESS_ENV, ZONE_DIR, _free_port

sys.path.insert(0, os.path.abspath(os.path.join(ZONE_DIR, "..", "..", "..")))

import adns.check                                    # noqa: E402  pylint: disable=wrong-import-position
from adns.config import Preferences, parse_command_line   # noqa: E402  pylint: disable=wrong-import-position


def run(args, cwd=ZONE_DIR):
    """Run a command in a subprocess and capture its text output."""
    return subprocess.run(args, cwd=cwd, env=SUBPROCESS_ENV, timeout=30,
                          capture_output=True, text=True, check=False)


def _broken_config(tmp_path):
    """Write a config with one good zone, a missing zone file, a missing key."""
    cfg = tmp_path / "broken.yaml"
    cfg.write_text(
        "zones:\n"
        '  - name: "unsigned.test"\n'
        '    file: "unsigned.test/zonefile"\n'
        '  - name: "nofile.test"\n'
        '    file: "does/not/exist"\n'
        '  - name: "nokey.test"\n'
        '    file: "whitelies.test/zonefile"\n'
        "    dnssec: true\n"
        "    dynamic_signing: true\n"
        '    private_key: "does/not/exist.pem"\n')
    return cfg


def _good_config(tmp_path, user_section=""):
    cfg = tmp_path / "good.yaml"
    cfg.write_text(
        f"config:\n{user_section}"
        "zones:\n"
        '  - name: "unsigned.test"\n'
        '    file: "unsigned.test/zonefile"\n')
    return cfg


def test_check_good_config_exits_zero():
    proc = run([sys.executable, "-m", "adns", "-t", "-c", CONFIG])
    assert proc.returncode == 0
    lines = proc.stdout.splitlines()
    for zone in ("deleg.test.", "nsec3.test.", "unsigned.test.",
                 "whitelies.test."):
        assert any(l.startswith("ok") and zone in l for l in lines)
    assert "zones loaded" in proc.stdout
    assert "Traceback" not in proc.stdout + proc.stderr


def test_check_reports_every_broken_zone(tmp_path):
    cfg = _broken_config(tmp_path)
    proc = run([sys.executable, "-m", "adns", "-t", "-c", str(cfg)])
    assert proc.returncode == 1
    assert proc.stdout.count("ERROR") == 2
    assert "2 of 3 zones failed" in proc.stdout
    assert "Traceback" not in proc.stdout + proc.stderr


def test_check_does_not_bind(tmp_path):
    cfg = _good_config(tmp_path)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        proc = run([sys.executable, "-m", "adns", "-t", "-c", str(cfg),
                    "-s", "127.0.0.1", "-p", str(port)])
    assert proc.returncode == 0


def test_startup_lists_every_zone_error(tmp_path):
    cfg = _broken_config(tmp_path)
    proc = run([sys.executable, "-m", "adns", "-c", str(cfg), "-f",
                "-s", "127.0.0.1", "-p", str(_free_port())])
    assert proc.returncode == 1
    assert (proc.stdout + proc.stderr).count("error: load zone ") == 2


def test_config_path_is_made_absolute():
    tmpl, _ = parse_command_line(["-c", "test.yaml"])
    assert os.path.isabs(tmpl.config)


def test_cli_overrides_only_given_options():
    tmpl, _ = parse_command_line(["-e", "4096", "-f"])
    assert tmpl.cli_overrides == {"edns_udp_max": 4096, "daemon": False}


def test_cli_overrides_server_and_family():
    tmpl, _ = parse_command_line(["-s", "127.0.0.1", "-6", "-p", "5300"])
    assert tmpl.cli_overrides == {"server": "127.0.0.1", "server_af": "IPv6",
                                  "port": 5300}


def test_run_check_drops_privileges_as_root(monkeypatch, capsys, tmp_path):
    cfg = _good_config(tmp_path, "  user: named\n  group: named\n")
    monkeypatch.chdir(ZONE_DIR)
    calls = []
    monkeypatch.setattr(adns.check.os, "geteuid", lambda: 0)
    monkeypatch.setattr(adns.check, "drop_privs",
                        lambda u, g: calls.append((u, g)))
    real_load = adns.check.load_config

    def spy_load(template):
        assert calls == [("named", "named")]     # dropped before loading
        return real_load(template)

    monkeypatch.setattr(adns.check, "load_config", spy_load)
    assert adns.check.run_check(Preferences(config=str(cfg))) == 0
    assert "checking as user named, group named" in capsys.readouterr().out


def test_run_check_root_cli_user_overrides_config(monkeypatch, capsys,
                                                  tmp_path):
    cfg = _good_config(tmp_path, "  user: named\n")
    monkeypatch.chdir(ZONE_DIR)
    calls = []
    monkeypatch.setattr(adns.check.os, "geteuid", lambda: 0)
    monkeypatch.setattr(adns.check, "drop_privs",
                        lambda u, g: calls.append((u, g)))
    tmpl = Preferences(config=str(cfg), cli_overrides={"username": "other"})
    assert adns.check.run_check(tmpl) == 0
    assert calls == [("other", None)]
    assert "checking as user other, group -" in capsys.readouterr().out


def test_run_check_root_without_user(monkeypatch, capsys, tmp_path):
    cfg = _good_config(tmp_path)
    monkeypatch.chdir(ZONE_DIR)
    monkeypatch.setattr(adns.check.os, "geteuid", lambda: 0)
    monkeypatch.setattr(adns.check, "drop_privs",
                        lambda u, g: pytest.fail("must not drop"))
    assert adns.check.run_check(Preferences(config=str(cfg))) == 0
    assert ("checking as root (no user or group configured)"
            in capsys.readouterr().out)


def test_run_check_unknown_user_is_an_error_not_a_traceback(
        monkeypatch, capsys, tmp_path):
    cfg = _good_config(tmp_path, "  user: nosuchuser\n")
    monkeypatch.setattr(adns.check.os, "geteuid", lambda: 0)

    def boom(_u, _g):
        raise KeyError("getpwnam(): name not found: 'nosuchuser'")

    monkeypatch.setattr(adns.check, "drop_privs", boom)
    assert adns.check.run_check(Preferences(config=str(cfg))) == 1
    out = capsys.readouterr().out
    assert "ERROR  cannot check as user nosuchuser, group -" in out


def test_run_check_not_root_says_so(monkeypatch, capsys, tmp_path):
    cfg = _good_config(tmp_path)
    monkeypatch.chdir(ZONE_DIR)
    monkeypatch.setattr(adns.check.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(adns.check.pwd, "getpwuid",
                        lambda _uid: type("P", (), {"pw_name": "alice"})())
    assert adns.check.run_check(Preferences(config=str(cfg))) == 0
    assert ("checking as user alice (not root; no privilege drop)"
            in capsys.readouterr().out)


def test_read_run_user_unreadable_config(tmp_path):
    tmpl = Preferences(config=str(tmp_path / "missing.yaml"))
    assert adns.check.read_run_user(tmpl) == (None, None)


def test_check_config_error_summary_is_not_all_loaded(tmp_path):
    cfg = tmp_path / "badopt.yaml"
    cfg.write_text("config:\n  bogus_option: 1\n"
                   "zones:\n"
                   '  - name: "unsigned.test"\n'
                   '    file: "unsigned.test/zonefile"\n')
    proc = run([sys.executable, "-m", "adns", "-t", "-c", str(cfg)])
    assert proc.returncode == 1
    assert "1 config error(s)" in proc.stdout
    assert "all " not in proc.stdout
    assert "unrecognized config option: bogus_option" in proc.stdout


def test_check_unparsable_yaml_has_no_all_loaded(tmp_path):
    cfg = tmp_path / "junk.yaml"
    cfg.write_text("zones: [unclosed\n  - : :\n")
    proc = run([sys.executable, "-m", "adns", "-t", "-c", str(cfg)])
    assert proc.returncode == 1
    assert "loaded" not in proc.stdout
    assert "config error(s)" in proc.stdout
    assert "Traceback" not in proc.stdout + proc.stderr


def test_check_non_string_user_is_an_error_not_a_traceback(tmp_path):
    cfg = _good_config(tmp_path, "  user: 1000\n")
    proc = run([sys.executable, "-m", "adns", "-t", "-c", str(cfg)])
    assert proc.returncode == 1
    assert "user" in proc.stdout
    assert "Traceback" not in proc.stdout + proc.stderr


def test_run_check_drop_privs_type_error_is_an_error(monkeypatch, capsys,
                                                     tmp_path):
    cfg = _good_config(tmp_path, "  user: named\n")
    monkeypatch.setattr(adns.check.os, "geteuid", lambda: 0)

    def boom(_u, _g):
        raise TypeError("bad type")

    monkeypatch.setattr(adns.check, "drop_privs", boom)
    assert adns.check.run_check(Preferences(config=str(cfg))) == 1
    assert "ERROR  cannot check as" in capsys.readouterr().out
