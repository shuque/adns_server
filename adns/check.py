"""
Pre-flight check (adns-server -t): load the config and zones the way the
server would, report every problem, and exit without serving anything.
"""

import os
import pwd
from typing import Optional

import yaml

from adns.config import Preferences, load_config
from adns.server import drop_privs


def read_run_user(template: Preferences) -> tuple[Optional[str], Optional[str]]:
    """
    Return the (user, group) the server would run as: the config file's
    'config:' section with command-line overrides applied. (None, None) if
    the file can't be read or parsed; load_config() reports that.
    """

    user = group = None
    try:
        with open(template.config, 'r', encoding="utf-8") as configfile:
            ydoc = yaml.safe_load(configfile)
    except (OSError, yaml.YAMLError, UnicodeDecodeError):
        return None, None
    section = ydoc.get('config') if isinstance(ydoc, dict) else None
    if isinstance(section, dict):
        user = section.get('user')
        group = section.get('group')
    user = template.cli_overrides.get('username', user)
    group = template.cli_overrides.get('groupname', group)
    return user, group


def _announce_identity(template: Preferences) -> bool:
    """Drop privileges if root (as the server would); False if that fails."""

    euid = os.geteuid()
    if euid != 0:
        try:
            name = pwd.getpwuid(euid).pw_name
        except KeyError:
            name = str(euid)
        print(f"checking as user {name} (not root; no privilege drop)")
        return True
    user, group = read_run_user(template)
    if not user and not group:
        print("checking as root (no user or group configured)")
        return True
    who = f"user {user or '-'}, group {group or '-'}"
    try:
        drop_privs(user, group)
    except (KeyError, OSError, TypeError) as exc_info:
        print(f"ERROR  cannot check as {who}: {exc_info}")
        return False
    print(f"checking as {who}")
    return True


def run_check(template: Preferences) -> int:
    """Check that the config and every zone load; returns the exit status."""

    if not _announce_identity(template):
        return 1
    result = load_config(template)
    for res in result.results:
        label = "ok    " if res.ok else "ERROR "
        print(f"{label} {res.name}  {res.detail}")
    for line in result.config_errors:
        print(f"ERROR  {line}")
    for warning in result.warnings:
        print(f"warning: {warning}")
    total = len(result.results)
    failed = sum(1 for r in result.results if not r.ok)
    if result.ok:
        print(f"all {total} zones loaded")
    elif result.config_errors:
        print(f"{len(result.config_errors)} config error(s); "
              f"{failed} of {total} zones failed")
    else:
        print(f"{failed} of {total} zones failed")
    return 0 if result.ok else 1
