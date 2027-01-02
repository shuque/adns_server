"""
Configuration, command-line-argument, and zone-loading layer.

Defines the `Preferences` and `ServerContext` dataclasses, and the
config-file / CLI processing functions that build them at startup.
"""

import os
import argparse
import syslog
from dataclasses import dataclass, field
from typing import Optional
import yaml

import dns.name
import dns.exception
import dns.rdatatype

from adns import __version__
from adns.zone import ZoneDict, zone_from_file
from adns.crypto import load_private_key


PROGNAME = "adns-server"
CONFIG_DEFAULT = 'adnsconfig.yaml'

# Timeouts (seconds)
TCP_TIMEOUT = 5                       # Deadline to read one TCP query (RFC 7766 §8)

# Concurrency
MAX_WORKERS = 256                     # Cap on concurrent query worker threads

@dataclass
class Preferences:                            # pylint: disable=too-many-instance-attributes
    """Server preferences (command line > config file > these defaults)."""

    config: str = CONFIG_DEFAULT           # -c: Configuration file
    debug: bool = False                    # -d: Print debugging output
    server: str = ''                       # -s: server listening address
    server_af: Optional[str] = None        # server's address family if -s set
    port: int = 53                         # -p: port
    username: Optional[str] = None         # username to switch to (if root)
    groupname: Optional[str] = None        # group to switch to (if root)
    daemon: bool = True                    # Become daemon (-f: foreground)
    syslog_fac: int = syslog.LOG_DAEMON    # Syslog facility
    syslog_pri: int = syslog.LOG_INFO      # Syslog priority
    workdir: Optional[str] = None          # -w: Working directory to change to
    workdir_cli: Optional[str] = None      # -w value (wins over config re-read)
    pidfile: Optional[str] = None          # PID file
    edns_udp_max: int = 1432               # -e: Max EDNS UDP payload we send
    edns_udp_adv: int = 1232               # Max EDNS UDP payload we advertise
    tcp_timeout: int = TCP_TIMEOUT         # Deadline to read one TCP query (secs)
    max_workers: int = MAX_WORKERS         # Cap on concurrent worker threads
    nsid: Optional[bytes] = None           # NSID option string
    minimal_any: bool = False              # Minimal ANY (RFC 8482)
    nsec_ideal_predecessor: bool = False   # RFC 4470 ideal (0xff-padded) predecessor
    cache_stats: bool = False              # Print online sig cache statistics
    # Preferences field -> value, only for options given on the command line
    cli_overrides: dict = field(default_factory=dict)


@dataclass
class ServerContext:
    """
    Per-server runtime state, passed explicitly to the query path.
    Bundles the configured preferences, the loaded zones, and state derived at
    startup (the DNS-cookie secret and the socket dispatch table).
    """
    prefs: Preferences
    zonedict: "ZoneDict"
    cookie_secret: Optional[bytes] = None  # Secret for DNS cookie generation

    # default_factory=dict gives each ServerContext its OWN empty dict. A bare
    # "dispatch: dict = {}" would evaluate the {} once at class-definition time
    # and share that single dict across every instance (the mutable-default
    # trap); dataclasses forbid it. The factory is called per instance instead.
    dispatch: dict = field(default_factory=dict)


def make_arg_parser():
    """Build the command-line argument parser."""

    parser = argparse.ArgumentParser(
        prog=PROGNAME,
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"{PROGNAME} version {__version__} - "
                    "An authoritative DNS server",
        epilog="Note: a configuration file that minimally specifies the "
               "zones to load must be present.")

    # Options that override a config-file setting are given no argparse
    # default (they stay None when unsupplied) so the class-level Preferences
    # defaults and any config-file values survive; parse_command_line() records
    # an option in cli_overrides only when it was actually given. Precedence is
    # therefore: command line > config file > Preferences defaults.
    parser.add_argument("--version", action="version",
                        version=f"{PROGNAME} {__version__}")
    parser.add_argument("-c", dest="config", metavar="FILE",
                        help=f"Configuration file (default: {CONFIG_DEFAULT})")
    parser.add_argument("-w", dest="workdir", metavar="DIR",
                        help="Working directory (overrides config workdir)")
    parser.add_argument("-d", dest="debug", action="store_true", default=None,
                        help="Turn on debugging")
    parser.add_argument("-p", dest="port", type=int, metavar="N",
                        help="Listen on port N (default: 53)")
    parser.add_argument("-s", dest="server", metavar="ADDR",
                        help="Bind to server address (default: wildcard)")
    parser.add_argument("-u", dest="username", metavar="USER",
                        help="Drop privileges to UID of specified user "
                             "(if started as root)")
    parser.add_argument("-g", dest="groupname", metavar="GROUP",
                        help="Drop privileges to GID of specified group "
                             "(if started as root)")
    af_group = parser.add_mutually_exclusive_group()
    af_group.add_argument("-4", dest="server_af", action="store_const",
                          const="IPv4", help="Use IPv4 only")
    af_group.add_argument("-6", dest="server_af", action="store_const",
                          const="IPv6", help="Use IPv6 only")
    parser.add_argument("-f", dest="foreground", action="store_true",
                        default=None, help="Remain attached to foreground")
    parser.add_argument("-t", "--check", dest="check", action="store_true",
                        help="Check the config and zone files load, then "
                             "exit (0 = ok)")
    parser.add_argument("-e", dest="edns_udp_max", type=int, metavar="N",
                        help="Max EDNS bufsize in octets for responses we "
                             "send out (-e 0 disables EDNS support)")
    return parser


class ZoneLoadError(Exception):
    """A zone could not be loaded; the message is one user-facing line."""


# Preferences that only take effect at startup; a reload keeps the running
# values (and so resolves relative paths against the running workdir).
STARTUP_ONLY_PREFS: tuple[str, ...] = (
    "port", "server", "server_af", "username", "groupname", "pidfile",
    "workdir", "max_workers", "daemon")

KNOWN_ZONE_KEYS = frozenset({
    "name", "file", "dnssec", "dynamic_signing", "private_key",
    "compact_denial", "udp_truncate_all", "require_server_cookie"})

# config-file options whose value must be a string
STRING_OPTIONS = frozenset({"user", "group", "pidfile"})

# config-file option -> Preferences field (workdir is handled separately)
CONFIG_OPTION_FIELDS = {
    "port": "port",
    "pidfile": "pidfile",
    "edns": "edns_udp_max",
    "tcp_timeout": "tcp_timeout",
    "max_workers": "max_workers",
    "user": "username",
    "group": "groupname",
    "nsid": "nsid",
    "minimal_any": "minimal_any",
    "nsec_ideal_predecessor": "nsec_ideal_predecessor",
    "cache_stats": "cache_stats",
}


@dataclass
class ZoneResult:
    """Outcome of loading one zone (detail: summary if ok, else the error)."""

    name: str
    ok: bool
    detail: str


@dataclass
class LoadResult:
    """Everything load_config() produced; errors are lines without 'error: '."""

    prefs: Preferences
    zonedict: ZoneDict
    results: list[ZoneResult]
    errors: list[str]
    warnings: list[str]
    config_errors: list[str] = field(default_factory=list)  # not tied to a zone

    def add_config_error(self, line: str) -> None:
        """Record an error that is not about one zone (also in errors)."""
        self.errors.append(line)
        self.config_errors.append(line)

    @property
    def ok(self) -> bool:
        """True if nothing went wrong."""
        return not self.errors


def _apply_config_section(prefs, section, res):
    """Apply the 'config:' section to prefs; returns the configured workdir."""

    workdir = None
    for key, val in section.items():
        if key == 'workdir':
            if not isinstance(val, str):
                res.add_config_error(
                    f"bad value for config option {key}: must be a string")
            else:
                workdir = val
        elif key in CONFIG_OPTION_FIELDS:
            try:
                if key in STRING_OPTIONS and not isinstance(val, str):
                    raise TypeError("must be a string")
                if key == 'nsid':
                    val = val.encode()
                setattr(prefs, CONFIG_OPTION_FIELDS[key], val)
            except (AttributeError, TypeError) as exc_info:
                res.add_config_error(
                    f"bad value for config option {key}: {exc_info}")
        else:
            res.add_config_error(f"unrecognized config option: {key}")
    return workdir


def _read_config(path, res):
    """Read the YAML config file; returns a mapping, or None (error added)."""

    try:
        with open(path, 'r', encoding="utf-8") as configfile:
            ydoc = yaml.safe_load(configfile)
    except (OSError, yaml.YAMLError, UnicodeDecodeError) as exc_info:
        res.add_config_error(
            f"config file {path}: {' '.join(str(exc_info).split())}")
        return None
    if ydoc is None:
        ydoc = {}
    if not isinstance(ydoc, dict):
        res.add_config_error(
            f"config file {path}: top level is not a mapping")
        return None
    return ydoc


def _load_zone_entry(prefs, entry, index, res):
    """Load one zone entry into res (a LoadResult); never raises."""

    if not isinstance(entry, dict):
        res.add_config_error(f"zone entry {index} is not a mapping")
        return
    rawname = entry.get('name')
    if not isinstance(rawname, str) or not rawname:
        res.add_config_error(
            f"zone entry {index}: missing or invalid 'name'")
        return
    try:
        zonename = dns.name.from_text(rawname)
    except dns.exception.DNSException as exc_info:
        res.results.append(ZoneResult(rawname, False, str(exc_info)))
        res.errors.append(f"load zone {rawname} failed: {exc_info}")
        return
    name = str(zonename)
    for key in entry:
        if key not in KNOWN_ZONE_KEYS:
            res.warnings.append(
                f"zone {name}: unrecognized option '{key}'")
    try:
        zone = make_single_zone(prefs, zonename, entry)
    except ZoneLoadError as exc_info:
        detail = str(exc_info)
    except Exception as exc_info:       # pylint: disable=broad-exception-caught
        # A reload must never die on a zone, whatever goes wrong with it.
        detail = f"{type(exc_info).__name__}: {exc_info}"
    else:
        if zonename in res.zonedict.data:
            res.warnings.append(
                f"zone {name}: duplicate entry, the later one wins")
        res.zonedict.add(zonename, zone)
        res.results.append(ZoneResult(name, True, zone_summary(zone)))
        return
    res.results.append(ZoneResult(name, False, detail))
    res.errors.append(f"load zone {name} failed: {detail}")


def load_config(template: Preferences, keep_startup: bool = False) -> LoadResult:
    """
    Read template.config and load every zone, without printing or exiting.
    The template is never modified; the new Preferences are in the result.
    With keep_startup, the startup-only preferences are copied from the
    template, so a reload resolves paths against the running workdir.
    """

    prefs = Preferences(config=template.config,
                        workdir_cli=template.workdir_cli,
                        cli_overrides=dict(template.cli_overrides))
    res = LoadResult(prefs, ZoneDict(), [], [], [])
    ydoc = _read_config(template.config, res)
    if ydoc is None:
        res.zonedict.set_zonelist()
        return res

    section = ydoc.get('config')
    config_workdir = None
    if section is not None:
        if isinstance(section, dict):
            config_workdir = _apply_config_section(prefs, section, res)
        else:
            res.add_config_error("'config' is not a mapping")
    prefs.workdir = prefs.workdir_cli or config_workdir or None
    for field_name, val in prefs.cli_overrides.items():
        setattr(prefs, field_name, val)
    if keep_startup:
        for field_name in STARTUP_ONLY_PREFS:
            setattr(prefs, field_name, getattr(template, field_name))
    elif prefs.workdir:
        # A daemonized server chdirs to workdir; keep the path valid after.
        prefs.workdir = os.path.abspath(prefs.workdir)

    zones = ydoc.get('zones')
    if zones is None:
        zones = []
    if isinstance(zones, list):
        for index, entry in enumerate(zones, start=1):
            _load_zone_entry(prefs, entry, index, res)
    else:
        res.add_config_error("'zones' is not a list")
    res.zonedict.set_zonelist()
    if not res.zonedict.data and not res.errors:
        res.add_config_error("no zones defined.")
    return res


def zone_summary(zone) -> str:
    """One-line description of a loaded zone, for the check output."""

    soa = zone.get_rdataset(zone.origin, dns.rdatatype.SOA)
    text = f"serial {soa[0].serial}  " if soa else "serial ?  "
    if zone.online_signing():
        return (f"{text}online, alg {zone.signing_dnskey.algorithm}, "
                f"tag {zone.keytag}")
    if zone.dnssec:
        return f"{text}pre-signed"
    return f"{text}unsigned"


def _resolve(prefs, path):
    """Resolve a relative path against the working directory, if any."""

    if not path.startswith('/') and prefs.workdir:
        return os.path.join(prefs.workdir, path)
    return path


def make_single_zone(prefs, zonename, config):
    """Read a single zone and return a Zone object (ZoneLoadError on failure)"""

    if not config.get('file'):
        raise ZoneLoadError("no 'file' configured")
    zonefile = _resolve(prefs, config['file'])
    try:
        zone = zone_from_file(zonename, zonefile)
    except (dns.exception.DNSException, OSError) as exc_info:
        raise ZoneLoadError(str(exc_info)) from exc_info

    try:
        if config.get('dnssec', False):
            zone.init_dnssec()
            if config.get('dynamic_signing', False):
                _init_online_key(prefs, zone, config)
                zone.compact_denial = config.get('compact_denial', False)
        zone.reject_wildcard_deleg()
    except ValueError as exc_info:
        raise ZoneLoadError(str(exc_info)) from exc_info
    zone.udp_truncate_all = config.get('udp_truncate_all', False)
    zone.require_server_cookie = config.get('require_server_cookie', False)
    return zone


def _init_online_key(prefs, zone, config):
    """Load the private key for a dynamic_signing zone."""

    if not config.get('private_key'):
        raise ZoneLoadError("dynamic_signing requires private_key")
    privatekey_path = _resolve(prefs, config['private_key'])
    try:
        privatekey = load_private_key(privatekey_path)
        if not zone.get_rdataset(zone.origin, dns.rdatatype.DNSKEY):
            raise ZoneLoadError(
                "no DNSKEY at the zone apex (needed for dynamic_signing)")
        zone.init_key(privatekey)
    except (ValueError, OSError) as exc_info:
        raise ZoneLoadError(
            f"private key {privatekey_path}: {exc_info}") from exc_info


def set_server_af(prefs, address):
    """Set server's address family"""

    if address.find('.') != -1:
        prefs.server_af = 'IPv4'
    elif address.find(':') != -1:
        prefs.server_af = 'IPv6'
    else:
        raise ValueError(f"{address} isn't a valid address")


def parse_command_line(arguments: list[str]) -> tuple[Preferences, argparse.Namespace]:
    """
    Parse the command line into a template Preferences (no file I/O).
    cli_overrides holds only the options actually given, so they can be
    re-applied over the config file on every load (command line > config).
    """

    args = make_arg_parser().parse_args(arguments)
    template = Preferences(config=os.path.abspath(args.config or CONFIG_DEFAULT),
                           workdir_cli=args.workdir)
    over = template.cli_overrides
    if args.debug:
        over["debug"] = True
    if args.port is not None:
        over["port"] = args.port
    if args.server is not None:
        over["server"] = args.server
        probe = Preferences()
        set_server_af(probe, args.server)
        over["server_af"] = probe.server_af
    if args.username is not None:
        over["username"] = args.username
    if args.groupname is not None:
        over["groupname"] = args.groupname
    if args.server_af is not None:      # -4/-6 override any -s-derived family
        over["server_af"] = args.server_af
    if args.foreground:
        over["daemon"] = False
    if args.edns_udp_max is not None:
        over["edns_udp_max"] = args.edns_udp_max
    return template, args
