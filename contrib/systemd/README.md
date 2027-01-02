# Running adns-server under systemd

`adns-server.service` is a sample systemd unit. It starts the server at boot,
supports `systemctl start`/`stop`/`restart`/`reload`, and restarts it if it
exits with an error. It needs systemd 240 or later (`Type=exec`), so it works
on RHEL/Rocky/Alma 9 and later, Fedora, Debian 11 and later, and Ubuntu 20.04
and later.

The unit runs the server in the foreground (`-f`) as an unprivileged `adns`
user. Instead of starting as root and dropping privileges, it grants the
process only `CAP_NET_BIND_SERVICE`, so it can bind port 53. It also sandboxes
the process; the server only reads files, so the file system is read-only to
it.

## Installation

The paths below match the unit file. If you use other paths, edit
`ExecStart=` to match.

1. Create the service user:

   ```
   useradd --system --no-create-home --shell /usr/sbin/nologin adns
   ```

2. Install adns-server in a venv at `/opt/adns`:

   ```
   python3 -m venv /opt/adns
   /opt/adns/bin/pip install git+https://github.com/shuque/adns_server.git
   ```

3. Put the configuration, zones and keys under `/usr/local/etc/adns`, readable
   by the `adns` group but not writable by it:

   ```
   mkdir -p /usr/local/etc/adns/zones
   # ... copy adnsconfig.yaml, zone files and private keys into place ...
   chown -R root:adns /usr/local/etc/adns
   chmod -R u=rwX,g=rX,o= /usr/local/etc/adns
   ```

   In `adnsconfig.yaml`, use absolute paths for zone files and keys, or set
   `workdir: /usr/local/etc/adns` and use paths relative to it. Don't set
   `user` or `group`: the unit already runs the server as `adns`, and the
   server only drops privileges when started as root. Leave `port` unset (or
   53).

4. Install and start the unit:

   ```
   cp adns-server.service /etc/systemd/system/
   systemctl daemon-reload
   systemctl enable --now adns-server
   ```

## Operation

| Command | Effect |
|---|---|
| `systemctl start adns-server` | start the server |
| `systemctl stop adns-server` | stop it (SIGTERM) |
| `systemctl restart adns-server` | stop and start |
| `systemctl reload adns-server` | check the config (`adns-server -t`), then re-read the config and zone files (SIGHUP) without a restart |
| `systemctl status adns-server` | show state and recent log lines |
| `journalctl -u adns-server` | the server's log |

To change settings without editing the installed unit, use
`systemctl edit adns-server` to create a drop-in override, e.g. to change
`ExecStart=` (clear it first with an empty `ExecStart=` line).

### Failures and restarts

If the server exits with an error, systemd restarts it after 5 seconds. After
5 failures within 2 minutes it stops trying and leaves the unit in the failed
state; fix the cause, then `systemctl reset-failed adns-server` and start it
again.

The unit runs `adns-server -t` before starting (`ExecStartPre=`) and before
each reload (the first `ExecReload=` line). If a zone or config error is
found, `systemctl start` fails, or `systemctl reload` fails without sending
SIGHUP; the errors are in `journalctl -u adns-server`. The running server is not affected by a failed
reload check. A reload that fails after the check (e.g. a file changed in
between) is logged and the server keeps serving the previous configuration;
it does not exit.

Since the unit already runs as the `adns` user, `-t` checks as that user, the
same identity the server reloads as. To check by hand before editing in
place, run `adns-server -t -c /usr/local/etc/adns/adnsconfig.yaml` as the
`adns` user, e.g. with `sudo -u adns`.
