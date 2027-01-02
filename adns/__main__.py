"""
Entrypoint for the adns-server console script.
"""

import sys

from adns.config import ServerContext, load_config, parse_command_line
from adns.check import run_check
from adns.log import init_logging
from adns.server import setup_server, run_event_loop


def main():
    """Parse arguments, load zones, and run the server event loop."""
    template, args = parse_command_line(sys.argv[1:])
    print(f"Reading config from: {template.config}")
    if args.check:
        sys.exit(run_check(template))
    result = load_config(template)
    for warning in result.warnings:
        print(f"warning: {warning}")
    if not result.ok:
        for line in result.errors:
            print(f"error: {line}")
        sys.exit(1)
    ctx = ServerContext(prefs=result.prefs, zonedict=result.zonedict)
    init_logging(ctx.prefs)
    setup_server(ctx)
    run_event_loop(ctx)


if __name__ == '__main__':
    main()
