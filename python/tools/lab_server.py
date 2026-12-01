"""Start one synthetic lab fixture so the scanner can be exercised safely.

Every scenario in `tests/fixture_server.py` is a loopback HTTP server that
imitates a specific PHP or WordPress condition. Nothing here is a real
vulnerable host: the responses are synthetic and no public target is contacted.

    python3 tools/lab_server.py --list
    python3 tools/lab_server.py --scenario wordpress_vulnerable

The command prints the loopback URL to scan, for example:

    ./php2SFScan http://127.0.0.1:43217/ --authorized --allow-private
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tests.fixture_server import FixtureServer  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run one synthetic lab fixture (loopback only)."
    )
    parser.add_argument("--scenario", default="clean", help="fixture scenario name")
    parser.add_argument("--list", action="store_true", help="list fixture scenarios and exit")
    args = parser.parse_args()

    if args.list:
        from tests.fixture_server import FixtureHandler  # noqa: F401

        for name in sorted(FixtureServer.SERVER_BANNERS):
            print(name)
        return 0

    server = FixtureServer(args.scenario).start()
    print(f"scenario: {args.scenario}", flush=True)
    print(f"target:   {server.url}", flush=True)
    print("synthetic lab fixture - not a real vulnerability", flush=True)
    print("press Ctrl-C to stop", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nstopped", flush=True)
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
