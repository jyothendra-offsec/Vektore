"""Command line for the CVE snapshot: ``python -m vektore.cve update|status``."""

import argparse
import sys

from vektore.config import get_settings
from vektore.cve import build


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m vektore.cve")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("update", help="download fresh feeds and rebuild the lookup tables")
    sub.add_parser("status", help="show snapshot dates and staleness warnings")
    args = parser.parse_args(argv)

    data_dir = get_settings().data_dir

    if args.command == "update":
        result = build.update(data_dir)
        print(result.summary())
        return 0
    if args.command == "status":
        result = build.status(data_dir)
        print(result.summary())
        return 1 if (not result.exists or result.any_stale) else 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
