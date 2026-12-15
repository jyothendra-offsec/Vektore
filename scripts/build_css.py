"""Build the vendored Tailwind stylesheet with the Tailwind standalone CLI.

The app serves a committed, purged CSS at web/static/vendor/tailwind.css, so neither the
app nor CI needs Node or a network connection. Re-run this only when template classes change.

The Tailwind standalone CLI is a single binary (no Node). Download it once from
https://github.com/tailwindlabs/tailwindcss/releases (e.g. tailwindcss-windows-x64.exe) and
point VEKTORE_TAILWIND_CLI at it, or place it on PATH as `tailwindcss`.

    VEKTORE_TAILWIND_CLI=/path/to/tailwindcss.exe python scripts/build_css.py
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "src" / "vektore" / "web" / "static"
INPUT = STATIC / "src" / "tailwind.in.css"
OUTPUT = STATIC / "vendor" / "tailwind.css"
CONFIG = ROOT / "tailwind.config.js"


def main() -> int:
    cli = os.environ.get("VEKTORE_TAILWIND_CLI") or shutil.which("tailwindcss")
    if not cli:
        print(
            "Tailwind CLI not found. Set VEKTORE_TAILWIND_CLI to the standalone binary or put "
            "`tailwindcss` on PATH. See the module docstring.",
            file=sys.stderr,
        )
        return 2
    cmd = [
        cli,
        "-c",
        str(CONFIG),
        "-i",
        str(INPUT),
        "-o",
        str(OUTPUT),
        "--minify",
    ]
    print(" ".join(cmd))
    return subprocess.run(cmd, cwd=ROOT, check=False).returncode  # noqa: S603


if __name__ == "__main__":
    raise SystemExit(main())
