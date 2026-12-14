"""Build a throwaway demo engagement from the committed nmap fixtures.

Run it, then start the server and open the coverage page:

    uv run python scripts/demo.py
    uv run uvicorn pentest_state.app:app
    # http://127.0.0.1:8000/engagements/demo/missing

The fixtures under tests/fixtures/third_party/python-libnmap/ are real, published
nmap output (Ronald Bister, Apache-2.0) and contain no engagement data. This script
only replays them through the normal upload path; it never fabricates tool output.

By default it writes to ./data (same place the server reads from). Pass a directory
to write somewhere else, e.g. `uv run python scripts/demo.py /tmp/demo-data`.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from pentest_state.app import create_app
from pentest_state.config import Settings

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "third_party" / "python-libnmap"
SLUG = "demo"
# A wide scope so every fixture host (172.28.1.3, 127.0.0.1, 10.1.1.1) is in scope.
SCOPE = ["172.28.0.0/16", "127.0.0.0/8", "10.1.1.0/24"]
UPLOADS = ["dionaea_scan.xml", "1_hosts_banner_ports.xml", "1_hosts_down.xml"]


def main() -> int:
    data_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "data"
    engagement_dir = data_dir / SLUG
    if engagement_dir.exists():
        shutil.rmtree(engagement_dir)

    client = TestClient(create_app(Settings(data_dir=data_dir)), base_url="http://localhost")
    created = client.post(
        "/api/engagements", json={"slug": SLUG, "name": "Demo engagement", "scope": SCOPE}
    )
    if created.status_code != 201:
        print(f"could not create engagement: {created.status_code} {created.text}")
        return 1

    for name in UPLOADS:
        path = FIXTURES / name
        response = client.post(
            f"/api/engagements/{SLUG}/uploads",
            files={"file": (name, path.read_bytes(), "application/xml")},
        )
        print(f"{name}: {response.status_code} {response.json() if response.content else ''}")

    print(f"\nDemo engagement written to {engagement_dir}")
    print("Start the server and open the coverage page:")
    print("  uv run uvicorn pentest_state.app:app")
    print(f"  http://127.0.0.1:8000/engagements/{SLUG}/missing")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
