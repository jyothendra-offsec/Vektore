# Add a Gobuster parser

**Labels:** `good first issue`, `parser`

## What

**Gobuster** brute-forces web content paths, DNS subdomains and vhosts. Its
output lists what was found — discovered paths with status codes, or resolved
subdomains. Folding that into the engagement model attaches web-content facts to
the HTTP service they belong to, so coverage of a web host is visible alongside
everything else.

Gobuster output depends on mode (`dir`, `dns`, `vhost`) and flags. The simplest
format to target is a results file written with `-o` in quiet mode (`-q`), one
finding per line. Pick one mode to start; a follow-up can add the others.

## What to build

Follow [CONTRIBUTING.md → Add a parser](../../CONTRIBUTING.md#add-a-parser-the-30-minute-path).

1. `src/vektore/parsers/gobuster.py` — a `GobusterParser`.
   - `detect()` should recognise the Gobuster results format you targeted. The
     operator supplies the target host/URL on upload if the file itself does not
     carry it — check how uploads pass context, and keep the parser honest about
     what the file actually states.
   - `parse()` should yield, per discovered item:
     - a `FactRecord` keyed `gobuster.path` (or `web.path`) carrying the path and
       status code, attached to the right host/service via its natural-key ref,
     - a `locator` pointing at the line.
   - Only emit what the file reports. Do not infer a service is vulnerable from a
     discovered path.
2. Register `GobusterParser()` in [`parsers/__init__.py`](../../src/vektore/parsers/__init__.py).
3. `tests/test_gobuster_parser.py` — a small **synthetic** fixture and assertions.

## Acceptance criteria

- Uploading a Gobuster results file detects the parser and records web-content
  facts against the host/service.
- `uv run pytest`, `uv run ruff check .`, `uv run ruff format --check .` all pass.

## Before you code

Capture real Gobuster output from your own lab for the mode you target, sanitise
it, and build against that. State in the PR which mode and flag combination the
parser expects. Do not guess the layout.
