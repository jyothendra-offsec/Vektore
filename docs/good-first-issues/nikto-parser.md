# Add a Nikto parser

**Labels:** `good first issue`, `parser`

## What

**Nikto** scans a web server and reports misconfigurations, dangerous files,
outdated components and other findings. Ingesting its output attaches those
findings to the HTTP service in the engagement model as evidence-linked facts,
where coverage rules can reason about them.

Nikto can write structured output — `-Format xml` or `-Format json` with
`-output`. Target one of those (structured is far easier to parse reliably than
the console text). Each finding carries an id, a description, the affected URI
and often an OSVDB/reference id.

## What to build

Follow [CONTRIBUTING.md → Add a parser](../../CONTRIBUTING.md#add-a-parser-the-30-minute-path).

1. `src/vektore/parsers/nikto.py` — a `NiktoParser`.
   - `detect()` should recognise the structured Nikto format you targeted.
   - `parse()` should yield, per host scanned:
     - a `HostRecord`, and a `ServiceRecord` for the scanned web port,
     - a `FactRecord` per finding, keyed `nikto.<...>`, carrying the
       description and URI, with a `locator`.
   - **If you parse the XML format, use `defusedxml`, never the standard
     library.** Raise `ValueError` on malformed input.
   - Emit only what Nikto reports; its findings are observations, not confirmed
     vulnerabilities.
2. Register `NiktoParser()` in [`parsers/__init__.py`](../../src/vektore/parsers/__init__.py).
3. `tests/test_nikto_parser.py` — a small **synthetic** fixture and assertions on
   the host, the service and a finding fact.

## Acceptance criteria

- Uploading a structured Nikto report detects the parser and creates the host,
  the web service and the finding facts.
- `uv run pytest`, `uv run ruff check .`, `uv run ruff format --check .` all pass.

## Before you code

Run Nikto against your own lab web server with `-Format xml` (or `json`),
sanitise the output, and build against that real sample. Say in the PR which
format and Nikto version you targeted. Do not invent the structure.
