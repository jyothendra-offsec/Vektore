# Add a Nuclei (JSON Lines) parser

**Labels:** `good first issue`, `parser`

## What

**Nuclei** (ProjectDiscovery) runs a large template library against hosts and web
services and emits one JSON object per finding when run with `-jsonl`. Operators
run it constantly; ingesting its output would turn those findings into
evidence-linked facts on the hosts and services already in the engagement model,
and surface template matches that carry a CVE id to the offline CVE engine.

Each line is a self-contained JSON object. The fields vary by template, but a
match generally carries a template id, a severity, the matched target (host,
port, URL), and sometimes classification data including CVE ids.

## What to build

Follow [CONTRIBUTING.md → Add a parser](../../CONTRIBUTING.md#add-a-parser-the-30-minute-path).

1. `src/vektore/parsers/nuclei.py` — a `NucleiParser`.
   - `detect()` should recognise JSON-Lines Nuclei output (one JSON object per
     line with the template fields) without claiming unrelated `.jsonl` files.
   - `parse()` should read the file **line by line** (do not load it all into
     memory — set `max_bytes` only if you must), and per line yield:
     - a `HostRecord` and, where a port/URL is present, a `ServiceRecord`,
     - a `FactRecord` keyed `nuclei.<...>` (for example by severity or template
       id), with a `locator` identifying the line,
     - any CVE id from the finding, in whatever shape the CVE matcher reads.
   - Skip blank lines. Decide how to treat a single malformed line — raise, or
     skip it so the rest of the file still parses — and document your choice; a
     reviewer will discuss it with you on the PR.
2. Register `NucleiParser()` in [`parsers/__init__.py`](../../src/vektore/parsers/__init__.py).
3. `tests/test_nuclei_parser.py` — a small **synthetic** JSONL fixture and
   assertions on the records.

## Acceptance criteria

- Uploading a Nuclei `-jsonl` file detects the parser and creates hosts/services
  and facts linked to them.
- A finding with a CVE id becomes a CVE candidate offline.
- `uv run pytest`, `uv run ruff check .`, `uv run ruff format --check .` all pass.

## Before you code

Generate a real `-jsonl` run against your own lab, then sanitise it for the
fixture. Attach a sanitised sample to the issue if the field layout needs
discussion — do not invent one.
