# Contributing

Thanks for helping. The two most common contributions — a new parser and a new
coverage rule — are each one small file plus one test. This guide walks the
parser path end to end; it should take about half an hour.

## Setup

```
uv sync
uv run pytest
uv run ruff check .
uv run ruff format --check .
```

All of that should pass on a clean checkout. Run it again before you open a pull
request.

Load real tool output for the demo engagement and look around first:

```
uv run python scripts/demo.py
uv run uvicorn pentest_state.app:app
# http://127.0.0.1:8000/engagements/demo/missing
```

## Ground rules

- **The app never phones home.** No telemetry, no analytics, no background network
  calls, and nothing about an engagement ever leaves the machine. The one deliberate
  exception is the operator-initiated CVE data update (`python -m pentest_state.cve
  update`, or the button on the `/cve-data` page): it downloads public vulnerability
  feeds over HTTPS and sends no engagement data anywhere. All CVE matching runs
  offline against the local snapshot. A contribution that adds any other network
  call, that makes a request without the operator asking for it, or that sends
  engagement data out, will not be merged.
- **Never commit real engagement or client data.** Test fixtures are synthetic,
  or real *published* samples with a clear license (see
  `tests/fixtures/third_party/`). Lab files you are still sanitising go in
  `incoming/`, which is git-ignored.
- **Do not guess a tool's output format.** Build a parser against a real sample
  of that tool's output. If you do not have one, open an issue and attach a
  sanitised sample or the exact command that produces it, rather than inventing
  one.

## Add a parser (the 30-minute path)

A parser reads one tool's output file and yields records. It never touches the
database — the ingest service resolves records to rows, checks scope, and writes
provenance. You only describe what the file says.

### 1. Write the parser — one file

Create `src/pentest_state/parsers/<tool>.py`. A parser is any object matching the
`Parser` protocol in `parsers/base.py`:

```python
from collections.abc import Iterator
from pathlib import Path

from pentest_state.parsers.base import FactRecord, HostRecord, HostRef, Record


class MyToolParser:
    name = "mytool"
    # Optional: a tighter upload cap than the server default, for formats held in memory.
    # max_bytes = 10 * 1024 * 1024

    def detect(self, filename: str, head: bytes) -> bool:
        """True if this parser handles a file with this name and these first bytes."""
        return head.startswith(b"MYTOOL ")

    def parse(self, path: Path) -> Iterator[Record]:
        """Yield records. Raise ValueError on malformed input."""
        for line in path.read_text().splitlines():
            ip, _, detail = line.partition(" ")
            yield HostRecord(ip=ip, locator=line)
            yield FactRecord(entity=HostRef(ip=ip), key="mytool.detail", value=detail, locator=line)
```

The record types live in `parsers/base.py`: `HostRecord`, `ServiceRecord`,
`FactRecord`, `DomainRecord`, `AccountRecord`, `CredentialRecord`,
`AttemptRecord`. Records reference entities by natural key (`HostRef`,
`ServiceRef`, …), never by database id. Every record carries a `locator` — a
line number, an xpath, a byte offset — so a finding can point back to the exact
place in the file.

Rules that matter:

- A fact `key` is dotted lowercase, e.g. `smb.signing_required` or
  `mytool.detail`. New keys need no migration; the rule matcher compares their
  JSON values.
- Only emit what the tool actually reported. Do not infer a host is down, or a
  port closed, unless the output says so.
- Parse XML with `defusedxml`, never the standard library's XML modules.

### 2. Register it — one line

Add it to `BUILTIN` in `src/pentest_state/parsers/__init__.py`:

```python
from pentest_state.parsers.mytool import MyToolParser

BUILTIN: list[Parser] = [NmapXmlParser(), MyToolParser()]
```

`detect()` is tried against each registered parser on upload, so make yours
specific enough not to claim another tool's files.

### 3. Test it — one file

Create `tests/test_mytool_parser.py`. Put a real, small sample under
`tests/fixtures/` (synthetic, or published with a license) and assert on the
records:

```python
from pathlib import Path

from pentest_state.parsers.mytool import MyToolParser


def test_parses_a_host_and_a_fact(tmp_path: Path) -> None:
    sample = tmp_path / "scan.txt"
    sample.write_text("MYTOOL header\n10.0.0.5 open\n")
    records = list(MyToolParser().parse(sample))
    hosts = [r for r in records if r.type == "host"]
    assert [h.ip for h in hosts] == ["10.0.0.5"]
```

See `tests/test_nmap_parser.py` for a fuller example, including fixtures and
locators.

Run `uv run pytest tests/test_mytool_parser.py`, then the full suite, ruff check
and ruff format. That is the whole path.

## Add a coverage or weakness rule

A rule is one YAML file in `src/pentest_state/rules/builtin/` plus one test. No
code runs from YAML — a rule may only use the fixed predicate set in
`rules/predicates.py`.

```yaml
id: my-check-unchecked          # kebab-case, unique
title: Thing not yet checked
scope: host                     # host | service | engagement | credential | principal | domain
kind: coverage                  # coverage (not-yet-done) or weakness (observed risk)
when:
  - host.has_open_port: 445
  - host.lacks_fact: smb.signing_required
advice: What to do next, in one or two sentences.
command: nxc smb {host} --gen-relay-list relay.txt   # optional; placeholders are shell-quoted
tags: [smb]
```

Available predicates are named `<scope>.<check>` — for example
`host.has_open_port`, `host.lacks_fact`, `host.fact_equals`,
`service.port_in`, `engagement.lacks_evidence_from`,
`credential.untested_against_open_port`, `principal.failed_logins_within`. A rule
of a given scope may use only predicates of that scope. If you need a new check,
add one function to `rules/predicates.py`.

Never put a secret in a `command`; use the `<password>` placeholder. Values
substituted into a command are shell-quoted, and values with control characters
are dropped.

Add `tests/test_rule_<id>.py` that builds a minimal set of records, runs the
matcher, and asserts the rule fires (and does not fire when the fact is present).
See `tests/test_rule_matcher.py`.

## Commits and pull requests

- Small, imperative commits, one change each: "Add a NetExec parser", not "wip".
- Keep the full suite, ruff check, and ruff format green.
- Describe what the change does and, for a parser, which tool and version of its
  output you built it against.
