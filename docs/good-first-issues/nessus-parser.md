# Add a Nessus (`.nessus`) parser

**Labels:** `good first issue`, `parser`

## What

Vektore ingests the output of tools an operator already ran. A lot of engagements
include a vulnerability scan from **Tenable Nessus** (and the closely related
**OpenVAS / Greenbone**, which exports a compatible `.nessus` XML). Bringing that
report into the model would feed the coverage rules and the CVE candidate engine
with findings the operator already has, instead of making them re-run work.

A `.nessus` file is XML: a `Policy` section and a `Report` of `ReportHost`
elements, each with `ReportItem` children carrying the port, protocol, service
name, plugin id, severity and (often) one or more CVE ids.

## What to build

Follow [CONTRIBUTING.md → Add a parser](../../CONTRIBUTING.md#add-a-parser-the-30-minute-path).
Three changes:

1. `src/vektore/parsers/nessus.py` — a `NessusParser` matching the `Parser`
   protocol in [`parsers/base.py`](../../src/vektore/parsers/base.py).
   - `detect()` should recognise a `.nessus` export without claiming other XML.
   - `parse()` should yield, per `ReportHost`:
     - a `HostRecord` for the host,
     - a `ServiceRecord` for each `ReportItem` port/protocol/service,
     - a `FactRecord` per reported finding, keyed `nessus.<something>` (for
       example the plugin family or a normalised severity), with a `locator`
       pointing at the item.
   - Where a `ReportItem` carries CVE ids, emit them so the offline CVE engine
     can pick them up (look at how [`bloodhound.py`](../../src/vektore/parsers/bloodhound.py)
     and the nmap parser shape facts; match whatever key the CVE matcher reads).
   - **Parse the XML with `defusedxml`, never the standard library.** Raise
     `ValueError` on malformed input.
2. Register `NessusParser()` in [`parsers/__init__.py`](../../src/vektore/parsers/__init__.py).
3. `tests/test_nessus_parser.py` — a small **synthetic** `.nessus` fixture and
   assertions on the records (host, a service, a fact, a CVE where present).

## Acceptance criteria

- Uploading a `.nessus` file through `/engagements/{slug}/upload` detects the
  parser automatically and creates hosts, services and facts.
- Findings with CVE ids become CVE candidates offline.
- `uv run pytest`, `uv run ruff check .`, `uv run ruff format --check .` all pass.

## Before you code

Build against a **real** `.nessus` export from your own lab, then sanitise it
(synthetic IPs, no client names) for the test fixture. If anything about the
format is unclear, attach a sanitised sample to the issue rather than guessing.
