```
                   _            _            _        _
 _ __   ___ _ __ | |_ ___  ___| |_      ___| |_ __ _| |_ ___
| '_ \ / _ \ '_ \| __/ _ \/ __| __|___ / __| __/ _` | __/ _ \
| |_) |  __/ | | | ||  __/\__ \ ||___| \__ \ || (_| | ||  __/
| .__/ \___|_| |_|\__\___||___/\__|    |___/\__\__,_|\__\___|
|_|        engagement state for authorized pentests
```

[![CI](https://github.com/jyothendra-offsec/pentest-state/actions/workflows/ci.yml/badge.svg)](https://github.com/jyothendra-offsec/pentest-state/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-307%20passing-brightgreen)](tests/)

A self-hosted state engine for authorized penetration test engagements.

You upload the output of tools you already ran (nmap XML, NetExec,
BloodHound CE JSON). pentest-state parses it into one persistent model of
the engagement, tells you what you have not checked yet, keeps a record of
what you tried, matches CVEs offline, and exports Markdown and PDF reports
where every finding links to the evidence it came from.

It never runs scans or attacks. It only ingests output you provide.

## Features

- 📥 **Ingest, don't scan** — nmap XML, NetExec and BloodHound CE output parse into
  one model. pentest-state never touches the target.
- 🧩 **One engagement model** — hosts, services, accounts, domains, credentials and
  typed facts, each linked to the evidence it came from.
- 🕸️ **Interactive graph** — explore the engagement as a network (Cytoscape): hosts,
  domains, services, credentials and admin-access edges, with filters and layouts.
- 🔑 **Credential pivot chains** — walks validated credentials across hosts to surface
  lateral-movement paths, flagging those that reach a DC or admin.
- 🎯 **Offline CVE matching** — matches service CPEs against a local snapshot (CISA KEV,
  EPSS, NVD, Exploit-DB) with low / medium / confirmed confidence tiers.
- 🧪 **Coverage rules** — YAML rules flag what you have not checked yet, with the exact
  command to run next.
- 📒 **Attempts ledger** — a record of what was tried and the result.
- 🛡️ **Scope guard** — out-of-scope data is quarantined for review, never silently mixed in.
- 📊 **Dashboard & timeline** — summary cards, coverage progress, recent activity, and a
  timeline of the engagement's progression.
- 📄 **Reports** — Markdown and print-ready PDF, with masked secrets and evidence links.
- 🔒 **Local-first** — everything runs on your machine; no telemetry, no analytics. The
  only network action is an operator-initiated CVE data download, off by default.

## Screenshots

All taken from the bundled demo engagement (synthetic nmap fixtures).

| Dashboard | Engagement graph |
|---|---|
| ![Dashboard](docs/img/dashboard.png) | ![Engagement graph](docs/img/graph.png) |

| Coverage & risks | Report (PDF layout) |
|---|---|
| ![Coverage and risks](docs/img/coverage.png) | ![Report](docs/img/report.png) |

## Authorized use only

This is a tool for penetration tests you are authorized to perform. Use it only
for engagements you have written permission to carry out, and handle the data it
stores under the terms of that engagement. It stores recovered secrets in
plaintext — see [SECURITY.md](SECURITY.md).

## Run

```
docker compose up
```

Then open http://127.0.0.1:8000.

Without Docker:

```
uv sync
uv run uvicorn pentest_state.app:app
```

Data is stored under `./data` (or `PENTEST_STATE_DATA`), one directory per
engagement. Nothing leaves your machine.

## Try it with sample data

Build a `demo` engagement from the bundled nmap fixtures, then open its dashboard:

```
uv run python scripts/demo.py
uv run uvicorn pentest_state.app:app
# http://127.0.0.1:8000/engagements/demo
```

The fixtures are real, published nmap output and contain no engagement data.

## Security

Engagement data lives under `./data`, one directory per engagement. The SQLite
file in each directory holds plaintext secrets: every password and hash that a
tool reported as working. Keep that directory on encrypted storage, back it up
only to encrypted media, and delete it when the engagement closes.

The server binds to localhost and has no authentication. Do not expose it on a
network. Secrets are masked in every page, listing and report; revealing one is
a deliberate action that is written to the engagement's audit log.

## Contribute

See [CONTRIBUTING.md](CONTRIBUTING.md). A new parser or coverage rule is one
small file plus one test. Where the project is headed next is in [ROADMAP.md](ROADMAP.md).

## Questions?

Have a question, an idea, or want to propose a parser or rule? Start a
[discussion](https://github.com/jyothendra-offsec/pentest-state/discussions).

## License

Apache-2.0. See `LICENSE`.
