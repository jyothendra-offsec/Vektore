<div align="center">

<img src="src/vektore/web/static/vektore-logo.svg" alt="Vektore" width="240">

**Full-network attack path engine for authorized penetration tests.**

BloodHound showed you Active Directory attack paths.
Vektore shows you the whole engagement.

[![CI](https://github.com/jyothendra-offsec/vektore/actions/workflows/ci.yml/badge.svg)](https://github.com/jyothendra-offsec/vektore/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-328%20passing-brightgreen)](tests/)

</div>

---

Vektore is a self-hosted engine for authorized penetration tests. You upload the
output of tools you already ran — nmap XML, NetExec, BloodHound CE — and Vektore
parses it into **one persistent model of the engagement**, then computes **ranked
attack paths** from where you stand to the targets that matter: domain controllers,
admin-access hosts, and hosts with a confirmed CVE.

It never runs scans or attacks. It only ingests output you provide.

## Before and after

**Before** — your engagement state lives in a dozen terminal tabs, a scratch file of
creds, an nmap folder, a BloodHound instance, and your head. "Can I reach the DC from
here?" means re-deriving it by hand every time.

**After** — one model. Every host, service, account, credential and CVE is linked to
the evidence it came from, and Vektore walks the graph for you: *"with the credential
you captured on the workstation, you can loot a domain user and validate on the DC —
four hops."* Shown as a ranked list and highlighted on an interactive graph.

## Attack paths

The core of Vektore. It builds a weighted directed graph from the engagement's real
links and runs a shortest-path search from the tester's entry point to each high-value
target, ranked fewest hops first.

- **Held credentials** are entry points; **looted credentials** (an account located on
  a host) are reached only by compromising that host first — so multi-hop pivots surface
  as full paths, not shortcuts.
- **CVE candidates** become exploitation edges, weighted by confidence tier.
- **Same-subnet reachability** gates pivoting between hosts.
- Each path lists its steps — *holds credential → validates on → loots credential from →
  validates on* — and highlights on the graph in one click.

![Attack graph with a highlighted path to the domain controller](docs/img/graph.png)

## Features

- 🎯 **Attack-path engine** — ranked entry-to-target paths (DC, admin, confirmed CVE) over
  credentials, validations, CVEs and reachability, recomputed on every upload.
- 🕸️ **Interactive attack graph** — explore the engagement as a network (Cytoscape) with
  node shapes per kind, DC/CVE markers, filters, layouts, and a path overlay.
- 📥 **Ingest, don't scan** — nmap XML, NetExec and BloodHound CE output parse into one
  model. Vektore never touches the target.
- 🧩 **One engagement model** — hosts, services, accounts, domains, credentials and typed
  facts, each linked to the evidence it came from.
- 🔑 **Credential pivot chains** — walks validated credentials across hosts, flagging those
  that reach a DC or gain admin.
- 🎯 **Offline CVE matching** — service CPEs matched against a local snapshot (CISA KEV,
  EPSS, NVD, Exploit-DB) with low / medium / confirmed tiers.
- 🧪 **Coverage rules** — YAML rules flag what you have not checked yet, with the exact
  command to run next.
- 📒 **Attempts ledger** — a record of what was tried and the result.
- 🛡️ **Scope guard** — out-of-scope data is quarantined for review, never silently mixed in.
- 📊 **Dashboard & timeline** — stat cards, coverage progress, riskiest hosts, recent
  activity, and a timeline of the engagement's progression.
- 📄 **Reports** — Markdown and print-ready PDF, with masked secrets and evidence links.
- 🔒 **Local-first** — everything runs on your machine; no telemetry, no analytics. Assets
  are vendored, so it works fully offline. The only network action is an operator-initiated
  CVE data download, off by default.

## Screenshots

| Dashboard | Attack paths |
|---|---|
| ![Dashboard](docs/img/dashboard.png) | ![Attack paths](docs/img/paths.png) |

| Coverage & risks | Report |
|---|---|
| ![Coverage and risks](docs/img/coverage.png) | ![Report](docs/img/report.png) |

The attack-path and graph screenshots use a small synthetic AD lab; coverage uses the
bundled nmap demo. No real engagement data.

## Authorized use only

This is a tool for penetration tests you are authorized to perform. Use it only for
engagements you have written permission to carry out, and handle the data it stores under
the terms of that engagement. It stores recovered secrets in plaintext — see
[SECURITY.md](SECURITY.md).

## Run

```
docker compose up
```

Then open http://127.0.0.1:8000.

Without Docker:

```
uv sync
uv run uvicorn vektore.app:app
```

Data is stored under `./data` (or `VEKTORE_DATA`), one directory per engagement. Nothing
leaves your machine.

## Try it with sample data

Build a `demo` engagement from the bundled nmap fixtures, then open its dashboard:

```
uv run python scripts/demo.py
uv run uvicorn vektore.app:app
# http://127.0.0.1:8000/engagements/demo
```

The fixtures are real, published nmap output and contain no engagement data.

## Architecture

A FastAPI app over a per-engagement SQLite database (SQLAlchemy 2 + Alembic, WAL). Parsers
turn tool output into evidence-linked facts; a rules engine (YAML) derives coverage gaps and
weaknesses; the CVE engine matches CPEs against a shared local snapshot; and the `vektore.paths`
module builds the weighted graph and computes ranked attack paths. The UI is server-rendered
Jinja with a dark Tailwind theme, Alpine (CSP build) for interactivity, and Cytoscape for the
graph — all vendored, under a strict `default-src 'self'` CSP. The server binds to 127.0.0.1
and has no authentication by design.

## Supported formats

**Now:** nmap XML, BloodHound CE, NetExec. **More coming** (see [ROADMAP.md](ROADMAP.md)):
Nessus, Nuclei, Burp, and native BloodHound ACL attack edges.

## Contribute

See [CONTRIBUTING.md](CONTRIBUTING.md). A new parser or coverage rule is one small file plus
one test. Good first issues are under [docs/good-first-issues/](docs/good-first-issues/), and
where the project is headed next is in [ROADMAP.md](ROADMAP.md).

## License

Apache-2.0. See `LICENSE`.
