# Roadmap

pentest-state is at v0.1. It ingests nmap XML, NetExec and BloodHound CE output,
builds one engagement model, flags coverage gaps, keeps an attempts ledger, matches
CVEs offline, and exports Markdown and PDF reports.

This file lists what is planned next. It is a direction, not a commitment, and the
order can change. Everything here keeps the project's rules: it ingests output the
operator already produced, it never runs scans or attacks, and it stays local with no
telemetry. Discussion and proposals are welcome — open a discussion or an issue.

## Planned

### More importers

- **Nuclei parser** — ingest `nuclei -jsonl` output as findings and facts, linked to the
  hosts and services already in the model.
- **Nessus / OpenVAS import** — read `.nessus` XML and OpenVAS reports so existing vuln
  scans feed coverage and the CVE candidate engine.
- **Burp Suite import** — ingest Burp issue exports to bring web findings into the same
  evidence-linked model.

### Collaboration

- **Real-time collaboration** — let more than one tester work a single engagement at once,
  with live updates, while keeping the self-hosted, local-first posture.

## Not planned

- Running scans, exploits or attacks of any kind. pentest-state only ever ingests output
  you provide.
- Any phone-home, telemetry or analytics. The one network action is the operator-initiated
  CVE data download, and it is off by default.

## Contributing to the roadmap

A new parser or coverage rule is one small file plus one test — see
[CONTRIBUTING.md](CONTRIBUTING.md). If you want to pick up one of the items above, or
propose another, start a discussion so we can agree on the shape before you build it.
