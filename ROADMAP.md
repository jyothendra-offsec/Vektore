# Roadmap

Vektore ingests nmap XML, NetExec and BloodHound CE output, builds one engagement
model, computes ranked attack paths to high-value targets, flags coverage gaps, keeps
an attempts ledger, matches CVEs offline, and exports Markdown and PDF reports.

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
- **Gobuster / Nikto** — fold web content discovery and web-server findings into host and
  service facts.

See [docs/good-first-issues/](docs/good-first-issues/) for drafts of several of these.

### Deeper attack paths

- **Native BloodHound ACL edges** — parse SharpHound/BloodHound CE ACLs (GenericAll,
  ForceChangePassword, AddMember, AdminTo…) into traversable edges so Active Directory
  attack paths join the credential and CVE paths already modelled.
- **Cloud attack paths** — AWS and Azure identity and resource relationships as path edges.
- **Web-application attack paths** — chain web findings (auth bypass, SSRF, upload) into
  the same entry-to-target model.

### Collaboration & integration

- **Real-time collaboration** — let more than one tester work a single engagement at once,
  with live updates, while keeping the self-hosted, local-first posture.
- **CI/CD-friendly API** — drive ingestion and path queries from a pipeline for continuous
  internal assessments.

## Shipped

- **Attack-path engine** — ranked entry-to-target paths over credentials, validations, CVE
  candidates and same-subnet reachability, with an interactive graph overlay.
- **Credential pivot chains**, **offline CVE matching**, **coverage rules**, **attempts
  ledger**, **scope quarantine**, **dashboard & timeline**, and **Markdown/PDF reports**.

## Not planned

- Running scans, exploits or attacks of any kind. Vektore only ever ingests output you
  provide.
- Any phone-home, telemetry or analytics. The one network action is the operator-initiated
  CVE data download, and it is off by default.

## Contributing to the roadmap

A new parser or coverage rule is one small file plus one test — see
[CONTRIBUTING.md](CONTRIBUTING.md). If you want to pick up one of the items above, or
propose another, start a discussion so we can agree on the shape before you build it.
