# Design

pentest-state ingests output from tools a pentester already ran and keeps
one persistent model of an engagement. It never runs tools itself.

## Decisions

| Topic | Decision | Why |
|---|---|---|
| Engagement storage | One SQLite file per engagement under `data/<slug>/engagement.db`, WAL mode | Clean per-client archival and deletion. No `engagement_id` column anywhere. |
| Engagement list | Directory scan of the data dir; metadata in a one-row `engagement` table inside each DB | No extra registry to keep in sync. |
| Evidence | Raw uploads stored as `data/<slug>/evidence/<sha256>`; original filename kept only as a DB column | Deduplication by content, and uploaded names never become paths. |
| Facts | One `facts` table: entity type, entity id, key (`smb.signing`), JSON value, evidence id, locator | New fact kinds need no migration. Rules compare typed values. |
| Host identity | Keyed by IP. FQDN and NetBIOS names stored as aliases. Name-only hosts (from BloodHound) merge with IP hosts when an alias matches | nmap and NetExec speak IPs, BloodHound speaks names. |
| Scope guard | Out-of-scope entities go to a `quarantine` table with their evidence; a review page admits or discards them | Nothing silently enters the model. |
| Scope entries | An engagement must have at least one entry. CIDR entries constrain IPs; domain entries constrain names. A dimension with no entries is unconstrained: a CIDR-only scope quarantines out-of-range hosts but admits every directory object, and a domain-only scope admits every IP | Most engagements start with an IP range and learn the domain later. Forcing both up front would quarantine the first BloodHound import. |
| Domain matching | A domain entry matches only that exact name (`corp.example` matches `corp.example`, not `dc01.corp.example`). To include a subtree the operator types a wildcard, `*.corp.example`, which matches the apex and every name under it. Admitting an IP adds its `/32` (or `/128` for IPv6) | Exact by default keeps admitting a host or domain from silently widening scope to a whole subtree; the wildcard makes widening a deliberate choice. |
| Observations | Facts, services and hosts record `observed_at`, taken from the tool output when it has a timestamp and otherwise the upload time. Current state is the newest observation, not the last upload | Testers upload files out of order. |
| Parsers | A parser declares `name`, `detect()` and `parse()`; `parse()` yields records that reference entities by natural key. `services/ingest.py` resolves keys to ids and writes provenance | A parser is one file plus one test and never touches the database. |
| Attempts | `result` is `success`, `fail` or `untested`; `source` is `parsed` or `user` | NetExec results feed the ledger; users add the rest by hand. |
| Rules | YAML files evaluated by a fixed set of predicates in `rules/predicates.py`. No eval, no code in YAML. A rule names a `scope` (the entity it runs over: host, service, engagement, credential, domain or principal) and a `kind` (coverage = not yet checked, weakness = a risk observed) | A rule is one YAML file plus one test. A predicate is one function. |
| Attempts ledger | The ledger records every try: parsed from tool output (source=parsed) or entered by hand (source=user). A manual entry never carries a secret | The ledger shows what was tried without storing failed guesses. |
| Waivers | A finding can be set aside as done-elsewhere or not-applicable, with a reason. Findings are recomputed each run, so a waiver is matched by rule id, entity type and a stable entity reference | Waived findings are dropped from the report and recorded in the audit log. |
| Report | Markdown export of confirmed weaknesses that are not waived, each linking to the evidence that triggered it. Coverage gaps stay on the live page. Secrets are masked; waived items are listed with their reason | The report is the shareable artifact; the live tool is where you work. |
| Audit log | Credential reveals, scope admissions, discards and waivers are written to an append-only audit table. Secrets are never written to it | A record of sensitive actions, kept locally. |
| Admit from quarantine | Admitting adds a scope entry, then replays every pending quarantine record against the wider scope: records now in scope are ingested, the rest are re-quarantined | One action both widens scope and brings in what was held back. |
| Principals | The lockout rule runs over principals: login identities (username, domain) taken from the attempt ledger, so it works from NetExec output alone without a BloodHound import | Failed logins never create directory accounts. |
| Network exposure | Binds `127.0.0.1` by default. Compose publishes `127.0.0.1:8000` only. Trusted-host allowlist and an Origin check on mutating requests | Single-user local tool without authentication. |

## Layout

```
src/pentest_state/
  app.py        FastAPI factory
  config.py     settings from PENTEST_STATE_* environment variables
  security.py   Origin check middleware
  storage/      models, per-engagement engine registry, evidence store
  storage/migrations/  Alembic migrations, applied per engagement file on first open
  parsers/      parser SDK and parsers
  rules/        rule loader, matcher, built-in YAML rules
  services/     ingest, scope, merge, report
  web/          routers and templates
tests/
  fixtures/     synthetic samples only
```
