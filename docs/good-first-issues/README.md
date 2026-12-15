# Good first issues

Drafts for newcomer-friendly issues. Each is a new **parser** — the most
self-contained contribution Vektore takes: one file under
`src/vektore/parsers/`, one line in `parsers/__init__.py`, one test file. The
full walkthrough is in [CONTRIBUTING.md](../../CONTRIBUTING.md#add-a-parser-the-30-minute-path).

These are drafts kept in the repo, not issues on a tracker yet. To adopt one,
copy its body into a new GitHub issue and label it `good first issue` +
`parser`.

| Draft | Tool | Output format |
|---|---|---|
| [nessus-parser.md](nessus-parser.md) | Tenable Nessus / OpenVAS | `.nessus` XML export |
| [nuclei-parser.md](nuclei-parser.md) | ProjectDiscovery Nuclei | JSON Lines (`-jsonl`) |
| [gobuster-parser.md](gobuster-parser.md) | Gobuster | content/DNS/vhost enumeration output |
| [nikto-parser.md](nikto-parser.md) | Nikto | web-server scan report |

## One rule before you start

**Do not guess the output format.** Build the parser against a real sample of
the tool's output, from your own lab. If you open the issue, attach a
**sanitised** sample (synthetic hosts, no client data) or paste the exact
command that produces the format you targeted, so a reviewer can check it. Never
commit real engagement data, and never fabricate a sample you have not seen the
tool produce.
