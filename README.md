# pentest-state

A self-hosted state engine for authorized penetration test engagements.

You upload the output of tools you already ran (nmap XML, NetExec,
BloodHound CE JSON). pentest-state parses it into one persistent model of
the engagement, tells you what you have not checked yet, keeps a record of
what you tried, and exports a Markdown report where every finding links to
the evidence it came from.

It never runs scans or attacks. It only ingests output you provide.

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

## Screenshot

(coming with the first UI milestone)

## Security

Engagement data lives under `./data`, one directory per engagement. The SQLite
file in each directory holds plaintext secrets: every password and hash that a
tool reported as working. Keep that directory on encrypted storage, back it up
only to encrypted media, and delete it when the engagement closes.

The server binds to localhost and has no authentication. Do not expose it on a
network. Secrets are masked in every page, listing and report; revealing one is
a deliberate action that is written to the engagement's audit log.

## Contribute

See `CONTRIBUTING.md` (coming in v0.1). A new parser or coverage rule is one
small file plus one test.

## License

Apache-2.0. See `LICENSE`.
