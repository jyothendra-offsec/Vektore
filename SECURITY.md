# Security

## Authorized use only

pentest-state is a record-keeping tool for penetration tests you are authorized
to perform. It stores the output of security tools and the secrets those tools
recover. Use it only for engagements you have written permission to carry out,
and handle the data under the terms of that engagement.

pentest-state never scans, connects to, or attacks any target. It only reads
files you give it.

## What the data holds

Each engagement is one directory under `./data` (or `PENTEST_STATE_DATA`):

- a SQLite database with the parsed model of the engagement, and
- an `evidence/` directory holding the raw files you uploaded, named by their
  SHA-256.

The database holds **plaintext secrets**: every password and hash that a tool
reported as working. Failed-attempt secrets are never stored. Treat the whole
`data` directory as secret material:

- keep it on encrypted storage;
- back it up only to encrypted media;
- delete it when the engagement closes.

Secrets are masked in every page, listing, and report. Revealing one in clear is
a deliberate action (a POST), and every reveal and every evidence download is
written to the engagement's audit log.

## Running it safely

- The server binds to `127.0.0.1` by default and has **no authentication**. Do
  not bind it to a public interface or put it behind a proxy that exposes it.
- Cross-origin mutating requests are rejected, responses carry a strict
  `Content-Security-Policy`, and the trusted-host list is enforced.
- Run it on the machine you control for the engagement, not on shared
  infrastructure.

## Reporting a vulnerability

If you find a security problem in pentest-state itself, please report it through
GitHub's private vulnerability reporting on this repository (the **Report a
vulnerability** button under the **Security** tab) rather than opening a public
issue. Give enough detail to reproduce it. There is no email contact for
security reports; use the private advisory so the report stays confidential. We
will acknowledge it and work with you on a fix before any public disclosure.
