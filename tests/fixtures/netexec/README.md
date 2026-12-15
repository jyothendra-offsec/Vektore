# Test data: NetExec (nxc) text logs

These logs are **synthetic**, constructed to match the NetExec columnar output format as
documented on the official NetExec wiki (https://www.netexec.wiki/, Apache-2.0 wiki repo).
They are **not** captures from a real run and have not been validated against a real
`--log` file or `script` capture. Before relying on this parser in an engagement, confirm
the format against a real NetExec capture and adjust the fixtures and parser if they drift.

No real engagement data is present; hosts, domains, users and secrets are invented.

| File | What it exercises |
|---|---|
| `smb_sweep.log` | Host discovery `[*]` lines with name/domain/signing/SMBv1 |
| `smb_auth.log` | `[+]` success (password + NTLM hash, Pwn3d!) and `[-]` failures (STATUS_LOGON_FAILURE, STATUS_ACCOUNT_DISABLED); contains ANSI colour codes |
| `smb_shares.log` | A share-enumeration block (header/separator + share rows) |
| `multi_protocol.log` | SMB, LDAP, WINRM, RDP lines, plus a non-columnar banner line that is skipped |
