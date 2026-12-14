# Third-party test data: python-libnmap

Real nmap XML output used as parser fixtures.

- Source: https://github.com/savon-noir/python-libnmap (directory `libnmap/test/files/`)
- Copyright: Ronald Bister
- License: Apache License, Version 2.0 (see the repository's LICENSE file)

Files:

| File | Scan | What it exercises |
|---|---|---|
| `dionaea_scan.xml` | `nmap -sV -O -p 1-65535 --script default,safe --traceroute` against one honeypot | DOCTYPE, hosthint, MAC address, OS match, host and port NSE scripts, vulners tables, traceroute hop |
| `1_hosts_banner_ports.xml` | `nmap -sV -p 22,25,80,443` | Open and closed ports with service banners |
| `1_hosts_down.xml` | `nmap` default ports | A host that answered but had every port filtered |

The files are unmodified. They contain no data from any real engagement.
