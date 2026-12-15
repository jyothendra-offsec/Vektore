# CVE data fixtures

Trimmed **real excerpts** from the public vulnerability-data feeds that the CVE
candidate engine (`pentest_state.cve`) ingests. They were cut down from genuine
downloads so the parsers are tested against the real on-the-wire shapes, not an
invented schema. CI never downloads anything — these files stand in for the
feeds, and the update command's network layer is mocked in tests.

Each file keeps a handful of entries, chosen so the same CVEs
(`CVE-2021-41773`, `CVE-2021-44228`) appear across feeds and exercise exact
versions, version ranges, KEV listing, EPSS scores, and a public exploit.

| File | Source feed | Upstream URL | License / terms |
|---|---|---|---|
| `kev.json` | CISA Known Exploited Vulnerabilities catalog | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | U.S. Government work, public domain |
| `epss.csv` | FIRST EPSS daily scores (stored here un-gzipped; the feed is gzip) | `https://epss.cyentia.com/epss_scores-current.csv.gz` | FIRST.org EPSS, free to use with attribution |
| `exploitdb.csv` | Exploit-DB `files_exploits.csv` | `https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv` | GPLv2 (Exploit Database by OffSec) |
| `nvd_page1.json`, `nvd_page2.json` | NVD CVE API 2.0 (`NVD_CVE` schema), split into two pages to test pagination | `https://services.nvd.nist.gov/rest/json/cves/2.0` | NIST NVD, U.S. Government work, public domain |

The CVE-to-CPE source is **NVD** (NVD_CVE 2.0 schema), not the MITRE CVE List
V5: V5 records carry only freeform version strings (e.g. `"Apache HTTP Server
2.4 2.4.49"`) with no CPE URIs or structured version ranges, so they cannot
drive CPE version-range matching. NVD's `configurations[].nodes[].cpeMatch[]`
provides the CPE 2.3 criteria and `versionStart*`/`versionEnd*` bounds the
engine needs.

These excerpts are for automated tests only. Refresh them by re-running the
feeds through `pentest_state.cve` against a live download; never hand-edit the
shapes to match the parser.
