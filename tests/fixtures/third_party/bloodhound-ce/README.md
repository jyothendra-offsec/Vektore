# Third-party test data: BloodHound CE collections

Real, published BloodHound Community Edition collection outputs, used as parser
fixtures. They contain no data from any real engagement.

| File | Source | License | Collector / format | Domains | meta.version |
|---|---|---|---|---|---|
| `ad_sampledata.zip` | SpecterOps BloodHound-Docs (`docs/assets/sample-data/ad_sampledata.zip`) | Apache-2.0 | SharpHound CE | PHANTOM.CORP, GHOST.CORP, WRAITH.CORP (forest) | 6 |
| `bh_north_bloodhoundpy.zip` | m4lwhere/Bloodhound-CE-Sample-Data (`ce_branch_bloodhoundpy_north_20240411011008_bloodhound.zip`) | The Unlicense | bloodhound-python CE (GOADv2) | NORTH.SEVENKINGDOMS.LOCAL | 6 |

- Source URLs:
  - https://github.com/SpecterOps/BloodHound-Docs (`main`, `docs/assets/sample-data/ad_sampledata.zip`)
  - https://github.com/m4lwhere/Bloodhound-CE-Sample-Data (`main`)
- `ad_sampledata.zip` holds three collection snapshots (timestamps 20240305110018 /
  110427 / 111414), so a given object appears more than once; the parser yields a record
  per element and the ingest layer dedupes by natural key. Tests assert unique counts.
- The files are unmodified.
