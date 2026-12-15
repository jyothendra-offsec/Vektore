"""Offline CVE candidate engine.

The engine matches service banners (CPE URIs parsed by the nmap parser) against a
local snapshot of public vulnerability data and ranks candidates by confidence. It
never generates or runs exploits.

The snapshot lives in a single SQLite file under ``<data_dir>/cve-data/`` and is
built by the ``update`` command (``python -m vektore.cve update``). Matching is
fully offline; the only network egress in the whole application is that
operator-initiated update, which downloads public feeds over HTTPS and sends no
engagement data anywhere.
"""
