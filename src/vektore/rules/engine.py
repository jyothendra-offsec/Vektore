"""One entry point the web layer calls: load the rules and evaluate them."""

from pathlib import Path

from sqlalchemy.orm import Session

from vektore.rules.loader import load_all_rules
from vektore.rules.matcher import Finding, coverage_progress, evaluate


def run_rules(session: Session, extra_dir: Path | None = None) -> list[Finding]:
    return evaluate(session, load_all_rules(extra_dir))


def coverage_stats(session: Session, extra_dir: Path | None = None) -> tuple[int, int]:
    """(checked, total) applicable coverage checks across the loaded rule set."""
    return coverage_progress(session, load_all_rules(extra_dir))
