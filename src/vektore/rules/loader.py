"""Load coverage rules from YAML text or from the built-in rules directory."""

from pathlib import Path

import yaml
from pydantic import ValidationError

from vektore.rules.schema import Rule

BUILTIN_DIR = Path(__file__).parent / "builtin"


class RuleError(ValueError):
    pass


def _rule_from_mapping(mapping: object, origin: str) -> Rule:
    if not isinstance(mapping, dict):
        raise RuleError(f"{origin}: a rule must be a mapping")
    try:
        return Rule.model_validate(mapping)
    except ValidationError as exc:
        raise RuleError(f"{origin}: {exc}") from exc


def load_rules_from_text(text: str, origin: str = "<text>") -> list[Rule]:
    documents = [doc for doc in yaml.safe_load_all(text) if doc is not None]
    return [_rule_from_mapping(doc, origin) for doc in documents]


def load_rules_from_dir(directory: Path) -> list[Rule]:
    rules: list[Rule] = []
    for path in sorted(directory.glob("*.yaml")):
        rules.extend(load_rules_from_text(path.read_text(encoding="utf-8"), origin=path.name))
    seen: dict[str, str] = {}
    for rule in rules:
        if rule.id in seen:
            raise RuleError(f"duplicate rule id {rule.id!r}")
        seen[rule.id] = rule.id
    return rules


def load_builtin_rules() -> list[Rule]:
    return load_rules_from_dir(BUILTIN_DIR)


def load_all_rules(extra_dir: Path | None = None) -> list[Rule]:
    rules = load_builtin_rules()
    if extra_dir is not None and extra_dir.is_dir():
        rules.extend(load_rules_from_dir(extra_dir))
    return rules
