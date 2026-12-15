"""The shape of a coverage rule and the validation that ties it to the predicate set."""

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from vektore.rules.predicates import PREDICATES

ID_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
Severity = Literal["info", "low", "medium", "high"]
Kind = Literal["coverage", "weakness"]


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    title: str = Field(min_length=1)
    scope: Literal["host", "service", "engagement", "credential", "principal", "domain"]
    kind: Kind = "coverage"
    severity: Severity = "info"
    when: list[dict[str, Any]] = Field(min_length=1)
    advice: str = Field(min_length=1)
    command: str | None = None
    tags: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)

    @field_validator("id")
    @classmethod
    def _check_id(cls, value: str) -> str:
        if not ID_RE.fullmatch(value):
            raise ValueError("id must be kebab-case (lowercase letters, digits and hyphens)")
        return value

    @model_validator(mode="after")
    def _check_predicates(self) -> "Rule":
        for entry in self.when:
            if len(entry) != 1:
                raise ValueError("each 'when' entry must have exactly one predicate")
            (name, arg) = next(iter(entry.items()))
            predicate = PREDICATES.get(name)
            if predicate is None:
                raise ValueError(f"unknown predicate: {name}")
            if predicate.scope != self.scope:
                raise ValueError(
                    f"predicate {name} is for scope '{predicate.scope}', "
                    f"but this rule's scope is '{self.scope}'"
                )
            try:
                predicate.adapter.validate_python(arg)
            except Exception as exc:  # noqa: BLE001
                raise ValueError(f"bad argument for {name}: {exc}") from exc
        return self
