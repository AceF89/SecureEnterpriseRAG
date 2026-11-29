"""Field-level masking by role: a reader cleared for a document still sees only what their
role needs.

An executive may read a compensation record to approve a raise, but has no need for the
employee's SSN or personal email. Document access control is all-or-nothing; masking
narrows it to fields. Rules live in ``policies/masking.yaml``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from .model import Principal

PATTERNS = {
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "phone": re.compile(r"(?<!\w)(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\w)"),
    "salary": re.compile(r"(?<=salary for )(?:[A-Z][a-z]+ ){1,2}is \$\d[\d,]*|"
                         r"(?<=salary is )\$\d[\d,]*"),
    "money_settlement": re.compile(r"(?<=settlement of )\$\d+(?:\.\d+)? (?:million|billion)"),
}
DEFAULT_RULES = {"ssn": ["hr"], "email": ["hr"], "phone": ["hr"], "salary": ["hr", "exec"],
                 "money_settlement": ["exec", "legal"]}


@dataclass(frozen=True)
class MaskingPolicy:
    rules: dict[str, tuple[str, ...]]

    @classmethod
    def load(cls, path: str | Path | None = None) -> MaskingPolicy:
        if path is None:
            return cls({k: tuple(v) for k, v in DEFAULT_RULES.items()})
        data = yaml.safe_load(Path(path).read_text()) or {}
        unknown = set(data.get("fields", {})) - set(PATTERNS)
        if unknown:
            raise ValueError(f"unknown masking fields: {sorted(unknown)}")
        return cls({k: tuple(v) for k, v in data.get("fields", {}).items()})

    def apply(self, text: str, principal: Principal) -> tuple[str, list[str]]:
        masked = []
        for name, roles in self.rules.items():
            if principal.roles & set(roles):
                continue
            pattern = PATTERNS[name]
            if pattern.search(text):
                masked.append(name)
                if name == "salary":
                    text = pattern.sub(lambda m: re.sub(r"\$\d[\d,]*", "[SALARY]", m.group(0)),
                                       text)
                else:
                    text = pattern.sub(f"[{name.upper()}]", text)
        return text, masked
