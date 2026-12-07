"""Map findings to controls and risks, and check that nothing is left unmapped.

The mapping is by *class of finding* (a rule or a kind), not finding by finding: 179 baselined
findings are a handful of classes. Every class names the control number(s) of ISO/IEC 27001:2022
Annex A and a risk scenario of the GRC lab, or says "none" (a gap worth reporting). Control titles
are our own wording; the standard's text is never copied.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from security_automation_ci.model import Finding, Severity


@dataclass(frozen=True)
class Rule:
    label: str
    controls: tuple[str, ...]
    risk: str
    origin: str
    rule_id: str | None = None
    kind: str | None = None
    target: str | None = None

    def matches(self, finding: Finding) -> bool:
        return (
            (self.rule_id is None or re.search(self.rule_id, finding.rule_id) is not None)
            and (self.kind is None or self.kind == finding.kind.value)
            and (self.target is None or self.target == finding.target)
        )


@dataclass(frozen=True)
class Classification:
    label: str
    controls: tuple[str, ...]
    risk: str
    origin: str


@dataclass(frozen=True)
class Register:
    rules: tuple[Rule, ...]
    controls: dict[str, str]  # number -> our own title
    risks: dict[str, str]  # R-nn -> title

    @classmethod
    def load(cls, folder: Path) -> Register:
        rules = tuple(
            Rule(
                label=raw["label"],
                controls=tuple(raw["controls"]),
                risk=raw["risk"],
                origin=raw.get("origin", "application"),
                rule_id=raw.get("rule_id"),
                kind=raw.get("kind"),
                target=raw.get("target"),
            )
            for raw in tomllib.loads((folder / "rules.toml").read_text("utf-8"))["rule"]
        )
        controls = {
            number: item["title"]
            for number, item in tomllib.loads((folder / "controls.toml").read_text("utf-8")).items()
        }
        risks = {
            ref: item["title"]
            for ref, item in tomllib.loads((folder / "risks.toml").read_text("utf-8")).items()
        }
        register = cls(rules, controls, risks)
        register.validate()
        return register

    def validate(self) -> None:
        """A rule that names an unknown control or risk is a typo, caught at load time."""
        for rule in self.rules:
            for control in rule.controls:
                if control not in self.controls:
                    raise ValueError(f"rule '{rule.label}': unknown control {control}")
            if rule.risk != "none" and rule.risk not in self.risks:
                raise ValueError(f"rule '{rule.label}': unknown risk {rule.risk}")

    def classify(self, finding: Finding) -> Classification | None:
        for rule in self.rules:
            if rule.matches(finding):
                return Classification(rule.label, rule.controls, rule.risk, rule.origin)
        return None

    def unmapped(self, findings: list[Finding]) -> list[Finding]:
        """Findings that the gate tracks (low and above) but that no rule explains."""
        return [f for f in findings if f.severity >= Severity.LOW and self.classify(f) is None]
