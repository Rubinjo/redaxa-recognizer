"""SDK v1 policy wire types and pure, per-text decisions. No SDK or model required."""

from collections import Counter
from dataclasses import dataclass, field
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .entities import Entity
from .masking import Strategy, replace_regions

Target = Literal[
    "agent.input",
    "agent.output",
    "model.input",
    "model.output",
    "tool.input",
    "tool.output",
    "memory.read",
    "memory.write",
    "retrieval.output",
    "vectorstore.write",
    "subagent.input",
    "telemetry",
    "document",
]
Action = Literal["allow", "detect", "mask", "redact", "block", "drop"]
Destination = Annotated[str, Field(min_length=1, max_length=256)]
PolicyName = Annotated[str, Field(min_length=1, max_length=128)]


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)
    name: PolicyName
    targets: tuple[Target, ...] = Field(min_length=1, max_length=32)
    destinations: Annotated[tuple[Destination, ...], Field(max_length=128)] | Literal["*"] = "*"
    entities: Annotated[tuple[PolicyName, ...], Field(max_length=128)] | Literal["*"] = "*"
    action: Action
    strategy: Strategy = "label"


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)
    version: Literal[1] = 1
    policies: tuple[Rule, ...] = Field(default=(), max_length=128)

    @field_validator("version", mode="before")
    @classmethod
    def integer_version(cls, value: object) -> object:
        if type(value) is not int:  # Literal[1] alone also accepts JSON true and 1.0.
            raise ValueError("Expected integer version")
        return value


@dataclass(frozen=True)
class GuardDecision:
    action: Action
    content: str | None = field(repr=False)
    entity_counts: dict[str, int]
    policy_name: str
    reason_code: str | None = None


def decide(
    policy: Policy, text: str, entities: list[Entity], target: Target, destination: str | None
) -> GuardDecision:
    counts = dict(Counter(e.label for e in entities))
    fallback = Rule(
        name="default", targets=(target,), action="redact" if target == "telemetry" else "mask"
    )
    # Index the first applicable rule per label. A wildcard shadows all later rules.
    by_label: dict[str, Rule] = {}
    for rule in policy.policies:
        if target not in rule.targets:
            continue
        if rule.destinations != "*" and destination not in rule.destinations:
            continue
        if rule.entities == "*":
            fallback = rule
            break
        for label in rule.entities:
            by_label.setdefault(label, rule)

    selected: dict[Entity, Rule] = {}
    for entity in entities:
        entity.validate_against(text)
        rule = by_label.get(entity.label, fallback)
        if rule.action in ("block", "drop"):
            return GuardDecision(rule.action, None, counts, rule.name, "policy_denied")
        selected[entity] = rule

    def strategy_for(winner: Entity, members: list[Entity]) -> Strategy:
        # Redaction promotes the winning rule (including its name) for the final decision.
        if any(selected[e].action == "redact" or selected[e].strategy == "redact" for e in members):
            selected[winner] = selected[winner].model_copy(update={"action": "redact"})
            return "redact"
        return selected[winner].strategy

    protected = [e for e, r in selected.items() if r.action in ("redact", "mask")]
    output = replace_regions(text, protected, strategy_for)
    priority = ("allow", "detect", "mask", "redact")
    strongest = max(selected.values(), key=lambda r: priority.index(r.action), default=None)
    return GuardDecision(
        strongest.action if strongest else "allow",
        output,
        counts,
        strongest.name if strongest else "default",
    )
