"""Pure, request-local masking. This module never loads an inference model."""

from collections import defaultdict
from collections.abc import Iterable, Iterator
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .entities import Entity, Name

Strategy = Literal["redact", "label", "numbered"]


class MaskPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    strategy: Strategy = "label"
    exclude: frozenset[Name] = frozenset()
    replacements: dict[Name, str] = Field(default_factory=dict)


def _regions(entities: list[Entity]) -> Iterator[tuple[int, int, str]]:
    """Union intersecting spans. The widest member names each region."""
    ordered = sorted(entities, key=lambda e: (e.start, -e.end, e.source != "regex", e.label))
    index = 0
    while index < len(ordered):
        winner = ordered[index]
        start, end = winner.start, winner.end
        index += 1
        while index < len(ordered) and ordered[index].start < end:
            other = ordered[index]
            end = max(end, other.end)
            if other.end - other.start > winner.end - winner.start:
                winner = other
            index += 1
        yield start, end, winner.label


def mask(text: str, entities: Iterable[Entity], policy: MaskPolicy | None = None) -> str:
    policy = policy or MaskPolicy()
    sensitive = []
    for entity in entities:
        entity.validate_against(text)
        if entity.label not in policy.exclude:
            sensitive.append(entity)

    numbers: dict[str, dict[str, int]] = defaultdict(dict)
    chunks = []
    cursor = 0
    for start, end, label in _regions(sensitive):
        if policy.strategy == "redact":
            replacement = "[REDACTED]"
        elif label in policy.replacements:
            replacement = policy.replacements[label]
        elif policy.strategy == "numbered":
            values = numbers[label]
            number = values.setdefault(text[start:end], len(values) + 1)
            replacement = f"[{label}_{number}]"
        else:
            replacement = f"[{label}]"
        chunks.extend((text[cursor:start], replacement))
        cursor = end
    chunks.append(text[cursor:])
    return "".join(chunks)
