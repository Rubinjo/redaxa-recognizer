"""Pure, request-local masking. This module never loads an inference model."""

from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .entities import Entity, Name

Strategy = Literal["redact", "label", "numbered"]


class MaskPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    strategy: Strategy = "label"
    exclude: frozenset[Name] = frozenset()
    replacements: dict[Name, str] = Field(default_factory=dict)


def regions(entities: list[Entity]) -> Iterator[tuple[int, int, Entity, list[Entity]]]:
    """Union intersecting spans. The widest member names each region."""
    ordered = sorted(entities, key=lambda e: (e.start, -e.end, e.source != "regex", e.label))
    index = 0
    while index < len(ordered):
        first = index
        winner = ordered[index]
        start, end = winner.start, winner.end
        index += 1
        while index < len(ordered) and ordered[index].start < end:
            other = ordered[index]
            end = max(end, other.end)
            if other.end - other.start > winner.end - winner.start:
                winner = other
            index += 1
        yield start, end, winner, ordered[first:index]


def replace_regions(
    text: str,
    entities: list[Entity],
    strategy_for: Callable[[Entity, list[Entity]], Strategy],
    replacements: dict[str, str] | None = None,
) -> str:
    """Render validated spans, numbering exact union values within this text only."""
    numbers: dict[str, dict[str, int]] = defaultdict(dict)
    chunks = []
    cursor = 0
    for start, end, winner, members in regions(entities):
        label = winner.label
        strategy = strategy_for(winner, members)
        if strategy == "redact":
            replacement = "[REDACTED]"
        elif replacements and label in replacements:
            replacement = replacements[label]
        elif strategy == "numbered":
            values = numbers[label]
            number = values.setdefault(text[start:end], len(values) + 1)
            replacement = f"[{label}_{number}]"
        else:
            replacement = f"[{label}]"
        chunks.extend((text[cursor:start], replacement))
        cursor = end
    chunks.append(text[cursor:])
    return "".join(chunks)


def mask(text: str, entities: Iterable[Entity], policy: MaskPolicy | None = None) -> str:
    policy = policy or MaskPolicy()
    sensitive = []
    for entity in entities:
        entity.validate_against(text)
        if entity.label not in policy.exclude:
            sensitive.append(entity)
    return replace_regions(text, sensitive, lambda *_: policy.strategy, policy.replacements)
