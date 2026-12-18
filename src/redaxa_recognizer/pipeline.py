import asyncio
import re
from collections.abc import Iterable
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .entities import Detector, Entity, Name, Score
from .masking import MaskPolicy, mask
from .model import GLiNERDetector, ModelSettings
from .rules import RULES


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    model: ModelSettings | None = Field(default_factory=ModelSettings)
    rules: frozenset[Name] = frozenset(RULES)
    aliases: dict[Name, Name] = Field(default_factory=lambda: {"phone_number": "PHONE"})
    thresholds: dict[Name, Score] = Field(default_factory=dict)
    masking: MaskPolicy = Field(default_factory=MaskPolicy)

    @model_validator(mode="after")
    def check_rules(self) -> Self:
        if unknown := self.rules.difference(RULES):
            raise ValueError(f"Unknown rules: {sorted(unknown)}")
        return self

    def normalize(self, label: str) -> str:
        return self.aliases.get(label, re.sub(r"[\s-]+", "_", label.upper()))


class Recognizer:
    def __init__(self, settings: Settings | None = None, *, extra: Iterable[Detector] = ()):
        self.settings = settings or Settings()
        detectors: list[Detector] = []
        if self.settings.model is not None:
            detectors.append(GLiNERDetector(self.settings.model))
        detectors.extend(RULES[name] for name in sorted(self.settings.rules))
        detectors.extend(extra)
        self.detectors = tuple(detectors)
        if not self.detectors:
            raise ValueError("Configure at least one detector")

    def detect(self, text: str) -> list[Entity]:
        """Keep distinct overlapping findings for review and downstream policy."""
        unique: dict[tuple[int, int, str], Entity] = {}
        for detector in self.detectors:
            for entity in detector.detect(text):
                entity.validate_against(text)
                label = self.settings.normalize(entity.label)
                if (
                    entity.confidence is not None
                    and entity.confidence < self.settings.thresholds.get(label, 0)
                ):
                    continue
                key = (entity.start, entity.end, label)
                candidate = entity.model_copy(
                    update={
                        "label": label,
                        "original_label": entity.original_label or entity.label,
                    }
                )
                if key not in unique or _priority(candidate) > _priority(unique[key]):
                    unique[key] = candidate
        return sorted(unique.values(), key=lambda e: (e.start, -e.end, e.label))

    def sanitize(self, text: str, policy: MaskPolicy | None = None) -> str:
        return mask(text, self.detect(text), policy or self.settings.masking)

    async def adetect(self, text: str) -> list[Entity]:
        return await asyncio.to_thread(self.detect, text)

    async def asanitize(self, text: str, policy: MaskPolicy | None = None) -> str:
        return await asyncio.to_thread(self.sanitize, text, policy)


def _priority(entity: Entity) -> tuple[float, bool, str, str]:
    return (
        entity.confidence if entity.confidence is not None else -1,
        entity.source == "regex",
        entity.source,
        entity.original_label or entity.label,
    )
