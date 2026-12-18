from collections.abc import Iterable
from typing import Annotated, Protocol, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

Score = Annotated[float, Field(ge=0, le=1)]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class Entity(BaseModel):
    """Half-open Unicode code point offsets in the original document."""

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    label: Name
    original_label: Name | None = None
    start: int = Field(ge=0)
    end: int = Field(gt=0)
    value: str = Field(repr=False)
    source: Name
    confidence: Score | None = None

    @model_validator(mode="after")
    def check_length(self) -> Self:
        if self.end <= self.start or self.end - self.start != len(self.value):
            raise ValueError("Invalid span length")
        return self

    def validate_against(self, text: str) -> None:
        if (
            not (0 <= self.start < self.end <= len(text))
            or text[self.start : self.end] != self.value
        ):
            raise ValueError("Entity does not match the input")


class Detector(Protocol):
    def detect(self, text: str) -> Iterable[Entity]: ...
