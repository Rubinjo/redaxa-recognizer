from threading import Lock
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .entities import Entity, Name, Score


class ModelSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    checkpoint: Name = "fastino/gliner2-privacy-filter-PII-multi"
    revision: Name | None = None
    device: Name = "cpu"
    labels: tuple[Name, ...] = Field(
        default=(
            "person",
            "date_of_birth",
            "email",
            "phone_number",
            "address",
            "postal_code",
            "government_id",
            "national_id_number",
            "passport_number",
            "drivers_license_number",
            "tax_id",
            "bank_account",
            "iban",
            "payment_card",
            "username",
            "ip_address",
            "password",
            "secret",
            "api_key",
            "access_token",
        ),
        min_length=1,
    )
    threshold: Score = 0.5
    chunk_size: int = Field(default=256, gt=0)
    chunk_overlap: int = Field(default=48, ge=0)
    batch_size: int = Field(default=4, gt=0)

    @model_validator(mode="after")
    def validate_windows(self) -> Self:
        if self.chunk_overlap >= self.chunk_size:
            raise ValueError("chunk_overlap must be smaller than chunk_size")
        return self


class GLiNERDetector:
    """One local model per instance. Construction happens outside the request path."""

    def __init__(self, settings: ModelSettings):
        from gliner2 import GLiNER2

        self.settings = settings
        self._lock = Lock()
        checkpoint = settings.checkpoint
        if settings.revision:
            # Load the tokenizer and weights from the same revision. GLiNER2's
            # remote loader only forwards revision to some checkpoint files.
            from huggingface_hub import snapshot_download

            checkpoint = snapshot_download(checkpoint, revision=settings.revision)
        self._model = GLiNER2.from_pretrained(checkpoint, map_location=settings.device).eval()

    def detect(self, text: str) -> list[Entity]:
        if not text.strip():
            return []
        config = self.settings
        with self._lock:
            result = self._model.extract_entities_long(
                text,
                list(config.labels),
                threshold=config.threshold,
                chunk_size=config.chunk_size,
                chunk_overlap=config.chunk_overlap,
                batch_size=config.batch_size,
                include_confidence=True,
                include_spans=True,
                overlap_policy="allow",
            )
        return [
            Entity(
                label=label,
                start=item["start"],
                end=item["end"],
                value=item["text"],
                confidence=item.get("confidence"),
                source="model",
            )
            for label, items in result["entities"].items()
            for item in items
        ]
