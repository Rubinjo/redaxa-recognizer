"""HTTP adapter. The engine is shared by all requests in a worker."""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Literal

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator

from .entities import Entity, Name
from .masking import Strategy, mask
from .pipeline import Recognizer, Settings
from .policy import Destination, GuardDecision, Policy, Target, decide

MAX_TEXT_LENGTH = 250_000
NO_STORE = {"Cache-Control": "no-store"}


def _check_total(texts: list[str]) -> list[str]:
    if sum(map(len, texts)) > MAX_TEXT_LENGTH:
        raise ValueError("Batch too long")
    return texts


NonemptyText = Annotated[str, Field(min_length=1, max_length=MAX_TEXT_LENGTH)]
BatchTexts = Annotated[
    list[NonemptyText], Field(min_length=1, max_length=100), AfterValidator(_check_total)
]


class TextRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(max_length=MAX_TEXT_LENGTH, repr=False)
    entities: frozenset[Name] | None = Field(default=None, min_length=1, max_length=128)


class MaskRequest(TextRequest):
    strategy: Strategy | None = None


class DetectBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    texts: BatchTexts = Field(repr=False)
    entities: list[str] | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("entities")
    @classmethod
    def check_selection(cls, labels: list[str] | None) -> list[str]:
        if labels is None or any(not label or label != label.strip() for label in labels):
            raise ValueError("Expected nonempty labels")
        return labels


class MaskBatchRequest(DetectBatchRequest):
    strategy: Strategy | None = None


class GuardOptions(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    target: Target
    destination: Destination | None = None
    policy: Policy = Field(default_factory=Policy, repr=False)


class GuardRequest(GuardOptions):
    text: NonemptyText = Field(repr=False)


class GuardBatchRequest(GuardOptions):
    texts: BatchTexts = Field(repr=False)


class DocumentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    text: NonemptyText = Field(repr=False)
    policy: Policy = Field(default_factory=Policy, repr=False)


class ReviewSpan(BaseModel):
    label: str
    start: int
    end: int
    source: str
    confidence: float | None


class DocumentDecision(BaseModel):
    decision: GuardDecision
    spans: list[ReviewSpan]


class DetectionResult(BaseModel):
    entities: list[Entity]


class MaskResult(BaseModel):
    text: str = Field(repr=False)


class BatchResult[T](BaseModel):
    results: list[T]


@contextmanager
def _processing(response: Response, failure: str) -> Iterator[None]:
    response.headers.update(NO_STORE)
    try:
        yield
    except Exception:  # noqa: BLE001 - never expose a detector error or a partial result
        raise HTTPException(503, failure, headers=NO_STORE) from None


def load_recognizer() -> Recognizer:
    path = os.getenv("REDAXA_CONFIG")
    settings = Settings.model_validate_json(Path(path).read_bytes()) if path else Settings()
    return Recognizer(settings)


def create_app(recognizer: Recognizer | None = None) -> FastAPI:
    if recognizer is None:
        recognizer = load_recognizer()
    app = FastAPI(title="Redaxa Recognizer", version="0.1.0")

    @app.exception_handler(RequestValidationError)
    async def invalid_input(request: Request, error: RequestValidationError) -> JSONResponse:
        # FastAPI's default validation response includes the rejected input.
        return JSONResponse({"detail": "invalid_request"}, status_code=422, headers=NO_STORE)

    def selected(text: str, labels: frozenset[str] | None) -> list[Entity]:
        matches = recognizer.detect(text)
        if labels is None:
            return matches
        return [match for match in matches if match.label in labels]

    def mask_one(text: str, labels: frozenset[str] | None, strategy: Strategy | None) -> MaskResult:
        policy = recognizer.settings.masking
        if strategy:
            policy = policy.model_copy(update={"strategy": strategy})
        return MaskResult(text=mask(text, selected(text, labels), policy))

    def guard_one(text: str, options: GuardOptions) -> GuardDecision:
        return decide(
            options.policy, text, recognizer.detect(text), options.target, options.destination
        )

    @app.get("/health")
    def health() -> dict[str, Literal["ok"]]:
        return {"status": "ok"}

    @app.post("/v1/detect")
    def detect(body: TextRequest, response: Response) -> DetectionResult:
        with _processing(response, "recognition_failed"):
            return DetectionResult(entities=selected(body.text, body.entities))

    @app.post("/v1/mask")
    def sanitize(body: MaskRequest, response: Response) -> MaskResult:
        with _processing(response, "masking_failed"):
            return mask_one(body.text, body.entities, body.strategy)

    @app.post("/v1/detect/batch")
    def detect_batch(body: DetectBatchRequest, response: Response) -> BatchResult[DetectionResult]:
        with _processing(response, "recognition_failed"):
            labels = frozenset(body.entities) if body.entities else None
            return BatchResult(
                results=[DetectionResult(entities=selected(t, labels)) for t in body.texts]
            )

    @app.post("/v1/mask/batch")
    def mask_batch(body: MaskBatchRequest, response: Response) -> BatchResult[MaskResult]:
        with _processing(response, "masking_failed"):
            labels = frozenset(body.entities) if body.entities else None
            return BatchResult(results=[mask_one(t, labels, body.strategy) for t in body.texts])

    @app.post("/v1/guard")
    def guard(body: GuardRequest, response: Response) -> GuardDecision:
        with _processing(response, "guard_failed"):
            return guard_one(body.text, body)

    @app.post("/v1/guard/batch")
    def guard_batch(body: GuardBatchRequest, response: Response) -> BatchResult[GuardDecision]:
        with _processing(response, "guard_failed"):
            return BatchResult(results=[guard_one(t, body) for t in body.texts])

    @app.post("/v1/guard/document")
    def guard_document(body: DocumentRequest, response: Response) -> DocumentDecision:
        with _processing(response, "guard_failed"):
            entities = recognizer.detect(body.text)
            decision = decide(body.policy, body.text, entities, "document", None)
            spans = (
                []
                if decision.content is None
                else [ReviewSpan.model_validate(e, from_attributes=True) for e in entities]
            )
            return DocumentDecision(decision=decision, spans=spans)

    @app.post("/v1/policy/validate")
    def validate_policy(body: Policy, response: Response) -> dict[str, Literal[True]]:
        response.headers.update(NO_STORE)
        return {"valid": True}

    return app
