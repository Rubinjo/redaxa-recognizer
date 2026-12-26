"""HTTP adapter. The engine is shared by all requests in a worker."""

import os
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from .entities import Entity, Name
from .masking import Strategy, mask
from .pipeline import Recognizer, Settings

MAX_TEXT_LENGTH = 250_000


class TextRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(max_length=MAX_TEXT_LENGTH, repr=False)
    entities: frozenset[Name] | None = Field(default=None, min_length=1, max_length=128)


class MaskRequest(TextRequest):
    strategy: Strategy | None = None


class DetectionResult(BaseModel):
    entities: list[Entity]


class MaskResult(BaseModel):
    text: str = Field(repr=False)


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
        return JSONResponse({"detail": "invalid_request"}, status_code=422)

    def selected(body: TextRequest) -> list[Entity]:
        matches = recognizer.detect(body.text)
        if body.entities is None:
            return matches
        return [match for match in matches if match.label in body.entities]

    @app.get("/health")
    def health() -> dict[str, Literal["ok"]]:
        return {"status": "ok"}

    @app.post("/v1/detect")
    def detect(body: TextRequest, response: Response) -> DetectionResult:
        response.headers["Cache-Control"] = "no-store"
        try:
            return DetectionResult(entities=selected(body))
        except Exception:  # noqa: BLE001 - detector errors can contain the original text
            raise HTTPException(503, "recognition_failed") from None

    @app.post("/v1/mask")
    def sanitize(body: MaskRequest, response: Response) -> MaskResult:
        response.headers["Cache-Control"] = "no-store"
        policy = recognizer.settings.masking
        if body.strategy:
            policy = policy.model_copy(update={"strategy": body.strategy})
        try:
            return MaskResult(text=mask(body.text, selected(body), policy))
        except Exception:  # noqa: BLE001 - never echo or log raw input on failure
            raise HTTPException(503, "masking_failed") from None

    return app
