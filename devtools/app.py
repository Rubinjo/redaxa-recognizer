from pathlib import Path
from time import perf_counter
from typing import get_args

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.middleware.trustedhost import TrustedHostMiddleware

from redaxa_recognizer import Entity, Recognizer, mask
from redaxa_recognizer.api import MAX_TEXT_LENGTH, TextRequest, create_app, load_recognizer
from redaxa_recognizer.masking import Strategy

STATIC = Path(__file__).parent / "static"


class Inspection(BaseModel):
    entities: list[Entity]
    outputs: dict[Strategy, str]
    elapsed_ms: int


def create_inspector(recognizer: Recognizer | None = None) -> FastAPI:
    engine = recognizer or load_recognizer()
    app = create_app(engine)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @app.middleware("http")
    async def local_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        if request.url.path == "/" or request.url.path.startswith("/static/"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; object-src 'none'; base-uri 'none'; "
                "form-action 'none'; frame-ancestors 'none'"
            )
        return response

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html")

    @app.get("/inspector/config", include_in_schema=False)
    def configuration():
        return {
            "model": engine.settings.model is not None,
            "rules": len(engine.settings.rules),
            "strategy": engine.settings.masking.strategy,
            "max_length": MAX_TEXT_LENGTH,
        }

    @app.post("/inspector/analyze", include_in_schema=False)
    def analyze(body: TextRequest) -> Inspection:
        started = perf_counter()
        try:
            findings = engine.detect(body.text)
            policy = engine.settings.masking
            outputs = {
                strategy: mask(
                    body.text, findings, policy.model_copy(update={"strategy": strategy})
                )
                for strategy in get_args(Strategy)
            }
            return Inspection(
                entities=findings,
                outputs=outputs,
                elapsed_ms=round((perf_counter() - started) * 1000),
            )
        except Exception:  # noqa: BLE001 - prevent detector errors from exposing input
            raise HTTPException(503, "inspection_failed") from None

    app.mount("/static", StaticFiles(directory=STATIC), name="inspector-static")
    return app
