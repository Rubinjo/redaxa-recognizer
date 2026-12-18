FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:0.6.10 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy HF_HOME=/home/redaxa/.cache/huggingface \
    HF_HUB_DISABLE_TELEMETRY=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN useradd --create-home --uid 10001 redaxa && mkdir -p "$HF_HOME" && chown redaxa "$HF_HOME"
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --extra api --extra model --no-install-project
COPY src/ src/
COPY regex-only.json ./
RUN uv sync --frozen --no-dev --extra api --extra model --no-editable
USER redaxa
EXPOSE 8001
HEALTHCHECK --start-period=5m --interval=30s --timeout=5s CMD ["/app/.venv/bin/python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8001/health', timeout=3)"]
CMD ["/app/.venv/bin/uvicorn", "redaxa_recognizer.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8001", "--no-access-log"]
