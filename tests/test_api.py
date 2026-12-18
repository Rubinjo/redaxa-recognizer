from fastapi.testclient import TestClient

from redaxa_recognizer import Recognizer, Settings
from redaxa_recognizer.api import create_app


def test_http(monkeypatch, tmp_path):
    path = tmp_path / "settings.json"
    path.write_text('{"model":null,"masking":{"exclude":["KVK"]}}')
    monkeypatch.setenv("REDAXA_CONFIG", str(path))
    with TestClient(create_app()) as client:
        assert client.get("/health").json() == {"status": "ok"}
        data = {"text": "🌍 a@b.nl KvK: 12345678"}
        response = client.post("/v1/detect", json=data)
        assert response.headers["cache-control"] == "no-store"
        email, kvk = response.json()["entities"]
        assert email == {
            "label": "EMAIL",
            "original_label": "EMAIL",
            "start": 2,
            "end": 8,
            "value": "a@b.nl",
            "source": "regex",
            "confidence": None,
        }
        assert kvk["label"] == "KVK"
        result = client.post("/v1/mask", json={**data, "strategy": "redact"})
        assert result.json() == {"text": "🌍 [REDACTED] KvK: 12345678"}
        assert client.post("/v1/mask", json=data).json()["text"].startswith("🌍 [EMAIL]")
        for invalid in [
            {"text": {"secret": 1}},
            {"text": "secret", "strategy": "secret"},
            {"text": "secret" * 50000},
        ]:
            response = client.post("/v1/mask", json=invalid)
            assert response.status_code == 422 and "secret" not in response.text


def test_failure_never_falls_back_to_raw_text():
    class Broken:
        def detect(self, text):
            raise RuntimeError(text)

    engine = Recognizer(Settings(model=None), extra=[Broken()])
    with TestClient(create_app(engine)) as client:
        for route in ("/v1/detect", "/v1/mask"):
            result = client.post(route, json={"text": "secret"})
            assert result.status_code == 503 and "secret" not in result.text
