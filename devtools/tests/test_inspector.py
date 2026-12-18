from fastapi.testclient import TestClient

from devtools.app import create_inspector
from redaxa_recognizer import Entity, MaskPolicy, Recognizer, Settings
from redaxa_recognizer.api import create_app


def test_local_assets_and_production_isolation():
    engine = Recognizer(Settings(model=None))
    with TestClient(create_inspector(engine), base_url="http://127.0.0.1") as client:
        for route in ["/", "/static/app.mjs", "/static/style.css", "/static/spans.mjs"]:
            response = client.get(route)
            assert response.status_code == 200
            assert "default-src 'self'" in response.headers["content-security-policy"]
            assert response.headers["cache-control"] == "no-store"
        assert client.get("/", headers={"host": "other.example"}).status_code == 400
        assert client.get("/health").json() == {"status": "ok"}
        assert client.get("/inspector/config").json()["model"] is False
        assert client.post("/v1/detect", json={"text": "a@b.nl"}).status_code == 200
    with TestClient(create_app(engine)) as client:
        assert client.get("/").status_code == 404
        assert client.get("/static/app.mjs").status_code == 404
        assert client.post("/inspector/analyze", json={"text": "hi"}).status_code == 404


def test_single_inference_and_all_previews_respect_policy():
    class Model:
        calls = 0

        def detect(self, text):
            self.calls += 1
            yield Entity(
                label="person", value="Sam", start=2, end=5, confidence=0.91, source="model"
            )

    model = Model()
    engine = Recognizer(
        Settings(model=None, masking=MaskPolicy(strategy="numbered", exclude={"KVK"})),
        extra=[model],
    )
    with TestClient(create_inspector(engine), base_url="http://localhost") as client:
        assert client.get("/inspector/config").json()["strategy"] == "numbered"
        response = client.post(
            "/inspector/analyze", json={"text": "🌱 Sam\r\na@b.nl a@b.nl KvK 12345678"}
        )
        assert response.headers["cache-control"] == "no-store"
        data = response.json()
        assert model.calls == 1
        assert data["elapsed_ms"] >= 0
        person, email, repeated, kvk = data["entities"]
        assert person["confidence"] == 0.91 and person["source"] == "model"
        assert email["source"] == "regex" and email["confidence"] is None
        assert email["start"] == 7 and repeated["start"] == 14 and kvk["label"] == "KVK"
        assert data["outputs"] == {
            "label": "🌱 [PERSON]\r\n[EMAIL] [EMAIL] KvK 12345678",
            "numbered": "🌱 [PERSON_1]\r\n[EMAIL_1] [EMAIL_1] KvK 12345678",
            "redact": "🌱 [REDACTED]\r\n[REDACTED] [REDACTED] KvK 12345678",
        }


def test_invalid_requests_and_failures_do_not_echo_input():
    class Broken:
        def detect(self, text):
            raise RuntimeError(text)

    engine = Recognizer(Settings(model=None), extra=[Broken()])
    with TestClient(create_inspector(engine), base_url="http://localhost") as client:
        for text, status in [("secret" * 50_000, 422), ("secret", 503)]:
            response = client.post("/inspector/analyze", json={"text": text})
            assert response.status_code == status and "secret" not in response.text
