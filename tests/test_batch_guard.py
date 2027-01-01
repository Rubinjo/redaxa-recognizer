import pytest
from fastapi.testclient import TestClient

from redaxa_recognizer import Entity, MaskPolicy, Recognizer, Settings
from redaxa_recognizer.api import create_app

TARGET = "tool.input"
RULE = {"name": "internal", "targets": [TARGET], "action": "allow"}


@pytest.fixture(scope="module")
def client():
    settings = Settings(model=None, masking=MaskPolicy(exclude={"BSN"}))
    with TestClient(create_app(Recognizer(settings))) as api:
        yield api


def test_batch_is_ordered_single_wire_responses_with_local_numbering(client):
    texts = ["🚀 a@b.nl a@b.nl", "b@b.nl BSN 123456782", "clear"]
    for operation, options in [
        ("detect", {"entities": ["EMAIL"]}),
        ("mask", {"strategy": "numbered"}),
        ("mask", {"strategy": "redact", "entities": ["BSN"]}),
        ("guard", {"target": TARGET, "destination": None}),
    ]:
        path = f"/v1/{operation}"
        response = client.post(path + "/batch", json={"texts": texts, **options})
        assert response.headers["cache-control"] == "no-store"
        expected = [client.post(path, json={"text": t, **options}).json() for t in texts]
        assert response.json() == {"results": expected}
    # Guard applies SDK defaults, not the recognizer's mask exclusions.
    assert expected[1] == {
        "action": "mask",
        "content": "[EMAIL] BSN [BSN]",
        "entity_counts": {"EMAIL": 1, "BSN": 1},
        "policy_name": "default",
        "reason_code": None,
    }


def test_document_decision_includes_review_offsets_without_raw_values(client):
    path = "/v1/guard/document"
    text = "a@b.nl"
    result = client.post(path, json={"text": text}).json()
    assert result["decision"]["content"] == "[EMAIL]"
    assert result["spans"] == [
        {"label": "EMAIL", "start": 0, "end": 6, "source": "regex", "confidence": None}
    ]
    policy = {"policies": [{**RULE, "targets": ["document"], "action": "block"}]}
    denied = client.post(path, json={"text": text, "policy": policy}).json()
    assert denied["decision"]["content"] is None and denied["spans"] == []


def test_guard_first_rule_per_finding_and_denial_per_message(client):
    rules = [
        {**RULE, "destinations": ["crm"], "entities": ["EMAIL"]},
        {**RULE, "action": "block", "name": "identity", "entities": ["BSN"]},
        {**RULE, "action": "mask", "name": "other", "strategy": "numbered"},
        {**RULE, "action": "drop", "name": "shadowed"},
    ]
    policy = {"version": 1, "policies": rules}
    assert client.post("/v1/policy/validate", json=policy).json() == {"valid": True}
    texts = ["a@b.nl", "a@b.nl BSN 123456782 b@b.nl", "clear"]
    request = {"target": TARGET, "policy": policy, "texts": texts}
    path = "/v1/guard/batch"
    allowed, blocked, empty = client.post(path, json={**request, "destination": "crm"}).json()[
        "results"
    ]
    assert allowed["content"] == texts[0] and allowed["policy_name"] == "internal"
    assert blocked == {
        "action": "block",
        "content": None,
        "entity_counts": {"EMAIL": 2, "BSN": 1},
        "policy_name": "identity",
        "reason_code": "policy_denied",
    }
    assert empty["action"] == "allow" and empty["policy_name"] == "default"
    numbered = client.post(path, json={**request, "texts": ["a@b.nl b@b.nl a@b.nl", "c@b.nl"]})
    assert [d["content"] for d in numbered.json()["results"]] == [
        "[EMAIL_1] [EMAIL_2] [EMAIL_1]",
        "[EMAIL_1]",
    ]
    telemetry = client.post(path, json={**request, "target": "telemetry"}).json()["results"]
    assert telemetry[0]["content"] == "[REDACTED]" and telemetry[0]["action"] == "redact"


def test_guard_overlap_promotes_winner_not_adjacent_or_detect_only():
    class Spans:
        def detect(self, text):
            for label, a, b in [("A", 0, 5), ("B", 4, 7), ("C", 7, 8), ("D", 6, 9)]:
                yield Entity(label=label, start=a, end=b, value=text[a:b], source="model")

    rules = [
        {**RULE, "action": "mask", "entities": ["B"], "strategy": "redact"},
        {**RULE, "action": "detect", "entities": ["D"]},
    ]
    engine = Recognizer(Settings(model=None, rules=set()), extra=[Spans()])
    with TestClient(create_app(engine)) as api:
        data = {"target": TARGET, "text": "abcdefghi", "policy": {"version": 1, "policies": rules}}
        result = api.post("/v1/guard", json=data).json()
        assert result["content"] == "[REDACTED][C]i"
        assert result["action"] == "redact" and result["policy_name"] == "default"
        rules[1]["action"] = "drop"
        denied = api.post("/v1/guard", json=data).json()
        assert denied["action"] == "drop" and denied["content"] is None


def test_policy_bounds_and_schema_apply_to_both_paths(client):
    invalid = [
        {"version": 2},
        {"version": True},
        {"unexpected": 1},
        {"policies": [RULE] * 129},
        *[
            {"policies": [{**RULE, **bad}]}
            for bad in [
                {"name": "n" * 129},
                {"targets": [TARGET] * 33},
                {"targets": []},
                {"targets": ["unknown"]},
                {"destinations": ["x" * 257]},
                {"destinations": ["a"] * 129},
                {"entities": ["a"] * 129},
                {"entities": ["x" * 129]},
                {"entities": "EMAIL"},
                {"action": "unknown"},
                {"strategy": "unknown"},
                {"priority": 1},
            ]
        ],
    ]
    for policy in invalid:
        assert client.post("/v1/policy/validate", json=policy).status_code == 422
        data = {"text": "private", "target": TARGET, "policy": policy}
        response = client.post("/v1/guard", json=data)
        assert response.status_code == 422 and "private" not in response.text


def test_unicode_budget_and_atomic_validation():
    calls = []

    class Probe:
        def detect(self, text):
            calls.append(len(text))
            return []

    engine = Recognizer(Settings(model=None, rules=set()), extra=[Probe()])
    with TestClient(create_app(engine)) as api:
        for operation in ("detect", "mask", "guard"):
            path = f"/v1/{operation}/batch"
            options = {"target": TARGET} if operation == "guard" else {}
            for texts in ([], ["a"] * 101, ["private", ""], ["private", 1], ["🚀" * 250000, "x"]):
                result = api.post(path, json={"texts": texts, **options})
                assert result.status_code == 422 and "private" not in result.text
        for path, body in [
            ("detect/batch", {"texts": ["a"], "strategy": "label"}),
            ("mask/batch", {"texts": ["a"], "entities": [""]}),
            ("mask/batch", {"texts": ["a"], "entities": ["A"] * 129}),
            ("guard", {"target": TARGET, "text": ""}),
            ("guard", {"target": TARGET, "text": "a", "destination": "x" * 257}),
            ("guard", {"target": "unknown", "text": "a"}),
            ("guard", {"target": TARGET, "text": "a", "entities": ["A"]}),
            ("guard/batch", {"target": TARGET, "texts": ["x"], "policy": None}),
        ]:
            assert api.post("/v1/" + path, json=body).status_code == 422
        assert not calls
        texts = ["🚀" * 249901] + ["x"] * 99
        assert api.post("/v1/detect/batch", json={"texts": texts}).status_code == 200
        assert calls == list(map(len, texts))


def test_processing_error_discards_earlier_results_and_private_details(caplog):
    class Broken:
        def detect(self, text):
            if text == "private":
                raise RuntimeError(text)
            return []

    with TestClient(create_app(Recognizer(Settings(model=None), extra=[Broken()]))) as api:
        batch = {"texts": ["earlier", "private"]}
        for path, body in [
            ("detect/batch", batch),
            ("mask/batch", batch),
            ("guard/batch", {**batch, "target": TARGET}),
            ("guard", {"text": "private", "target": "telemetry"}),
        ]:
            result = api.post("/v1/" + path, json=body)
            assert result.status_code == 503 and "results" not in result.json()
            assert result.headers["cache-control"] == "no-store"
            for marker in ("private", "earlier"):
                assert marker not in result.text and marker not in caplog.text
