import os
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from redaxa_recognizer import ModelSettings, Recognizer, Settings


def test_reuse_model_and_forward_settings(monkeypatch):
    gliner = Mock()
    model = gliner.from_pretrained.return_value.eval.return_value
    model.extract_entities_long.return_value = {
        "entities": {
            "client name": [{"text": "Noor", "start": 2, "end": 6, "confidence": 0.94}],
            "project": [],
        }
    }
    monkeypatch.setitem(sys.modules, "gliner2", SimpleNamespace(GLiNER2=gliner))
    config = ModelSettings(
        checkpoint="local-model",
        labels=("client name", "project"),
        threshold=0.6,
        batch_size=3,
        chunk_size=128,
        chunk_overlap=16,
    )
    engine = Recognizer(Settings(model=config, rules=frozenset()))
    for _ in range(2):
        (entity,) = engine.detect("🌱 Noor")
        assert entity.label == "CLIENT_NAME"
        assert entity.original_label == "client name"
        assert entity.confidence == 0.94
        assert entity.value == "Noor" and entity.source == "model"
    assert engine.detect("   ") == []
    gliner.from_pretrained.assert_called_once_with("local-model", map_location="cpu")
    assert model.extract_entities_long.call_count == 2
    model.extract_entities_long.assert_called_with(
        "🌱 Noor",
        ["client name", "project"],
        threshold=0.6,
        chunk_size=128,
        chunk_overlap=16,
        batch_size=3,
        include_confidence=True,
        include_spans=True,
        overlap_policy="allow",
    )


@pytest.mark.skipif(os.getenv("RUN_MODEL_TESTS") != "1", reason="requires model weights")
def test_local_checkpoint_dutch_english_and_long_document():
    engine = Recognizer(
        Settings(rules=frozenset(), model=ModelSettings(chunk_size=64, chunk_overlap=16))
    )
    for text, expected in [
        ("Mijn naam is Jan de Vries. Mijn e-mail is jan@example.nl.", "Jan de Vries"),
        ("My name is Alice Smith and I live at 42 Baker Street.", "Alice Smith"),
        ("🍀 Dit is een zin. " * 25 + "E-mail: jan@example.nl", "jan@example.nl"),
    ]:
        entities = engine.detect(text)
        assert any(e.value == expected and e.confidence is not None for e in entities)
        assert all(text[e.start : e.end] == e.value for e in entities)
