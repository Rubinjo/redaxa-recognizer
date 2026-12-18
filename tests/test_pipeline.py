import asyncio

import pytest

from redaxa_recognizer import Entity, MaskPolicy, ModelSettings, Recognizer, Settings, mask


def span(text, start, end, label="PERSON", score=None):
    return Entity(
        label=label, start=start, end=end, value=text[start:end], source="model", confidence=score
    )


class Fixed:
    def __init__(self, *entities):
        self.entities = entities

    def detect(self, text):
        return self.entities


def test_duplicates_normalization_and_thresholds():
    text = "a@b.nl Jo"
    low = span(text, 7, 9, "first-name", 0.6)
    high = span(text, 0, 6, "email", 0.93)
    other = span(text, 0, 6, "email", 0.3)
    settings = Settings(
        model=None, rules={"email"}, aliases={"first-name": "PERSON"}, thresholds={"PERSON": 0.7}
    )
    for detector in (Fixed(low, high, other), Fixed(other, high, low)):
        engine = Recognizer(settings, extra=[detector])
        assert engine.detect(text) == [
            high.model_copy(update={"label": "EMAIL", "original_label": "email"})
        ]
    settings = Settings(model=None, rules=set(), aliases={"first-name": "PERSON"})
    assert Recognizer(settings, extra=[Fixed(low)]).detect(text)[0].label == "PERSON"


def test_overlaps_keep_evidence_and_cover_every_sensitive_character():
    text = "abcdefghijklmnop"
    entities = [
        span(text, 5, 9, "OTHER"),
        span(text, 2, 6),
        span(text, 8, 11),
        span(text, 11, 13),
        span(text, 2, 4),
    ]
    engine = Recognizer(Settings(model=None, rules=set()), extra=[Fixed(*entities)])
    assert [(e.start, e.end) for e in engine.detect(text)] == [
        (2, 6),
        (2, 4),
        (5, 9),
        (8, 11),
        (11, 13),
    ]
    assert engine.sanitize(text) == "ab[PERSON][PERSON]nop"
    assert mask(text, reversed(entities)) == "ab[PERSON][PERSON]nop"
    assert mask(text, entities, MaskPolicy(exclude={"OTHER"})) == "ab[PERSON]gh[PERSON][PERSON]nop"


def test_mask_rejects_stale_out_of_bounds_and_invalid_offsets():
    with pytest.raises(ValueError):
        mask("Joy", [span("Bob", 0, 3)])
    with pytest.raises(ValueError):
        mask("Bo", [span("Bob", 0, 3)])
    for start, end in [(-1, 2), (0, 0), (3, 1), (0, 4)]:
        with pytest.raises(ValueError):
            span("Bob", start, end)
    with pytest.raises(ValueError):
        Recognizer(Settings(model=None), extra=[Fixed(span("Bob", 0, 3))]).sanitize("Joy")


def test_mask_strategies_markdown_and_async():
    text = "# 🍀\r\n**a@b.nl** | b@b.nl | a@b.nl\n[link](https://site.nl)\n"
    engine = Recognizer(Settings(model=None))
    policy = MaskPolicy(strategy="numbered", exclude={"URL"})
    expected = "# 🍀\r\n**[EMAIL_1]** | [EMAIL_2] | [EMAIL_1]\n[link](https://site.nl)\n"
    assert engine.sanitize(text, policy) == expected
    assert asyncio.run(engine.asanitize(text, policy)) == expected
    assert asyncio.run(engine.adetect(text)) == engine.detect(text)
    assert engine.sanitize("b@b.nl", policy) == "[EMAIL_1]"
    assert engine.sanitize("a@b.nl", MaskPolicy(strategy="redact")) == "[REDACTED]"
    assert engine.sanitize("a@b.nl", MaskPolicy(replacements={"EMAIL": "***"})) == "***"
    assert engine.sanitize("") == ""


def test_nested_sensitive_address_inside_excluded_url():
    engine = Recognizer(Settings(model=None, masking=MaskPolicy(exclude={"URL"})))
    text = "https://example.nl/?mail=jan@example.nl"
    assert [e.label for e in engine.detect(text)] == ["URL", "EMAIL"]
    assert engine.sanitize(text) == "https://example.nl/?mail=[EMAIL]"


def test_config_errors_and_rule_selection():
    with pytest.raises(ValueError):
        Settings(rules={"typo"})
    with pytest.raises(ValueError):
        Settings(thresholds={"PERSON": 1.1})
    with pytest.raises(ValueError):
        ModelSettings(chunk_overlap=64, chunk_size=64)
    with pytest.raises(ValueError):
        Recognizer(Settings(model=None, rules=set()))
    engine = Recognizer(Settings(model=None, rules={"bsn"}))
    assert engine.sanitize("123456782 a@b.nl") == "[BSN] a@b.nl"
