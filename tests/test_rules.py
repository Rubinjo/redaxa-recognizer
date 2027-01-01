import pytest

from redaxa_recognizer.rules import RULES


@pytest.mark.parametrize(
    ("rule", "value"),
    [
        ("bsn", "123456782"),
        ("bsn", "1234.56.782"),
        ("bsn", "123-456-782"),
        ("postal_code", "1234 AB"),
        ("postal_code", "1000aa"),
        ("phone", "06-12345678"),
        ("phone", "+31 (0)6 1234 5678"),
        ("phone", "020 123 4567"),
        ("phone", "0031 6 12345678"),
        ("phone", "(030) 123 4567"),
        ("iban", "NL91 ABNA 0417 1643 00"),
        ("iban", "nl91abna0417164300"),
        ("btw", "NL002455799B11"),
        ("btw", "NL004495445B01"),
        ("email", "a.b+work@kontakt.example.nl"),
        ("email", "o'brien@example.com"),
        ("url", "www.example.org"),
        ("url", "https://example.nl/p_(q)?key=123&v=x"),
        ("url", "http://[::1]:8000/test"),
        ("ip", "192.0.2.42"),
        ("ip", "2001:db8::1"),
        ("ip", "::1"),
        ("ip", "::ffff:192.0.2.1"),
        ("ip", "2001:db8:0:1:2:3:4:5"),
    ],
)
def test_valid(rule, value):
    prefix = "🇳🇱 café — "
    text = prefix + value + "."
    (entity,) = RULES[rule].detect(text)
    assert entity.value == value == text[entity.start : entity.end]
    assert entity.source == "regex"
    assert entity.start == len(prefix)


@pytest.mark.parametrize(
    ("rule", "text"),
    [
        ("bsn", "000000000 123456789 12345672 X123456782 11234567822"),
        ("postal_code", "0123 AB 1111SS 1234 SA 1012 SD 2025 is in 12345ABC"),
        ("phone", "1234567890, 06-123, +1 415 555 0199, 06-123456789"),
        ("iban", "NL92 ABNA 0417 1643 00 NL91ABNA04171643001 DE89370400440532013000"),
        ("btw", "NL002455799B12 NL004495445B00 004495445B01 NL123456789B90"),
        ("kvk", "12345678 KVK: 123456789 KVK: 00000000"),
        ("email", "bad..mail@example.com test@-demo.nl foo@bar foo@bar..nl"),
        ("ip", "256.1.1.1 1.2.3.4.5 12:34:56 2001:db8:::1 1234:xyz 01.2.3.4"),
        ("url", "https:// http://bad..com http://foo.org:67890/ hi.example.nl"),
        ("bsn", 'trace_id=123456782 {"requestId":"123456782"} ordernummer=123456782'),
        ("kvk", "KvK-nummer: 00 00 00 00"),
        ("postal_code", "2048MB elapsed=1000 ms, 1999 na, 8000 on, postcode: 1234 SS"),
        ("date_of_birth", "DOB 29-02-1900, geboren op 1/2-1980, factuurdatum: 2025-05-01"),
        ("secrets", "Bearer <redacted> token=TotalTokenCount API_KEY=NOT_A_REAL_API_KEY"),
        ("secrets", 'password="reset required" wachtwoord: vergeten secret=REDACTED_TOKEN_VALUE'),
        ("secrets", "api_key=${OPENAI_API_KEY} token=1234567890123456 password=********"),
        ("secrets", "prompt_tokens=4000 trace_id=abcd1234efgh5678 sk-short"),
    ],
)
def test_invalid(rule, text):
    assert not list(RULES[rule].detect(text))


@pytest.mark.parametrize(
    ("rule", "text", "value"),
    [
        ("bsn", "BSN: 12345672", "12345672"),
        ("kvk", "KvK-nummer: 01234567", "01234567"),
        ("kvk", "Kamer van Koophandel nr. 12345678", "12345678"),
        ("ip", "192.0.2.1:8080", "192.0.2.1"),
        ("ip", "ip:192.0.2.1", "192.0.2.1"),
        ("ip", "IP:2001:db8::1", "2001:db8::1"),
        ("url", "[docs](https://example.org/a_(b)).", "https://example.org/a_(b)"),
        ("bsn", '{"bsn_nr": "12345672"}', "12345672"),
        ("kvk", "KvK-nummer: 12 34 56 78", "12 34 56 78"),
        ("date_of_birth", "geboortedatum: 29.02.2000", "29.02.2000"),
        ("postal_code", '{"postal_code":"2050 MB"}', "2050 MB"),
    ],
)
def test_context_is_outside_span(rule, text, value):
    (entity,) = RULES[rule].detect(text)
    assert text[entity.start : entity.end] == value


@pytest.mark.parametrize(
    ("prefix", "raw", "suffix", "label"),
    [
        ("Authorization: Bearer ", "TestTokenAbc12345", ".", "ACCESS_TOKEN"),
        ('{"password":"', r"Fake\" value 42", '"}', "PASSWORD"),
        ("?client_secret=", "Synthetic42-value", "&page=1", "SECRET"),
        ("OPENAI_API_KEY=", "sk-proj-synthetic-0123456789", ";", "API_KEY"),
        ("prompt: ", "ghp_synthetic0123456789abcd", ",", "ACCESS_TOKEN"),
    ],
)
def test_secret_value_only_once(prefix, raw, suffix, label):
    text = "🍀 " + prefix + raw + suffix
    (entity,) = RULES["secrets"].detect(text)
    assert entity.label == label
    assert entity.value == text[entity.start : entity.end] == raw
