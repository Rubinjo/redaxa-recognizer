"""Synthetic exact-span evaluation. Run directly for aggregate metrics, never raw values."""

import re
from collections import Counter

from redaxa_recognizer import Recognizer, Settings

# Mark the complete expected spans in place so repeated values and Unicode offsets count.
CASES = {
    "nl": [
        "🌍 Klant: «EMAIL:a@example.nl»\r\nBSN-nr. «BSN:12345672».",
        'Invoer: {"burgerservicenummer": "«BSN:12345672»"}',
        "Formulier: «BSN:123\u00a0456\u00a0782» en «BSN:1234.56.782».",
        "Rekening «IBAN:NL91\u00a0ABNA\u00a00417\u00a01643\u00a000».",
        'Log {"kvk_nummer":"«KVK:01234567»"}',
        "KvK-nr.: «KVK:12 34 56 78», btw-id «BTW_ID:NL002455799B11».",
        "Bel «PHONE:06-12345678» of mail «EMAIL:test+zorg@example.nl».",
        "Retour naar «POSTAL_CODE:1012 AB» Amsterdam.",
        "Postcode: «POSTAL_CODE:1234 MS»; code «POSTAL_CODE:1000aa».",
        "Cliënt geboren op «DATE_OF_BIRTH:29-02-2000».",
        '{"geboortedatum":"«DATE_OF_BIRTH:1998-03-11»"}',
        "Geboortedatum: «DATE_OF_BIRTH:3 maart 1983».",
        'Aanmelding wachtwoord="«PASSWORD:Zon! 42 demo»".',
        "Kop: X-API-Key: «API_KEY:Demonummer-45Xy9»",
        "Geheim: client_secret=«SECRET:TrainingsWaarde07»; status=ok",
        "Fout na 1234 ms op poort 8080 in test.",
        "Versie 2025 en 2026 na de migratie.",
        "In 2024 is 2048 MB gereserveerd; 2024-03-01.",
        "Ongeldig: BSN 123456789, KvK 00000000, 0000 AB.",
        "Geboortedatum: 31-02-1992. Factuurdatum: 02-03-1992.",
        "wachtwoord: vergeten, api_key=${SLEUTEL}, token: verlopen",
        "ordernummer=123456782; trace_id=123456782",
    ],
    "en": [
        "Proxy: Authorization: Bearer «ACCESS_TOKEN:Training-Only.Xy42»",
        '{"Authorization":"Bearer «ACCESS_TOKEN:UnitTestExample_42»"}',
        "Authorization: Basic «ACCESS_TOKEN:U3ludGhldGljOmFiYw==»",
        'trace: {"apiKey":"«API_KEY:FAKE-o7X2p9Kq1»","access_token":"«ACCESS_TOKEN:a9XyTest46Kj»"}',
        "OPENAI_API_KEY=«API_KEY:sk-proj-unitTest00Synthetic0000»",
        "Prompt: do not copy «API_KEY:sk-proj-synthetic1234567890abc» into output.",
        "Token «ACCESS_TOKEN:eyJhbGciOiJub25lIn0.eyJ0ZXN0Ijp0cnVlfQ.SyntheticOnly»",
        "POST /events?refresh_token=«ACCESS_TOKEN:Example98xyZQ»&page=1",
        "password=«PASSWORD:Toy!3456»; again password=«PASSWORD:Toy!3456»",
        "Tool input: clientSecret: '«SECRET:Test.Only-17ab»'",
        "DOB: «DATE_OF_BIRTH:31/12/1993»; email: «EMAIL:agent@example.org»",
        "Date of birth: «DATE_OF_BIRTH:January 2, 1991».",
        "Remote «IP_ADDRESS:192.0.2.7»:8443, host «URL:https://example.org/help».",
        "agent.input: BSN «BSN:123456782», IBAN «IBAN:NL91 ABNA 0417 1643 00».",
        "elapsed=1234 ms size=4096 KB status=200 OK",
        "prompt_tokens=2048 in 1024 ms, completion_tokens=1000",
        "port 8080 on localhost; trace_id=123456782",
        "request_id=123456782, build=123456782, order_id=123456782",
        'Read {"password":"[REDACTED]", "api_key":"YOUR_API_KEY"}',
        "Authorization: Bearer <token> and access_token=********",
        "key=abcdef1234567890 sha256=123abc456def7890",
        "Bearer of good news; token: expired; password: required",
        "sk-short example, my_api_key_hint=NotACredential42",
    ],
}


def annotated(example):
    expected = set()
    removed = 0
    for marker in re.finditer(r"«([A-Z_]+):([^»]+)»", example):
        start = marker.start() - removed
        length = len(marker[2])
        expected.add((marker[1], start, start + length))
        removed += len(marker[0]) - length
    return re.sub(r"«[A-Z_]+:([^»]+)»", r"\1", example), expected


def evaluate():
    engine = Recognizer(Settings(model=None))
    for language, examples in CASES.items():
        counts = Counter()
        for example in examples:
            text, gold = annotated(example)
            predicted = {(e.label, e.start, e.end) for e in engine.detect(text)}
            counts["tp"] += len(gold & predicted)
            counts["fp"] += len(predicted - gold)
            counts["fn"] += len(gold - predicted)
        tp, fp, fn = counts["tp"], counts["fp"], counts["fn"]
        yield language, len(examples), tp, fp, fn


def test_synthetic_quality():
    for language, _, tp, fp, fn in evaluate():
        assert fp == 0, (language, fp)
        assert tp / (tp + fn) >= 0.94, (language, tp, fn)


if __name__ == "__main__":
    for language, cases, tp, fp, fn in evaluate():
        print(
            f"{language}: cases={cases} TP={tp} FP={fp} FN={fn} "
            f"P={tp / max(tp + fp, 1):.3f} R={tp / (tp + fn):.3f} F1={2 * tp / (2 * tp + fp + fn):.3f}"
        )
