"""Independent, local detectors. No registry lookups or network validation."""

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import date
from ipaddress import ip_address
from urllib.parse import urlsplit

import phonenumbers
from stdnum import iban
from stdnum.nl import bsn, btw

from .entities import Detector, Entity
from .secrets import Secrets


def _entity(label: str, start: int, value: str) -> Entity:
    return Entity(label=label, start=start, end=start + len(value), value=value, source="regex")


@dataclass(frozen=True)
class PatternDetector:
    label: str
    pattern: re.Pattern[str]
    validate: Callable[[str], bool] | None = None

    def detect(self, text: str) -> Iterator[Entity]:
        for match in self.pattern.finditer(text):
            value = match["value"]
            if self.validate is None or self.validate(value):
                yield _entity(self.label, match.start("value"), value)


class DutchPhone:
    def detect(self, text: str) -> Iterator[Entity]:
        for match in phonenumbers.PhoneNumberMatcher(text, "NL"):
            if phonenumbers.is_valid_number_for_region(match.number, "NL"):
                yield _entity("PHONE", match.start, match.raw_string)


def _valid_ip(value: str) -> bool:
    try:
        ip_address(value)
    except ValueError:
        return False
    return True


_HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"(?:{_HOST_LABEL}\.)+[a-z]{{2,63}}", re.IGNORECASE | re.ASCII)


def _valid_email(value: str) -> bool:
    local, host = value.split("@")
    return (
        len(value) <= 254
        and not local.startswith(".")
        and not local.endswith(".")
        and ".." not in local
        and bool(_DOMAIN.fullmatch(host))
    )


def _valid_url(value: str) -> bool:
    try:
        url = urlsplit("https://" + value if value.lower().startswith("www.") else value)
        host = url.hostname or ""
        if url.port == 0:
            return False
        return _valid_ip(host) or bool(_DOMAIN.fullmatch(host.encode("idna").decode("ascii")))
    except (ValueError, UnicodeError):
        return False


class WebURL:
    pattern = re.compile(r"""(?<!\w)(?:https?://|www\.)[^\s<>"'`|]+""", re.IGNORECASE)

    def detect(self, text: str) -> Iterator[Entity]:
        for match in self.pattern.finditer(text):
            value = match[0].rstrip(".,!?:;*")
            # Leave Markdown link closers outside the span, including nested URL parentheses.
            for left, right in (("(", ")"), ("[", "]"), ("{", "}")):
                excess = value.count(right) - value.count(left)
                if excess > 0:
                    value = value[: max(len(value.rstrip(right)), len(value) - excess)]
            if _valid_url(value):
                yield _entity("URL", match.start(), value)


# Eight-digit BSNs have lost a leading zero and require explicit context.
_BSN = re.compile(
    r"(?<!\w)(?P<value>[0-9]{9}|[0-9]{4}[ .\u00a0-][0-9]{2}[ .\u00a0-][0-9]{3}"
    r"|[0-9]{3}[ .\u00a0-][0-9]{3}[ .\u00a0-][0-9]{3})(?!\w)"
)
_NUMBER_CUE = r"""(?:[ \t_-]*(?:nummer|nr\.?|number|no\.?))?["']?[ \t:#=-]*["']?"""
_SHORT_BSN = re.compile(
    rf"\b(?:bsn|burgerservicenummer){_NUMBER_CUE}(?P<value>[0-9]{{8}})(?!\w)", re.IGNORECASE
)
_LOG_NUMBER = re.compile(
    r"""\b(?:(?:trace|request|order|build|span|session)(?:[_-]?(?:id|nummer|number))?"""
    r"""|timestamp)["']?[ \t]*[:=][ \t]*["']?$""",
    re.IGNORECASE,
)


class DutchBSN:
    def detect(self, text: str) -> Iterator[Entity]:
        for match in _BSN.finditer(text):
            start, value = match.start(), match["value"]
            # One in eleven arbitrary nine-digit log IDs can pass the 11-proef.
            if len(value) == 9 and _LOG_NUMBER.search(text, max(0, start - 48), start):
                continue
            if bsn.is_valid(value):
                yield _entity("BSN", start, value)
        yield from PatternDetector("BSN", _SHORT_BSN, bsn.is_valid).detect(text)


class DutchPostcode:
    pattern = re.compile(r"(?<!\w)[1-9][0-9]{3}[ \u00a0]?[A-Za-z]{2}(?!\w)")
    cue = re.compile(r"""\b(?:post[ _-]?code|postal[ _-]?code)["']?[ \t:=]*["']?$""", re.IGNORECASE)
    words = re.compile("in|is|en|de|te|op|om|of|to|at|by|as|on|na|nu|er|al|we|it|or|an|be")
    units = re.compile("MS|NS|US|KB|MB|GB|TB|HZ|PX|MM|CM|KM|KG|OK", re.IGNORECASE)

    def detect(self, text: str) -> Iterator[Entity]:
        for match in self.pattern.finditer(text):
            start, value = match.start(), match[0]
            suffix = value[-2:]
            if suffix.upper() in {"SA", "SD", "SS"}:
                continue
            ambiguous = self.units.fullmatch(suffix) or (
                len(value) == 7 and self.words.fullmatch(suffix)
            )
            if ambiguous and not self.cue.search(text, max(0, start - 32), start):
                continue
            yield _entity("POSTAL_CODE", start, value)


def _birth_date(value: str) -> bool:
    first, middle, last = re.split(r"[-./]", value)
    year, day = (first, last) if len(first) == 4 else (last, first)
    try:
        born = date(int(year), int(middle), int(day))
    except ValueError:
        return False
    return 1900 <= born.year and born <= date.today()


RULES: dict[str, Detector] = {
    "secrets": Secrets(),
    "bsn": DutchBSN(),
    "postal_code": DutchPostcode(),
    "date_of_birth": PatternDetector(
        "DATE_OF_BIRTH",
        re.compile(
            r"""\b(?:geboorte[ _-]?datum|geboren op|dob|date[ _-]?of[ _-]?birth|birth[ _-]?date)"""
            r"""["']?[ \t:=]*["']?(?P<value>[0-9]{4}-[0-9]{2}-[0-9]{2}"""
            r"|[0-9]{1,2}(?P<sep>[-./])[0-9]{1,2}(?P=sep)[0-9]{4})(?!\w)",
            re.IGNORECASE,
        ),
        _birth_date,
    ),
    "phone": DutchPhone(),
    "iban": PatternDetector(
        "IBAN",
        re.compile(
            r"(?<!\w)(?P<value>NL[0-9]{2}[ \u00a0]?[A-Z]{4}"
            r"[ \u00a0]?[0-9]{4}[ \u00a0]?[0-9]{4}[ \u00a0]?[0-9]{2})(?!\w)",
            re.IGNORECASE,
        ),
        iban.is_valid,
    ),
    "kvk": PatternDetector(
        "KVK",
        re.compile(
            rf"\b(?:kvk|kamer van koophandel){_NUMBER_CUE}"
            r"(?P<value>[0-9]{8}|[0-9]{2}(?:[ \u00a0][0-9]{2}){3})(?!\w)",
            re.IGNORECASE,
        ),
        lambda value: bool(value.strip("0 \u00a0")),
    ),
    "btw": PatternDetector(
        "BTW_ID",
        re.compile(
            r"(?<!\w)(?P<value>NL ?[0-9]{3}[ .]?[0-9]{3}[ .]?[0-9]{3} ?B ?[0-9]{2})(?!\w)",
            re.IGNORECASE,
        ),
        btw.is_valid,
    ),
    "email": PatternDetector(
        "EMAIL",
        re.compile(
            r"(?<![\w.+%-])(?P<value>[\w.+%-](?:[\w.'+%-]{0,62}[\w+%-])?"
            r"@[a-zA-Z0-9.-]{1,252}[a-zA-Z])(?![\w-]|\.\w)"
        ),
        _valid_email,
    ),
    "url": WebURL(),
    "ip": PatternDetector(
        "IP_ADDRESS",
        re.compile(
            r"(?:(?<![\w:])|(?<=[g-zG-Z_]:))(?<![0-9]\.)(?P<value>(?:[0-9]{1,3}\.){3}[0-9]{1,3}"
            r"|(?=[a-fA-F0-9]{0,4}:)[a-fA-F0-9:]{2,39}(?:\.[0-9]{1,3}){0,3}(?!:))"
            r"(?!\w|\.[0-9])"
        ),
        _valid_ip,
    ),
}
