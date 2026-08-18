"""Dates to ISO 8601.

Registries write 762 distinct date formats across the dev corpus, which is
the single biggest obstacle to comparing two lookups. Most of them differ
only in punctuation and can be read without knowing anything about the
registry: anything year-first (``2008-02-18``, ``20240805``, ``2018. 11. 16.``)
and anything with an English month name (``31-Jul-2028``, ``January 19 1998``)
says which component is which.

Two things are deliberately not inferred:

**Component order.** ``17.06.2020`` is 17 June to a European registry and
invalid to an American one, and the value cannot say which. It is only read
when the TLD's module declares ``date_order = "day_first"`` -- every registry
in the corpus that writes an ambiguous date writes the day first, but that is
a fact about those twenty registries, recorded next to each one's parser,
not a rule about dates. An undeclared TLD keeps the raw value.

**The clock the time is on.** An offset is carried through when the registry
prints one (``Z``, ``+0000``, ``+03:00``, ``(UTC+8)``, ``GMT+1``); when it
prints none, the result is a local time with no offset, because converting it
to UTC would require assuming a timezone the registry never gave. Named zone
abbreviations (``JST``, ``CLST``) are not resolved either -- some are
unambiguous and some are not, and telling them apart is a table this module
does not want to own -- so a value carrying one stays raw in full.

Sub-second digits are dropped. Registries that emit them disagree on how many
(``.0Z``, ``.462Z``, ``.140132Z``), which defeats the comparison the caller
turned this on for, and the exact value is still in ``raw.whois``.
"""

import datetime
import re

from vwhois._core import whois_parser

_MONTHS = {
    name: number
    for number, name in enumerate(
        ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), start=1
    )
}

# A trailing zone, either parenthesised ("(UTC+8)") or bare ("Z", "+03:00").
_ZONE_TAIL = re.compile(
    r"^(?P<body>.*?)(?:\s*\((?P<paren>[^)]*)\)|\s*(?P<bare>Z|(?:UTC|GMT)\s*[+-]?\d{0,2}:?\d{0,2}|[+-]\d{1,2}:?\d{0,2}))$"
)
_OFFSET = re.compile(r"^(?:UTC|GMT)?\s*(?P<sign>[+-])(?P<hours>\d{1,2})(?::?(?P<minutes>\d{2}))?$")
_HAS_TIME = re.compile(r"\d{1,2}:\d{2}")
_TIME_TAIL = re.compile(r"^(?P<date>.*?)(?:[T ](?P<hour>\d{1,2}):(?P<minute>\d{2})(?::(?P<second>\d{2}))?(?:\.\d+)?)?$")

_YEAR_FIRST = (
    re.compile(r"^(?P<year>\d{4})-(?P<month>\d{1,2})-(?P<day>\d{1,2})$"),
    re.compile(r"^(?P<year>\d{4})\.\s*(?P<month>\d{1,2})\.\s*(?P<day>\d{1,2})\.?$"),
    re.compile(r"^(?P<year>\d{4})/(?P<month>\d{1,2})/(?P<day>\d{1,2})$"),
    re.compile(r"^(?P<year>\d{4})(?P<month>\d{2})(?P<day>\d{2})$"),
)
_DAY_MONTH_NAME = re.compile(r"^(?P<day>\d{1,2})[-. ](?P<month>[A-Za-z]{3,9})\.?[-. ](?P<year>\d{4})$")
_MONTH_NAME_DAY = re.compile(r"^(?P<month>[A-Za-z]{3,9})\.?[- ](?P<day>\d{1,2}),?[- ](?P<year>\d{4})$")
_ALL_NUMERIC = re.compile(r"^(?P<first>\d{1,2})[.\-/](?P<second>\d{1,2})[.\-/](?P<year>\d{4})$")

_DAY_FIRST_BY_TLD = {}


def _writes_day_first(tld):
    """Whether the TLD's parser module declares a day-first date order."""
    if tld is None:
        return False
    if tld not in _DAY_FIRST_BY_TLD:
        module = whois_parser.module_for(tld)
        _DAY_FIRST_BY_TLD[tld] = getattr(module, "date_order", None) == "day_first"
    return _DAY_FIRST_BY_TLD[tld]


def _read_offset(token):
    """``+HH:MM`` for a zone token, or None when it is not one we can read."""
    token = token.strip()
    if token in ("Z", "UTC", "GMT"):
        return "+00:00"
    match = _OFFSET.match(token)
    if not match:
        return None
    hours, minutes = int(match.group("hours")), int(match.group("minutes") or 0)
    if hours > 14 or minutes > 59:
        return None
    return f"{match.group('sign')}{hours:02d}:{minutes:02d}"


def _split_offset(text):
    """Split a trailing zone off ``text``.

    Returns ``(body, offset)``, where offset is None when the value carries
    no zone at all, or ``(None, None)`` when it ends in something zone-shaped
    that cannot be read -- ``(JST)`` and ``(Changed)`` alike, since neither
    can be turned into an offset and neither can be dropped.
    """
    match = _ZONE_TAIL.match(text)
    if not match:
        return text, None
    parenthesised = match.group("paren") is not None
    token = match.group("paren") if parenthesised else match.group("bare")
    # In "2026-05-01" the "-01" is the day, not an offset: a sign-and-digits
    # tail is only a zone when a clock time precedes it.
    if not parenthesised and token[0] in "+-" and not _HAS_TIME.search(match.group("body")):
        return text, None
    offset = _read_offset(token)
    if offset is None:
        return (None, None) if parenthesised else (text, None)
    return match.group("body").strip(), offset


def _read_date(text, tld):
    """``(year, month, day)`` for a date we can read unambiguously, else None."""
    for pattern in _YEAR_FIRST:
        match = pattern.match(text)
        if match:
            return int(match.group("year")), int(match.group("month")), int(match.group("day"))

    for pattern in (_DAY_MONTH_NAME, _MONTH_NAME_DAY):
        match = pattern.match(text)
        if match:
            month = _MONTHS.get(match.group("month")[:3].lower())
            if month is not None:
                return int(match.group("year")), month, int(match.group("day"))
            return None

    match = _ALL_NUMERIC.match(text)
    if match and _writes_day_first(tld):
        return int(match.group("year")), int(match.group("second")), int(match.group("first"))
    return None


def normalize(value, tld=None):
    """``value`` as ISO 8601, or unchanged when it cannot be read for certain."""
    body, offset = _split_offset(value.strip())
    if body is None:
        return value

    match = _TIME_TAIL.match(body)
    if not match:
        return value

    parts = _read_date(match.group("date").strip(), tld)
    if parts is None:
        return value
    try:
        day = datetime.date(*parts)
    except ValueError:
        return value  # a real-looking date that never existed (2021-02-30)

    if match.group("hour") is None:
        # An offset with nothing to offset says nothing; keep the raw value
        # rather than publish a date that quietly dropped part of itself.
        return value if offset else day.isoformat()

    try:
        clock = datetime.time(int(match.group("hour")), int(match.group("minute")), int(match.group("second") or 0))
    except ValueError:
        return value

    stamp = f"{day.isoformat()}T{clock.isoformat()}"
    if offset:
        stamp += "Z" if offset == "+00:00" else offset
    return stamp
