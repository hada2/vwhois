"""Shared helpers for procedural TLD parsers (the ``procedural`` strategy).

These were duplicated verbatim across ~18 per-TLD modules. The semantics
here match those copies exactly:

- ``add_field`` strips and appends without deduping; callers that need
  unique values run ``dedupe_inplace`` at the end (the historical shape).
- ``first`` / ``findall`` return stripped matches.

TLD-specific section logic (address joining, registry-specific cleanups)
stays in each TLD module per docs/parsers.md.
"""

import re
from typing import List, Optional

from vwhois._core.whois_data import WhoisDataExt


def normalize(text: str) -> str:
    return (text or "").replace("\r\n", "\n").replace("\r", "\n")


def first(pattern: str, text: str, flags: int = re.M) -> Optional[str]:
    match = re.search(pattern, text, flags)
    return match.group(1).strip() if match else None


def findall(pattern: str, text: str, flags: int = re.M) -> List[str]:
    return [x.strip() for x in re.findall(pattern, text, flags) if str(x).strip()]


def add_field(info: WhoisDataExt, field: str, value: Optional[str]) -> None:
    if value is None:
        return
    v = value.strip() if isinstance(value, str) else value
    if not v:
        return
    if hasattr(info, field):
        getattr(info, field).append(v)


def dedupe_inplace(info: WhoisDataExt) -> None:
    for field, values in list(info.__dict__.items()):
        if not isinstance(values, list) or not values:
            continue
        seen = set()
        deduped = []
        for value in values:
            if value not in seen:
                seen.add(value)
                deduped.append(value)
        setattr(info, field, deduped)
