"""Optional canonicalisation of parsed values.

Parsing keeps whatever the registry printed (design.md §5): a date stays in
the registry's own format, a country in the registry's own spelling. That is
the right default -- it is the answer that was actually given -- but it makes
values from different registries incomparable. ``normalize`` is the opt-in
that rewrites the finished result into one spelling per concept, so a caller
who wants to sort by creation date or group by country can.

Two rules hold for every normaliser here, and they are what makes the option
safe to turn on wholesale:

1. **Nothing is guessed.** A value that cannot be canonicalised with
   certainty is left exactly as the registry printed it. No field is dropped
   and no field changes length, so ``data`` has the same keys either way.
   ``17.06.2020`` is only read as 17 June when the TLD's module says the
   registry writes the day first; where it does not, the value stays.
2. **Placeholders are not touched.** ``REDACTED FOR PRIVACY`` in a country
   field is the registry's answer, not a country, and rewriting it is not
   this module's job -- ``exclude_placeholders`` is (design.md §5).

Like ``exclude_placeholders``, this runs on the finished result. Parsing is
identical either way, and the raw responses in ``raw.whois`` are untouched,
so the original value of anything rewritten here remains recoverable.
"""

from vwhois._core import placeholders
from vwhois._core.normalize import countries, dates, dnssec, hosts, statuses
from vwhois._core.normalize.fields import kind_for_field

# The normalisers that ``normalize=True`` turns on. Membership is the whole
# contract of that flag: a normaliser is listed here only when it can leave
# an unrecognised value alone, so enabling all of them cannot corrupt a field.
KINDS = frozenset({"country", "date", "dnssec", "host", "status"})

_NORMALIZERS = {
    "country": countries.normalize,
    "dnssec": dnssec.normalize,
    "host": hosts.normalize,
    "status": statuses.normalize,
}


def resolve(option):
    """Turn the public ``normalize`` argument into the set of kinds to run.

    ``None`` and ``False`` mean none, ``True`` means all of ``KINDS``, a
    string names one kind, and any other iterable names several. Unknown
    names raise rather than being ignored, because a silently misspelled
    kind looks exactly like a normaliser that did nothing (policy.md §13).
    """
    if option is None or option is False:
        return frozenset()
    if option is True:
        return KINDS
    if isinstance(option, str):
        option = (option,)
    try:
        requested = frozenset(option)
    except TypeError:
        raise TypeError(f"normalize must be bool, str, or an iterable of str, got {type(option).__name__}") from None
    non_str = sorted(repr(k) for k in requested if not isinstance(k, str))
    if non_str:
        raise TypeError(f"normalize names must be str, got {', '.join(non_str)}")
    unknown = sorted(requested - KINDS)
    if unknown:
        raise ValueError(f"unknown normalize kind(s): {', '.join(unknown)}; known kinds: {', '.join(sorted(KINDS))}")
    return requested


def apply(data, kinds, tld=None):
    """Return ``data`` with the requested normalisers applied to each value.

    ``tld`` is what lets the date normaliser consult the TLD's module for a
    day-first declaration; without it, ambiguous dates stay raw.
    """
    if not kinds:
        return data

    out = {}
    for field, values in data.items():
        kind = kind_for_field(field)
        if kind is None or kind not in kinds or not isinstance(values, list):
            out[field] = values
            continue
        normalize_one = (lambda v: dates.normalize(v, tld)) if kind == "date" else _NORMALIZERS[kind]
        out[field] = [
            value if not isinstance(value, str) or placeholders.is_placeholder(value) else normalize_one(value)
            for value in values
        ]
    return out
