"""DNSSEC status to ``signed`` / ``unsigned``.

Registries spell one of two answers 25 ways in the dev corpus: ``unsigned``,
``Unsigned``, ``unSigned``, ``unsignedDelegation``, ``unsigned delegation``,
``Unsigned Delegation``. Those differ only in case, spacing and whether the
word "delegation" is present, so folding them is a spelling change, not an
interpretation -- it covers 96% of the values.

The rest are left alone on purpose, because reading them *is* an
interpretation: ``no`` (.fi, .it) and ``yes`` are a different question
("does it have DNSSEC?"), ``inactive`` names a delegation state, and
``미서명`` is the answer in Korean. Each could be mapped, and none can be
mapped without deciding what the registry meant, so this module does not.
"""

import re

_SEPARATORS = re.compile(r"[\s_-]+")

# Keyed by the value with case, spaces, underscores and hyphens removed.
_CANONICAL = {
    "signed": "signed",
    "signeddelegation": "signed",
    "unsigned": "unsigned",
    "unsigneddelegation": "unsigned",
}


def normalize(value):
    """``signed`` or ``unsigned`` when the value says so, else unchanged."""
    key = _SEPARATORS.sub("", value.strip()).lower()
    return _CANONICAL.get(key, value)
