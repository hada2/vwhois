"""Recognising registry privacy placeholders in parsed values.

Parsing preserves these verbatim, because they are the registry's actual
answer and dropping them would silently turn "this registry withholds the
registrant" into "this registry did not say" (see docs/design.md §5). Callers
that only want substantive values opt out with ``exclude_placeholders=True``,
which is what this module backs.

The test is deliberately whole-value: a field is a placeholder only when the
placeholder is *all* it says. ``Registrant Organization: REDACTED FOR
PRIVACY`` goes; ``Registrant Name: Redacted Media Ltd`` stays. What it does not
insist on is one spelling of it. A registry choosing a different separator
between the words, and a parser handing over several withheld lines joined into
one value, both leave a value that says only "withheld" -- and reading either
as an answer is the failure this module exists to prevent.
"""

import re

# Matched against the whole value, case-insensitively, after stripping the
# decoration registries wrap these in (``** REDACTED FOR PRIVACY **``,
# ``(Redacted for privacy)``, ``[GDPR masked]``) and bringing the separators
# between the words to one shape.
#
# The separator is written ``\s*`` rather than ``\s+`` because it is not part
# of what the registry is saying: ".ovh" answers ``REDACTED_FOR_PRIVACY`` and
# ``REDACTED.FORPRIVACY`` where the rest of the corpus writes ``REDACTED FOR
# PRIVACY``, and across it those two spellings alone account for 6,920 withheld
# fields that read as answers.
_PLACEHOLDER_PATTERNS = (
    r"redacted(?:\s*for\s*privacy)?",
    r"redacted\s*for\s*gdpr",
    r"not\s*disclosed!?",
    r"non-?public\s*data",
    r"data\s*protected(?:\s*[-–]\s*not\s*disclosed)?",
    r"gdpr\s*(?:masked|protected|redacted)",
    r"statutory\s*masking\s*enabled",
    r"private\s*person",
    r"personal\s*information",
    r"hidden!?",
    r"withheld\s*for\s*privacy",
    r"privacy\s*protect(?:ed|ion)?",
    r"not\s*available",
    r"n/?a",
)

_ALTERNATION = "|".join(_PLACEHOLDER_PATTERNS)

# What stands between two placeholders when one value holds several: the comma
# of a street the registry wrote over three lines and withheld each of, the
# "ext:" a parser joins a telephone extension on with, or the space it used and
# nothing else. A separator is required, so a name that merely runs two of the
# one-word phrasings together (``NANA``) is not read as two of them.
_JOIN = r"[\s,;/|]+(?:ext\s*:[\s,;/|]*)?"

_PLACEHOLDER_RE = re.compile(rf"^(?:{_ALTERNATION})(?:{_JOIN}(?:{_ALTERNATION}))*$", re.IGNORECASE)

# Decoration to peel before testing: asterisks, brackets, parentheses, quotes.
_DECORATION = " \t*[](){}<>\"'.,:;-–—"

# Word separators, as registries spell them: a space, an underscore, a full
# stop. Brought to a single space so the patterns above can be written the way
# the phrase reads.
_SEPARATORS = re.compile(r"[\s_.]+")


def is_placeholder(value):
    """True when the value says only "withheld", in any registry's phrasing."""
    if not isinstance(value, str):
        return False
    return bool(_PLACEHOLDER_RE.match(_SEPARATORS.sub(" ", value.strip(_DECORATION)).strip()))


def strip_placeholders(data):
    """Return ``data`` without the fields whose value is only a placeholder.

    Values are lists, so a field survives if any of its entries is
    substantive; a field whose entries are all placeholders is dropped
    entirely, matching how an unanswered field is already absent.
    """
    out = {}
    for key, value in data.items():
        if isinstance(value, list):
            kept = [v for v in value if not is_placeholder(v)]
            if kept:
                out[key] = kept
        elif not is_placeholder(value):
            out[key] = value
    return out
