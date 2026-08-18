"""Host names to one spelling: lower case, no trailing root dot.

DNS names are case-insensitive, so ``NS1.EXAMPLE.COM`` and ``ns1.example.com``
are the same name -- but only to DNS. To a caller grouping name servers or
joining on the domain, they are two, and 15% of the values in the dev corpus
are spelled the other way from their neighbours.

Rewriting is limited to values that are actually shaped like a host name.
Contact fields are not the only thing registries print under a name-server
heading: some print a sentence, and some append the glue address
(``ns1.example.com 192.0.2.1``). Lower-casing those would edit prose, so they
are left alone. Restricting to ASCII letters, digits, hyphen and dot also
sidesteps Unicode case folding, which is not round-trip safe for every script.
"""

import re

# ASCII letter-digit-hyphen plus dots and underscores: an A-label (including
# ``xn--`` IDN forms) or an underscore-prefixed service name, and nothing that
# could be a sentence.
_HOSTNAME = re.compile(r"[A-Za-z0-9._-]+")


def normalize(value):
    """``value`` lower-cased without its trailing dot, or unchanged."""
    stripped = value.strip()
    if not _HOSTNAME.fullmatch(stripped):
        return value
    return stripped.rstrip(".").lower() or value
