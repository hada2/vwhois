"""cm: the gTLD-variant format plus the two lines CAMOO's letterhead adds.

ANTIC prints the registrar's address exactly as the registrar filed it, and
CAMOO SARL filed a three-line letterhead: a post box under "Registrar Street
Address", then a phone and an email of its own. ``multiline_keys`` would fold
those continuations into the address value, but each carries a colon and that
is where the continuation stops -- so the phone arrives as a record keyed
"Tél.", which no shared vocabulary can hold, because no other registry emits
it.

The email needs no key: ANTIC states the same address under "Registrar Email"
one line later, and the parser takes it from there.
"""

from vwhois._core.tld_modules._shared.gtld_keys_extended import field_matchers as _shared
from vwhois._core.tld_modules._shared.gtld_keys_extended import multiline_keys  # noqa: F401

field_matchers = _shared + [
    ("registrar_phone", ["Tél."]),
]
