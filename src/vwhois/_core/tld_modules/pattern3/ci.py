"""ci: the gTLD-variant format plus DATACONNECT's second address line.

The registrar filed both of its offices in the registry's address field, and
the registry prints them one per line: the head office under "Registrar Street
Address", the Abidjan branch under a label of its own. ``multiline_keys`` is
meant to fold that second line into the first's value, but the label ends in a
colon and that is where the continuation stops, so the branch arrives as a
record keyed "Agence à Abidjan".

It is the same field either way -- a street address for the same registrar --
so the key feeds ``registrar_street_address``, which already holds the head
office and takes this as its second value. The key names one office of one
registrar, which is why it lives here rather than in the shared vocabulary.
"""

from vwhois._core.tld_modules._shared.gtld_keys_extended import field_matchers as _shared
from vwhois._core.tld_modules._shared.gtld_keys_extended import multiline_keys  # noqa: F401

field_matchers = _shared + [
    ("registrar_street_address", ["Agence à Abidjan"]),
]
