"""sr: gTLD-shaped records, but the not-found reply names a registrar anyway.

The vocabulary is nearly the shared gTLD one and not quite -- ``Domain`` for
the name, ``Status`` for the status, lower-case ``Name server``, ``Registrant
Address`` where the shared list says ``Registrant Street`` -- which alone would
make this pattern 3.

What makes it procedural is the reply for a name nobody has registered:

    Domain: zzzz-not-registered-test.sr
    Message: No Object Found
    Sponsoring Registrar: Caribbean Communication Services N.V. (Datasur)
    Sponsoring Registrar URL: https://isp.datasur.sr/
    Sponsoring Registrar Country: SR
    Sponsoring Registrar Abuse Email: abuse@datasur.sr

Read as records, that says the domain is sponsored by Datasur. It is not: the
domain does not exist, and Datasur is the registry operator, printed from a
template. The same four values appear in every one of these replies, so they
are a fact about ``.sr`` and not about the name asked for. Reporting them
against the name would be the parser inventing a registration.

So the reply is answered the way ``.arpa`` answers IANA's: the name, and
``domain_status: not_registered``.
"""

import re

from vwhois._core.tld_modules._shared.procedural import add_field, first, normalize
from vwhois._core.whois_data import WhoisDataExt

# Declarative because the record path really is one key per line; the module is
# procedural only for the verdict above it.
field_matchers = [
    # Domain
    ("domain_name", ["Domain"]),
    ("domain_status", ["Status"]),
    ("domain_creation_date", ["Creation Date"]),
    # Name Server
    ("name_server", ["Name server"]),
    # Registry
    ("registry_expiry_date", ["Registry Expiry Date"]),
    # Registrar
    ("registrar_name", ["Sponsoring Registrar"]),
    ("registrar_url", ["Sponsoring Registrar URL"]),
    ("registrar_country", ["Sponsoring Registrar Country"]),
    ("registrar_email", ["Sponsoring Registrar Abuse Email"]),
    ("registrar_whois_server", ["WHOIS Server"]),
    # Registrant
    ("registrant_name", ["Registrant Name"]),
    ("registrant_street_address", ["Registrant Address"]),
    ("registrant_city", ["Registrant City"]),
    ("registrant_state_province", ["Registrant State/Province"]),
    ("registrant_postal_code", ["Registrant Postal Code"]),
    ("registrant_country", ["Registrant Country"]),
    ("registrant_email", ["Registrant Email"]),
    ("registrant_phone", ["Registrant Phone"]),
]

_FIELD_BY_KEY = {key: field for field, keys in field_matchers for key in keys}

_NOT_FOUND = re.compile(r"(?im)^\s*Message:\s*No Object Found\s*$")


def parse(whois_result: str) -> WhoisDataExt:
    text = normalize(whois_result)
    info = WhoisDataExt()

    if _NOT_FOUND.search(text):
        add_field(info, "domain_name", first(r"(?im)^\s*Domain:\s*(.+?)\s*$", text))
        add_field(info, "domain_status", "not_registered")
        return info

    for line in text.split("\n"):
        key, separator, value = line.partition(":")
        if not separator:
            continue
        field = _FIELD_BY_KEY.get(key.strip())
        if field:
            add_field(info, field, value.strip())
    return info
