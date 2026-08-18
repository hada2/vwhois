"""sm: contact blocks with no keys, where position is the only thing naming a field.

The registry writes a contact as a run of bare lines under ``Owner:`` or
``Technical Contact:``::

    Owner:
    S.G.A. ex BNS gia' Banca Nazionale Sammarinese spa
    Piazza Bertoldi, 8
    47899 Serravalle
    SM
    Phone: +378 0549 874040
    Email: outsourcing@ies.sm

Only the trailing ``Phone`` / ``Fax`` / ``Email`` lines carry a key. Nothing
above them is labelled, so a field is identified by where its line sits -- and
the run is not a fixed length. A technical contact usually prints the person
and then the company they work for, an owner usually prints one line, and a
privacy-protected contact prints a marker instead of the lot.

Which is why counting from the top does not work, and is what the pattern 4
module did: one extra line at the head of the block and every field below it
lands one line out, so ``Register.it spa`` reached ``tech_street_address`` and
``via`` reached ``tech_postal_code``. Counting from the bottom does work. The
country code, the postal code with its city, and the street are always the last
three and always in that order, whatever sits above them.

The same variability broke the section boundary. A ``(?ms)`` regex reading from
``Owner:`` to the first ``Phone:`` matched the *technical* contact's phone
instead, because under DOTALL ``.*\\n`` crosses the blank line the guard was
written to stop at -- and being greedy it preferred the last ``Phone:`` in the
response. All fourteen records carrying a contact reported the technical
contact's phone, fax and email as the registrant's.

Nothing here is guessed. The organisation is set only where a block prints two
lines above the street, never inferred from a company suffix in the name, so an
owner that happens to be a company is a ``registrant_name`` rather than both
fields holding one string.

``** REDACTED FOR PRIVACY **`` is kept, because it is the registry's answer:
dropping it would turn "this contact is withheld" into "this registry said
nothing", which is the distinction ``exclude_placeholders`` exists to let a
caller collapse on purpose (design.md §5). It goes to ``<role>_contact`` --
the free-text field for a contact the registry did not split into fields --
rather than into a positional slot, because it does not occupy one: it stands
in for a run of lines, the whole block under ``Owner:`` and only the phone,
fax and email under ``Technical Contact:``. Reading it as a slot would put it
in ``street_address`` and shift the address of the contact printed beside it.
"""

import re

from vwhois._core.tld_modules._shared.procedural import add_field, first, normalize
from vwhois._core.whois_data import WhoisDataExt


# Day before month, which an ambiguous date cannot say for itself: the corpus
# has "25/02/2005", and no capture whose second component exceeds 12.
# Read by the optional date normaliser; parsing keeps the raw value either way.
date_order = "day_first"


# The keyed lines a contact block can end with. Any subset appears, in this
# order, and a block that is fully redacted has none of them.
_CONTACT_KEYS = {"Phone": "phone", "Fax": "fax", "Email": "email"}

_SECTIONS = ((re.compile(r"Owner:"), "registrant"), (re.compile(r"Technical Contact:"), "tech"))

_NAME_SERVERS = re.compile(r"DNS Servers?:")

_COUNTRY = re.compile(r"[A-Z]{2}")

# "47899 Serravalle", "I-47893 Valdragone", "I 47899 Serravalle (SM)": the
# postal code, optionally carrying the country letter Italian addresses prefix
# it with, and then the city.
_POSTAL_CITY = re.compile(r"((?:[A-Z][- ])?\d{4,5})\s+(\S.*)")

# Privacy protection replaces a run of the contact's lines rather than blanking
# one value, so it is matched whole and kept apart from the positional read.
# Only this exact marker: a placeholder that really is a slot's value belongs in
# that slot, stored as-is like any other value.
_REDACTED = "** REDACTED FOR PRIVACY **"


def _block(lines, heading):
    """The run of lines under a heading, up to the blank line that closes it."""
    for index, line in enumerate(lines):
        if heading.fullmatch(line):
            body = []
            for candidate in lines[index + 1 :]:
                if not candidate:
                    return body
                body.append(candidate)
            return body
    return []


def _add_contact(info, role, block):
    """One contact block: the keyed lines by their key, the rest by position."""
    bare = []
    for line in block:
        key, separator, value = line.partition(":")
        field = _CONTACT_KEYS.get(key.strip()) if separator else None
        if field:
            add_field(info, f"{role}_{field}", value)
        elif line == _REDACTED:
            add_field(info, f"{role}_contact", line)
        else:
            bare.append(line)

    # Bottom-up: the block varies in length at its head, not at its tail.
    if bare and _COUNTRY.fullmatch(bare[-1]):
        add_field(info, f"{role}_country", bare.pop())
    postal_city = _POSTAL_CITY.fullmatch(bare[-1]) if bare else None
    if postal_city:
        bare.pop()
        add_field(info, f"{role}_postal_code", postal_city.group(1))
        add_field(info, f"{role}_city", postal_city.group(2))
    if bare:
        add_field(info, f"{role}_street_address", bare.pop())

    # What is left is the contact itself: one line is the name, and a second is
    # the organisation the named person is at.
    if bare:
        add_field(info, f"{role}_name", bare[0])
    for line in bare[1:]:
        add_field(info, f"{role}_organization", line)


def parse(whois_result: str) -> WhoisDataExt:
    text = normalize(whois_result)
    info = WhoisDataExt()

    add_field(info, "domain_name", first(r"^Domain Name:\s*(.+?)\s*$", text))
    add_field(info, "domain_status", first(r"^Status:\s*(.+?)\s*$", text))
    add_field(info, "domain_creation_date", first(r"^Registration date:\s*(.+?)\s*$", text))
    add_field(info, "registrar_email", first(r"^Abuse Contact Email:\s*(.+?)\s*$", text))

    lines = [line.strip() for line in text.split("\n")]
    for nserver in _block(lines, _NAME_SERVERS):
        add_field(info, "name_server", nserver)
    for heading, role in _SECTIONS:
        _add_contact(info, role, _block(lines, heading))

    return info
