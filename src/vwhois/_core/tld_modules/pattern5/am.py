"""am: unlabelled contact blocks whose length varies at the top, as .sm's do.

AMNIC writes a contact as a run of bare lines under a heading::

    Administrative contact:
       Armen Voskanyan
       Arbitration Court of RA
       Khandjian 11
       Yerevan, 0010
       AM
       info@armcci.am, a555@arminco.com, aaleksanyan555@gmail.com
       528959

Nothing is labelled, so a field is identified by where its line sits, and the
run is between four and seven lines long: the organisation is there or not,
the street is one line or two, a privacy block prints a rule of dashes under
its title, and the e-mail and phones are absent from every registrant block.
Fifteen shapes across the corpus.

Counting from the top cannot survive that, which is what the pattern 4 module
did -- with up to six alternative expressions per field, one per shape it had
been shown. It still missed: the address of every NAME.AM privacy block, both
lines of it, on 45 captures; the city and postal code wherever a contact had
no organisation line. And registrant_name was never populated at all, because
the first line of a registrant block was read as the organisation whatever it
held. realestate.am's registrant is a person.

Counting from the bottom works. The country code, and above it the line
carrying the city, are the last two of the postal run whatever sits above
them, so the street is the line before that and the name and organisation are
what remain. The e-mail and the phones come off the end first: they are
recognisable as themselves rather than by position.

The city line is one field per comma -- "Panorama, CA,  91402" is a city, a
state and a postal code -- which is the splitting a declarative module is not
allowed to do and the reason this one is procedural. The last piece is the
postal code and the piece before it is the state only when it reads as one,
two capitals and nothing else; everything left of that is the city, joined as
the registry wrote it. So NAME.AM's "domain registration, domain marketplace,
backorder, hosting etc.,  -" gives a postal code of "-" and keeps the rest
whole, which is what that line is: a description where an address belongs.
"""

import re

from vwhois._core.tld_modules._shared.procedural import add_field, findall, first, normalize
from vwhois._core.whois_data import WhoisDataExt

# The contact headings, and the role each one fills. AMNIC prints "Private
# contact" in place of both the administrative and the technical contact when
# the holder buys privacy, and it is the administrative one it stands in for.
_SECTIONS = (
    (re.compile(r"Registrant:"), "registrant"),
    (re.compile(r"Administrative contact:"), "admin"),
    (re.compile(r"Private contact:"), "admin"),
    (re.compile(r"Technical contact:"), "tech"),
)

# A heading closes the block above it, and so does the tail of the response.
_ENDS = re.compile(r"(?:DNS servers|Registered|Last modified|Expires)\b.*")

_EMAIL = re.compile(r".*@.*")
_PHONE = re.compile(r"\+?[0-9][0-9 ()+.-]{4,}")
# Exactly two capitals: "GlobalAR" and "LLC" also end a block's text lines, and
# reading either as a country would take the line the street is on with it.
_COUNTRY = re.compile(r"[A-Z]{2}")
# The rule a privacy block draws under its title. Not a value, and not a line
# any field should be counted along.
_RULE = re.compile(r"-{3,}")

# "DNS servers (zone signed, 2 DS records):" -- the heading carries the zone's
# DNSSEC state on the one signed name in the corpus.
_NAME_SERVERS = re.compile(r"DNS servers(?:\s*\(([^)]*)\))?:")


def _blocks(lines):
    """``(heading index, body)`` for every heading, body ending at a blank line."""
    for index, line in enumerate(lines):
        body = []
        for candidate in lines[index + 1 :]:
            if not candidate or _ENDS.fullmatch(candidate):
                break
            body.append(candidate)
        yield index, line, body


def _city_line(info, role, line):
    """"Panorama, CA,  91402" -- a city, a state and a postal code."""
    pieces = [piece.strip() for piece in line.split(",")]
    add_field(info, f"{role}_postal_code", pieces.pop())
    if len(pieces) > 1 and _COUNTRY.fullmatch(pieces[-1]):
        add_field(info, f"{role}_state_province", pieces.pop())
    add_field(info, f"{role}_city", ", ".join(piece for piece in pieces if piece))


def _add_contact(info, role, body):
    """One contact block, read from the bottom."""
    rest = [line for line in body if not _RULE.fullmatch(line)]

    # Off the end first, because these say what they are. Two phones mean the
    # second is a fax, the order AMNIC prints them in.
    phones = []
    while rest and _PHONE.fullmatch(rest[-1]):
        phones.insert(0, rest.pop())
    for field, value in zip(("phone", "fax"), phones):
        add_field(info, f"{role}_{field}", value)
    if rest and _EMAIL.fullmatch(rest[-1]):
        add_field(info, f"{role}_email", rest.pop())

    # Then by position, upwards: the country, the city line, the street.
    if rest and _COUNTRY.fullmatch(rest[-1]):
        add_field(info, f"{role}_country", rest.pop())
    if rest and "," in rest[-1]:
        _city_line(info, role, rest.pop())
    if len(rest) > 1:
        add_field(info, f"{role}_street_address", rest.pop())

    # What is left is the contact: its name, and the organisation it is at.
    if rest:
        add_field(info, f"{role}_name", rest[0])
    for line in rest[1:]:
        add_field(info, f"{role}_organization", line)


def parse(whois_result: str) -> WhoisDataExt:
    text = normalize(whois_result)
    info = WhoisDataExt()

    add_field(info, "domain_name", first(r"^\s*Domain name:\s*(.+?)\s*$", text))
    add_field(info, "registrar_name", first(r"^\s*Registrar:\s*(.+?)\s*$", text))
    add_field(info, "domain_status", first(r"^\s*Status:\s*(.+?)\s*$", text))
    add_field(info, "domain_creation_date", first(r"^\s*Registered:\s*(.+?)\s*$", text))
    add_field(info, "domain_updated_date", first(r"^\s*Last modified:\s*(.+?)\s*$", text))
    add_field(info, "registry_expiry_date", first(r"^\s*Expires:\s*(.+?)\s*$", text))

    lines = [line.strip() for line in text.split("\n")]
    for index, line, body in _blocks(lines):
        servers = _NAME_SERVERS.fullmatch(line)
        if servers:
            if servers.group(1):
                add_field(info, "dnssec", servers.group(1))
            for entry in body:
                # "ns1.example.am - 1.2.3.4": the address is the registry's
                # glue, printed beside the host it belongs to.
                host, _, address = entry.partition(" - ")
                add_field(info, "name_server", host)
                add_field(info, "name_server_ip", address)
            continue
        for heading, role in _SECTIONS:
            if heading.fullmatch(line):
                _add_contact(info, role, body)
                break

    for source in findall(r"^%\s*(AM TLD whois server[^\n]*)$", text):
        add_field(info, "whois_source", source)
    return info
