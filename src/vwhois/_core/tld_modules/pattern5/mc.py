"""mc: NIC Monaco prints the registrar's name and postal address under one key.

``Registrar`` appears once above the name servers and again below them, that
second occurrence repeating the name and then running on into the postal
address. A vocabulary cannot tell those apart -- read line by line, all six
values land in ``registrar_name`` -- and neither can a regex, because the
address lines are only identifiable by position. So the two blocks are split
here: the first occurrence is the name, and the run between the repeat and
``Registrar email`` is the address.

Comment lines start with ``>>``, which is also what keeps the trailer's
``>>>> Last update of WHOIS Database`` out of the record's ``Last update``.
"""

import re

from vwhois._core.tld_modules._shared.procedural import add_field, dedupe_inplace, findall, first, normalize
from vwhois._core.whois_data import WhoisDataExt

_RECORD = re.compile(r"(?m)^(?P<key>[A-Za-z][A-Za-z -]*?)\s+:\s*(?P<value>.*?)\s*$")


def parse(whois_result: str) -> WhoisDataExt:
    text = normalize(whois_result)
    info = WhoisDataExt()

    add_field(info, "domain_name", first(r"^Domain\s+:\s*(.+?)\s*$", text))
    add_field(info, "domain_status", first(r"^Status\s+:\s*(.+?)\s*$", text))
    add_field(info, "dnssec", first(r"^DNSSEC\s+:\s*(.+?)\s*$", text))
    add_field(info, "domain_creation_date", first(r"^Created\s+:\s*(.+?)\s*$", text))
    add_field(info, "domain_updated_date", first(r"^Last update\s+:\s*(.+?)\s*$", text))
    add_field(info, "registry_expiry_date", first(r"^Expires on\s+:\s*(.+?)\s*$", text))

    # Handles only: the registry answers "Restricted" for all three.
    add_field(info, "registrant_id", first(r"^Owner-c\s+:\s*(.+?)\s*$", text))
    add_field(info, "admin_id", first(r"^Admin-c\s+:\s*(.+?)\s*$", text))
    add_field(info, "tech_id", first(r"^Tech-c\s+:\s*(.+?)\s*$", text))

    for nserver in findall(r"^nserver\s+:\s*(.+?)\s*$", text):
        add_field(info, "name_server", nserver)

    add_field(info, "registrar_email", first(r"^Registrar email\s+:\s*(.+?)\s*$", text))
    add_field(info, "registrar_phone", first(r"^Registrar Phone\s+:\s*(.+?)\s*$", text))

    registrar_lines = findall(r"^Registrar\s+:\s*(.+?)\s*$", text)
    if registrar_lines:
        add_field(info, "registrar_name", registrar_lines[0])
        # Everything after the repeated name is the postal address. The repeat
        # is not guaranteed, so drop it only when it is actually there.
        address = registrar_lines[1:]
        if address and address[0] == registrar_lines[0]:
            address = address[1:]
        for line in address:
            add_field(info, "registrar_street_address", line)

    dedupe_inplace(info)
    return info
