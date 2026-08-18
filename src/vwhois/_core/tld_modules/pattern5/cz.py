"""cz: FRED, from the registry that writes it. CZ.NIC publishes the software.

This module carried its own copy of the format for as long as the shared one
existed beside it, and the copy had drifted. Three of its faults were the
reason .cz led the corpus in unextracted lines:

``domain_updated_date`` held the newest ``changed:`` of any object in the
response -- the domain's, its nsset's, its keyset's, or any contact's --
rather than the domain's own. On 92 of the 172 captures some other object had
been touched more recently, so the field reported a timestamp the registry
never gave for the domain and the domain's own line went unextracted. The
shared parser reads the line.

A keyset's technical contact was dropped: technical handles were collected
from the nsset alone, so the contact block for the keyset's ``tech-c`` was
printed and read by nothing. That is 22 captures, and on a name signed with an
``AUTO-`` keyset the contact is CZ.NIC itself.

And a contact's ``fax-no:`` had no key at all.

What stays here is the attribution. The response carries no ``source:`` line,
and ``CZ.NIC`` is the value parsers.md names when it asks for one short and
attribution-like, so the module supplies it rather than the shared parser
learning a TLD's name.
"""

from vwhois._core.tld_modules._shared.registries.whoisd import parse as _parse
from vwhois._core.whois_data import WhoisDataExt


# Day before month, which an ambiguous date cannot say for itself: the corpus
# has "27.07.1997 02:00:00", and no capture whose second component exceeds 12.
# Read by the optional date normaliser; parsing keeps the raw value either way.
date_order = "day_first"


def parse(whois_result: str) -> WhoisDataExt:
    info = _parse(
        whois_result,
        domain_creation_date_format="dd.mm.yyyy HH:MM:SS",
        domain_updated_date_format="dd.mm.yyyy HH:MM:SS",
        registry_expiry_date_format="dd.mm.yyyy",
        support_keyset=True,
    )
    if info.domain_name and not info.whois_source:
        info.whois_source.append("CZ.NIC")
    return info
