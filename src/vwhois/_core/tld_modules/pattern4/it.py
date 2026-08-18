"""it: the address block is read from its end, because its head varies.

.it prints the street, the city, the postal code, a province and the country
under one "Address:" key, and the street takes as many lines as it needs --
one on 297 of the 303 blocks in the corpus, two on five, three on one. Counted
down from the key, the three-line one put "district 6" in the city,
"Bucharest" in the postal code and "-" in the country. Counted from the end,
where the last four lines are always the same four fields, it does not, and
one expression replaces the three per field that guessed at the length.
"""

field_matchers = [
    # Domain
    ("domain_name", [r"(?im)^Domain:\s*([^\n]+)"]),
    ("domain_status", [r"(?im)^Status:\s*([^\n]+)"]),
    ("domain_updated_date", [r"(?im)^Last Update:\s*([^\n]+)"]),
    ("domain_creation_date", [r"(?im)^Created:\s*([^\n]+)"]),

    # Registry
    ("registry_expiry_date", [r"(?im)^Expire Date:\s*([^\n]+)"]),

    # Name Server
    ("name_server", [r"(?ims)^Nameservers\s*\n((?:\s*[A-Za-z0-9.-]+\s*\n)+)"]),

    # DNSSEC
    ("dnssec", [r"(?im)^Signed:\s*([^\n]+)"]),

    # Registrar
    ("registrar_name", [r"(?im)^Registrar\s*\n(?:^[ \t].*\n)*?^[ \t]*Organization:\s*([^\n]+)"]),
    ("registrar_id", [r"(?im)^Registrar\s*\n(?:^[ \t].*\n)*?^[ \t]*Name:\s*([^\n]+)"]),
    ("registrar_url", [r"(?im)^Registrar\s*\n(?:^[ \t].*\n)*?^[ \t]*Web:\s*([^\n]+)"]),
    # Whether the registrar supports DNSSEC, printed inside its block. Not
    # the domain's signing state, which is "Signed:" above: 89 of the 144
    # captures that carry this line pair "Signed: no" with "DNSSEC: yes".
    ("extra_registrar_dnssec", [r"(?im)^Registrar\s*\n(?:^[ \t].*\n)*?^[ \t]*DNSSEC:\s*([^\n]+)"]),

    # Registrant
    ("registrant_name", [r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Name:\s*([^\n]+)"]),
    ("registrant_organization", [r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Organization:\s*([^\n]+)"]),
    ("registrant_street_address", [
        r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:[ \t]*([^\n]+(?:\n[ \t]{20,}[^\n]+)*?)\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n(?![ \t]{20,})"
    ]),
    ("registrant_city", [
        r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:[ \t]*[^\n]+(?:\n[ \t]{20,}[^\n]+)*?\n[ \t]{20,}([^\n]+)\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n(?![ \t]{20,})"
    ]),
    ("registrant_state_province", [
        r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:[ \t]*[^\n]+(?:\n[ \t]{20,}[^\n]+)*?\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}([^- \n][^\n]*)\n[ \t]{20,}[^\n]+\n(?![ \t]{20,})"
    ]),
    ("registrant_postal_code", [
        r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:[ \t]*[^\n]+(?:\n[ \t]{20,}[^\n]+)*?\n[ \t]{20,}[^\n]+\n[ \t]{20,}([^\n]+)\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n(?![ \t]{20,})"
    ]),
    ("registrant_country", [
        r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:[ \t]*[^\n]+(?:\n[ \t]{20,}[^\n]+)*?\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}([^\n]+)\n(?![ \t]{20,})"
    ]),
    ("registrant_created_date", [r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Created:\s*([^\n]+)"]),
    ("registrant_updated_date", [r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Last Update:\s*([^\n]+)"]),

    # Admin
    ("admin_name", [r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Name:\s*([^\n]+)"]),
    ("admin_organization", [r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Organization:\s*([^\n]+)"]),
    ("admin_street_address", [
        r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:[ \t]*([^\n]+(?:\n[ \t]{20,}[^\n]+)*?)\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n(?![ \t]{20,})"
    ]),
    ("admin_city", [
        r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:[ \t]*[^\n]+(?:\n[ \t]{20,}[^\n]+)*?\n[ \t]{20,}([^\n]+)\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n(?![ \t]{20,})"
    ]),
    ("admin_state_province", [
        r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:[ \t]*[^\n]+(?:\n[ \t]{20,}[^\n]+)*?\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}([^- \n][^\n]*)\n[ \t]{20,}[^\n]+\n(?![ \t]{20,})"
    ]),
    ("admin_postal_code", [
        r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:[ \t]*[^\n]+(?:\n[ \t]{20,}[^\n]+)*?\n[ \t]{20,}[^\n]+\n[ \t]{20,}([^\n]+)\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n(?![ \t]{20,})"
    ]),
    ("admin_country", [
        r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:[ \t]*[^\n]+(?:\n[ \t]{20,}[^\n]+)*?\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}([^\n]+)\n(?![ \t]{20,})"
    ]),
    ("admin_created_date", [r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Created:\s*([^\n]+)"]),
    ("admin_updated_date", [r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Last Update:\s*([^\n]+)"]),

    # Tech
    ("tech_name", [r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Name:\s*([^\n]+)"]),
    ("tech_organization", [r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Organization:\s*([^\n]+)"]),
    ("tech_street_address", [
        r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:[ \t]*([^\n]+(?:\n[ \t]{20,}[^\n]+)*?)\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n(?![ \t]{20,})"
    ]),
    ("tech_city", [
        r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:[ \t]*[^\n]+(?:\n[ \t]{20,}[^\n]+)*?\n[ \t]{20,}([^\n]+)\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n(?![ \t]{20,})"
    ]),
    ("tech_state_province", [
        r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:[ \t]*[^\n]+(?:\n[ \t]{20,}[^\n]+)*?\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}([^- \n][^\n]*)\n[ \t]{20,}[^\n]+\n(?![ \t]{20,})"
    ]),
    ("tech_postal_code", [
        r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:[ \t]*[^\n]+(?:\n[ \t]{20,}[^\n]+)*?\n[ \t]{20,}[^\n]+\n[ \t]{20,}([^\n]+)\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n(?![ \t]{20,})"
    ]),
    ("tech_country", [
        r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:[ \t]*[^\n]+(?:\n[ \t]{20,}[^\n]+)*?\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}[^\n]+\n[ \t]{20,}([^\n]+)\n(?![ \t]{20,})"
    ]),
    ("tech_created_date", [r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Created:\s*([^\n]+)"]),
    ("tech_updated_date", [r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Last Update:\s*([^\n]+)"]),
]
