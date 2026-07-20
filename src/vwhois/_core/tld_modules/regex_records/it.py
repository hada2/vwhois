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
    ("dnssec", [
            r"(?im)^Registrar\s*\n(?:^[ \t].*\n)*?^[ \t]*DNSSEC:\s*([^\n]+)"
        ]),
    ("extra_signed", [r"(?im)^Signed:\s*([^\n]+)"]),

    # Registrar
    ("registrar_name", [r"(?im)^Registrar\s*\n(?:^[ \t].*\n)*?^[ \t]*Organization:\s*([^\n]+)"]),
    ("registrar_id", [r"(?im)^Registrar\s*\n(?:^[ \t].*\n)*?^[ \t]*Name:\s*([^\n]+)"]),
    ("registrar_url", [r"(?im)^Registrar\s*\n(?:^[ \t].*\n)*?^[ \t]*Web:\s*([^\n]+)"]),

    # Registrant
    ("registrant_name", [r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Name:\s*([^\n]+)"]),
    ("registrant_organization", [r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Organization:\s*([^\n]+)"]),
    ("registrant_street_address", [
            r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*([^\n]+(?:\n\s{20,}[^\n]+)?)\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
        ]),
    ("registrant_city", [
            r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
        ]),
    ("registrant_state_province", [
            r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^- \n][^\n]*)\n\s{20,}[^\n]+",
        ]),
    ("registrant_postal_code", [
            r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+",
        ]),
    ("registrant_country", [
            r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)",
            r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)",
            r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)",
        ]),
    ("registrant_created_date", [r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Created:\s*([^\n]+)"]),
    ("registrant_updated_date", [r"(?im)^Registrant\s*\n(?:^[ \t].*\n)*?^[ \t]*Last Update:\s*([^\n]+)"]),

    # Admin
    ("admin_name", [r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Name:\s*([^\n]+)"]),
    ("admin_organization", [r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Organization:\s*([^\n]+)"]),
    ("admin_street_address", [
            r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*([^\n]+(?:\n\s{20,}[^\n]+)?)\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
        ]),
    ("admin_city", [
            r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
        ]),
    ("admin_state_province", [
            r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^- \n][^\n]*)\n\s{20,}[^\n]+",
        ]),
    ("admin_postal_code", [
            r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+",
        ]),
    ("admin_country", [
            r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)",
            r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)",
            r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)",
        ]),
    ("admin_created_date", [r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Created:\s*([^\n]+)"]),
    ("admin_updated_date", [r"(?im)^Admin Contact\s*\n(?:^[ \t].*\n)*?^[ \t]*Last Update:\s*([^\n]+)"]),

    # Tech
    ("tech_name", [r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Name:\s*([^\n]+)"]),
    ("tech_organization", [r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Organization:\s*([^\n]+)"]),
    ("tech_street_address", [
            r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*([^\n]+(?:\n\s{20,}[^\n]+)?)\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
        ]),
    ("tech_city", [
            r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
        ]),
    ("tech_state_province", [
            r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^- \n][^\n]*)\n\s{20,}[^\n]+",
        ]),
    ("tech_postal_code", [
            r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+\n\s{20,}[^\n]+",
            r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)\n\s{20,}[^\n]+",
        ]),
    ("tech_country", [
            r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)",
            r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)",
            r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Address:\s*[^\n]+\n\s{20,}[^\n]+\n\s{20,}[^\n]+\n\s{20,}([^\n]+)",
        ]),
    ("tech_created_date", [r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Created:\s*([^\n]+)"]),
    ("tech_updated_date", [r"(?im)^Technical Contacts\s*\n(?:^[ \t].*\n)*?^[ \t]*Last Update:\s*([^\n]+)"]),
]
