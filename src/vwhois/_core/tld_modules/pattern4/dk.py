field_matchers = [
    # Domain
    ("domain_name", [r"(?im)^Domain:\s+([^\n]+)"]),
    ("domain_status", [r"(?im)^Status:\s+([^\n]+)"]),
    ("domain_creation_date", [r"(?im)^Registered:\s+([^\n]+)"]),
    ("extra_domain_delete_date", [r"(?im)^Delete date:\s+([^\n]+)"]),
    # DK Hostmaster prints an IDN's ACE form under "DNS", beside the
    # Unicode name it puts under "Domain".
    ("idn_name_ace", [r"(?im)^DNS:\s+([^\n]+)"]),
    ("extra_domain_registration_period", [r"(?im)^Registration period:\s+([^\n]+)"]),

    # Name Server
    ("name_server", [r"(?im)^Hostname:\s+([^\n]+)"]),

    # DNSSEC
    ("dnssec", [r"(?im)^DNSSEC:\s+([^\n]+)"]),

    # Registry
    ("registry_expiry_date", [r"(?im)^Expires:\s+([^\n]+)"]),

    # Registrar
    ("registrar_name", [r"(?im)^Registrar:\s+([^\n]+)"]),

    # Registrant
    ("registrant_name", [r"(?ims)^Registrant\s*\n(?:.*\n)*?Name:\s+([^\n]+)"]),
    ("registrant_id", [r"(?ims)^Registrant\s*\n(?:.*\n)*?Handle:\s+([^\n]+)"]),
    ("registrant_street_address", [r"(?im)^Address:\s+([^\n]+)"]),
    ("registrant_city", [r"(?ims)^Registrant\s*\n(?:.*\n)*?City:\s+([^\n]+)"]),
    ("registrant_postal_code", [r"(?ims)^Registrant\s*\n(?:.*\n)*?Postalcode:\s+([^\n]+)"]),
    ("registrant_country", [r"(?ims)^Registrant\s*\n(?:.*\n)*?Country:\s+([^\n]+)"]),
    ("registrant_email", [r"(?ims)^Registrant\s*\n(?:.*\n)*?Email:\s+([^\n]+)"]),
    ("registrant_phone", [r"(?ims)^Registrant\s*\n(?:.*\n)*?Phone:\s+([^\n]+)"]),
    # How DK Hostmaster satisfied itself the registrant is who they say.
    ("registrant_validation_state", [r"(?im)^ID status:\s+([^\n]+)"]),

    # Others
    ("extra_vid", [r"(?im)^VID:\s+([^\n]+)"]),
]
