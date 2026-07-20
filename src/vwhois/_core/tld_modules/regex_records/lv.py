field_matchers = [
    # Domain
    ("domain_name", [r"\[Domain\]\s*Domain:\s*([^\s]+)"]),
    ("domain_status", [r"\[Domain\][\s\S]*?\bStatus:\s*([^\n]+)"]),
    ("domain_updated_date", [r"\[Whois\][\s\S]*?\bUpdated:\s*([^\n]+)"]),

    # Name Server
    ("name_server", [r"(?m)^\s*Nserver:\s*([^\s]+)"]),

    # Registrar
    ("registrar_name", [r"(?s)\[Registrar\](?:(?!\n\[[A-Za-z]).)*?\bName:\s*([^\n]+)"]),
    ("registrar_street_address", [r"(?s)\[Registrar\](?:(?!\n\[[A-Za-z]).)*?\bAddress:\s*([^\n]+)"]),
    ("registrar_id", [r"(?s)\[Registrar\](?:(?!\n\[[A-Za-z]).)*?\bRegNr:(?![ \t]*None\b)[ \t]*([^\n]+)"]),
    ("extra_registrar_type", [r"(?s)\[Registrar\](?:(?!\n\[[A-Za-z]).)*?\bType:\s*([^\n]+)"]),

    # Registrant
    ("registrant_country", [r"(?s)\[Holder\](?:(?!\n\[[A-Za-z]).)*?\bCountry:\s*([A-Z]{2})"]),
    ("registrant_name", [r"(?s)\[Holder\](?:(?!\n\[[A-Za-z]).)*?\bName:\s*([^\n]+)"]),
    ("registrant_street_address", [r"(?s)\[Holder\](?:(?!\n\[[A-Za-z]).)*?\bAddress:\s*([^\n]+)"]),
    ("registrant_id", [r"(?s)\[Holder\](?:(?!\n\[[A-Za-z]).)*?\bRegNr:(?![ \t]*None\b)[ \t]*([^\n]+)"]),
    ("registrant_contact_status", [r"(?s)\[Holder\](?:(?!\n\[[A-Za-z]).)*?\bType:\s*([^\n]+)"]),

    # Tech
    ("tech_contact_status", [r"(?s)\[Tech\](?:(?!\n\[[A-Za-z]).)*?\bType:\s*([^\n]+)"]),
]
