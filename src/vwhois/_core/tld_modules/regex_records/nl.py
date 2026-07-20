field_matchers = [
    # Domain
    ("domain_name", [r"Domain name:\s*([^\s]+)", r"(?m)^([A-Za-z0-9.-]+\.nl)\s+is free\s*$"]),
    ("domain_status", [r"Status:\s*([^\n]+)", r"(?m)^[A-Za-z0-9.-]+\.nl\s+is\s+(free)\s*$"]),
    ("domain_creation_date", [r"Creation Date:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})"]),
    ("domain_updated_date", [r"Updated Date:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})"]),
    ("extra_domain_free_date", [r"Date out of quarantine:\s*([^\n]+)"]),

    # Name Server
    ("name_server", [r"Domain nameservers:\s*((?:\r?\n[ \t]*\S[^\r\n]*)+)(?=\r?\n\s*\r?\n|Creation Date:|Updated Date:|Record maintained by:|$)"]),

    # DNSSEC
    ("dnssec", [r"DNSSEC:\s*([^\n]+)"]),

    # Registrar
    ("registrar_name", [r"Registrar:\s*\n\s*([^\n]+)"]),
    ("registrar_street_address", [r"Registrar:\s*(?:\n\s*[^\n]+){1}\n\s*([^\n]+)"]),
    ("registrar_postal_code", [r"Registrar:\s*(?:\n\s*[^\n]+){2}\n\s*([0-9A-Za-z]{2,})\b"]),
    ("registrar_city", [r"Registrar:\s*(?:\n\s*[^\n]+){2}\n\s*[0-9A-Za-z]{2,}\s+([^\n]+)"]),
    ("registrar_country", [r"Registrar:\s*(?:\n\s*[^\n]+){3}\n\s*([^\n]+)"]),
    ("registrar_phone", [r"Abuse Contact:\s*\n\s*([+0-9][0-9+().\-\s]+)", r"Abuse Contact:\s*([+0-9][0-9+().\-\s]+)"]),
    ("registrar_email", [r"Abuse Contact:\s*\n\s*(?:[+0-9][0-9+().\-\s]+\n\s*)?([A-Za-z0-9._%+-]+@[^\s]+)", r"Abuse Contact:\s*([A-Za-z0-9._%+-]+@[^\s]+)"]),

    # Reseller
    ("reseller_name", [r"Reseller:\s*((?:\r?\n[ \t]*\S[^\r\n]*)+)(?=\r?\n\s*\r?\n|Registrar:|Abuse Contact:|DNSSEC:)"]),

    # Others
    ("whois_source", [r"Record maintained by:\s*([^\n]+)"]),
]
